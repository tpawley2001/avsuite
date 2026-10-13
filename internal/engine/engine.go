// Package engine orchestrates the detection layers.
//
// A file is examined by up to four independent sources: the ClamAV signature
// engine, the YARA rule set, the built-in PE heuristics and an optional hash
// reputation lookup. Each contributes a Detection with its own severity, and
// the engine reduces those to a single verdict. Keeping the sources separate
// means a detection can always be explained by naming the engine that fired.
package engine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"avsuite/internal/clamd"
	"avsuite/internal/config"
	"avsuite/internal/fileio"
	"avsuite/internal/hashutil"
	"avsuite/internal/logx"
	"avsuite/internal/pescan"
	"avsuite/internal/procattr"
	"avsuite/internal/yarascan"
)

// Verdict is the overall judgement for a file.
type Verdict string

const (
	VerdictClean      Verdict = "clean"
	VerdictSuspicious Verdict = "suspicious"
	VerdictMalicious  Verdict = "malicious"
	VerdictError      Verdict = "error"
	VerdictSkipped    Verdict = "skipped"
)

// Detection is one engine's contribution to a verdict.
type Detection struct {
	Engine   string `json:"engine"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Detail   string `json:"detail,omitempty"`
}

// FileResult is everything the engine learned about one file.
type FileResult struct {
	Path       string          `json:"path"`
	Size       int64           `json:"size"`
	Verdict    Verdict         `json:"verdict"`
	Detections []Detection     `json:"detections,omitempty"`
	Sums       hashutil.Sums   `json:"hashes"`
	PEScore    int             `json:"pe_score,omitempty"`
	PESeverity string          `json:"pe_severity,omitempty"`
	DurationMS int64           `json:"duration_ms"`
	Err        string          `json:"error,omitempty"`
	Reputation *ReputationInfo `json:"reputation,omitempty"`

	// ScanErrors records engines that failed to complete. A failure is not a
	// detection: treating one as a detection would report every unscannable
	// file as infected, which is the worst possible failure mode for an
	// antivirus product.
	ScanErrors []string `json:"scan_errors,omitempty"`
	// SignatureOK counts the signature engines (ClamAV, YARA) that completed
	// successfully, so the verdict can tell "nothing found" apart from
	// "nothing looked".
	SignatureOK int `json:"signature_engines_ok,omitempty"`
}

// Summary aggregates a tree scan.
type Summary struct {
	Roots        []string `json:"roots"`
	FilesScanned int64    `json:"files_scanned"`
	Malicious    int64    `json:"malicious"`
	Suspicious   int64    `json:"suspicious"`
	Clean        int64    `json:"clean"`
	Errors       int64    `json:"errors"`
	Skipped      int64    `json:"skipped"`
	BytesScanned int64    `json:"bytes_scanned"`
	DurationMS   int64    `json:"duration_ms"`
}

// Engine holds the configured detection backends.
type Engine struct {
	cfg  *config.Config
	clam *clamd.Client
	yara *yarascan.Scanner
	rep  *ReputationClient
	// yaraWarned limits the YARA failure warning to once per process.
	yaraWarned atomic.Bool

	// probeMu/lastProbe single-flight the clamd health check while the
	// daemon is latched down, so N workers do not fire N simultaneous pings.
	probeMu   sync.Mutex
	lastProbe time.Time
}

// probeInterval is how often the engine re-checks a latched-down clamd.
const probeInterval = 15 * time.Second

// New builds an engine from cfg. Backends that are disabled or missing are
// left nil and simply skipped, so a partial install still scans.
func New(cfg *config.Config) *Engine {
	e := &Engine{cfg: cfg}
	if e.cfg.ClamAV.Enabled {
		c := clamd.New(cfg.ClamAV.ClamdAddress, cfg.ClamTimeout())
		e.clam = c
	}
	if cfg.YARA.Enabled {
		ys := &yarascan.Scanner{
			Binary:   cfg.YARA.Binary,
			Compiler: cfg.YARA.Compiler,
			Rules:    cfg.YARA.RulesDir,
			Timeout:  cfg.YaraTimeout(),
		}
		if cr := cfg.YARA.CompiledRules; cr != "" {
			if _, err := os.Stat(cr); err == nil {
				ys.Rules, ys.Compiled = cr, true
			}
		}
		e.yara = ys
	}
	if cfg.Reputation.Enabled {
		e.rep = NewReputationClient(cfg.Reputation.APIURL, cfg.Reputation.AuthKey,
			time.Duration(cfg.Reputation.TimeoutSec)*time.Second)
	}
	return e
}

// BackendStatus reports which detection sources are actually usable, so the
// UI can show a degraded install instead of silently under-protecting.
type BackendStatus struct {
	ClamdReachable bool   `json:"clamd_reachable"`
	ClamdVersion   string `json:"clamd_version,omitempty"`
	ClamdError     string `json:"clamd_error,omitempty"`
	YaraAvailable  bool   `json:"yara_available"`
	YaraRules      string `json:"yara_rules,omitempty"`
	YaraRuleCount  int    `json:"yara_rule_count,omitempty"`
	YaraError      string `json:"yara_error,omitempty"`
	Heuristics     bool   `json:"heuristics"`
	Reputation     bool   `json:"reputation"`
}

func (e *Engine) Status(ctx context.Context) BackendStatus {
	var s BackendStatus
	s.Heuristics = e.cfg.Heuristics.Enabled
	s.Reputation = e.rep != nil
	if e.clam != nil {
		if v, err := e.clam.Version(); err != nil {
			s.ClamdError = err.Error()
		} else {
			s.ClamdReachable = true
			s.ClamdVersion = strings.TrimSpace(v)
		}
	}
	if e.yara != nil {
		if !e.yara.Available() {
			s.YaraError = "yara binary or rule set not found"
		} else if err := e.yara.Validate(); err != nil {
			// Report the rule set as broken rather than as available: a rule
			// set that fails to load detects nothing at all.
			s.YaraError = err.Error()
		} else {
			s.YaraAvailable = true
			s.YaraRules = e.yara.Rules
			s.YaraRuleCount = e.yara.RuleCount()
		}
	}
	return s
}

// ReloadClamAV asks a running clamd to re-read its signature database, which
// is how a freshclam update takes effect without dropping protection.
func (e *Engine) ReloadClamAV() error {
	if e.clam == nil {
		return errors.New("clamav is disabled in the configuration")
	}
	return e.clam.Reload()
}

// CompileYARA pre-compiles the rule set into a single file for faster startup.
func (e *Engine) CompileYARA() error {
	if e.yara == nil {
		return errors.New("yara is disabled in the configuration")
	}
	return e.yara.Compile(e.cfg.YARA.RulesDir, e.cfg.YARA.CompiledRules)
}

// ScanFile runs every enabled backend against a single file.
func (e *Engine) ScanFile(ctx context.Context, path string) *FileResult {
	start := time.Now()
	res := &FileResult{Path: path}
	defer func() { res.DurationMS = time.Since(start).Milliseconds() }()

	st, err := fileio.Stat(path)
	if err != nil {
		res.Verdict, res.Err = VerdictError, err.Error()
		return res
	}
	res.Size = st.Size()

	if max := e.cfg.MaxFileBytes(); max > 0 && res.Size > max {
		res.Verdict = VerdictSkipped
		res.Err = fmt.Sprintf("exceeds scan size limit (%d MB)", e.cfg.Scan.MaxFileSizeMB)
		return res
	}
	if e.cfg.IsExcluded(path) {
		res.Verdict = VerdictSkipped
		res.Err = "path is excluded"
		return res
	}

	sums, _, err := hashutil.File(path, 0)
	if err != nil {
		res.Verdict, res.Err = VerdictError, err.Error()
		return res
	}
	res.Sums = sums

	e.scanClamAV(ctx, path, res)
	e.scanHeuristics(path, res)

	// YARA is the slowest source, so it runs last and is skipped once the
	// file is already condemned.
	if res.Verdict != VerdictMalicious {
		e.scanYARA(ctx, path, res)
	}
	if e.rep != nil && sums.SHA256 != "" {
		if info, err := e.rep.Lookup(ctx, sums.SHA256); err == nil && info != nil {
			res.Reputation = info
			if info.Malicious {
				res.Detections = append(res.Detections, Detection{
					Engine: "reputation", Name: info.Signature, Severity: "high",
					Detail: "hash is known to MalwareBazaar",
				})
			}
		}
	}

	res.Verdict = reduce(res)
	// Coverage honesty: if no signature engine completed, the file was not
	// truly scanned. Report it as an error so it is counted (and warned
	// about) rather than presented as a clean bill of health. YARA disabled
	// by configuration does not count as a failure; it reduces what "clean"
	// means, which status surfaces separately.
	if res.Verdict == VerdictClean && res.SignatureOK == 0 && e.signatureEnginesConfigured() {
		res.Verdict = VerdictError
		if res.Err == "" {
			res.Err = "no signature engine scanned this file"
		}
	}
	return res
}

// signatureEnginesConfigured reports whether any signature source is switched
// on in the configuration, as opposed to merely being broken at runtime.
func (e *Engine) signatureEnginesConfigured() bool {
	if e.cfg.ClamAV.Enabled || e.cfg.YARA.Enabled {
		return true
	}
	return false
}

func (e *Engine) scanClamAV(ctx context.Context, path string, res *FileResult) {
	if e.clam == nil {
		return
	}
	// While the daemon is latched down, one worker at a time probes it (at
	// most every probeInterval) so a dead clamd cannot trigger a clamscan
	// process per file across every worker.
	if e.clam.IsDown() {
		e.probeDaemon(ctx, path, res)
		return
	}

	sr, err := e.clam.ScanFile(path)
	switch {
	case err == nil:
		e.clam.SetDown(false)
		res.SignatureOK++
		if sr.Infected {
			res.Detections = append(res.Detections, Detection{
				Engine: "clamav", Name: sr.Signature, Severity: "high",
			})
		}
		return
	case isUnreachable(err):
		logx.L().Warn("clamd unreachable, falling back to clamscan",
			"path", path, "err", err)
		e.clam.SetDown(true)
		e.probeDaemon(ctx, path, res)
	default:
		// The daemon answered but could not scan: record a failure, not a
		// detection.
		res.ScanErrors = append(res.ScanErrors, "clamav: "+err.Error())
	}
}

// probeDaemon runs the clamscan fallback for this file and, once
// probeInterval has passed since the last probe, checks whether clamd is back
// so coverage can resume. The single-flight gate keeps N workers from
// launching N clamscan health checks simultaneously.
func (e *Engine) probeDaemon(ctx context.Context, path string, res *FileResult) {
	if e.clamAvailabilityProbe() {
		if e.clam.Ping() == nil {
			e.clam.SetDown(false)
			logx.L().Info("clamd is answering again; resuming daemon scans")
			sr, err := e.clam.ScanFile(path)
			if err == nil {
				res.SignatureOK++
				if sr.Infected {
					res.Detections = append(res.Detections, Detection{
						Engine: "clamav", Name: sr.Signature, Severity: "high",
					})
				}
				return
			}
			logx.L().Warn("clamd flapped during recovery", "err", err)
			e.clam.SetDown(true)
		}
	}
	e.scanClamscanFallback(ctx, path, res)
}

// clamAvailabilityProbe is the single-flight gate: returns true for the one
// caller allowed to health-check the daemon now.
func (e *Engine) clamAvailabilityProbe() bool {
	e.probeMu.Lock()
	defer e.probeMu.Unlock()
	if time.Since(e.lastProbe) < probeInterval {
		return false
	}
	e.lastProbe = time.Now()
	return true
}

func isUnreachable(err error) bool {
	return err != nil && (strings.Contains(err.Error(), clamd.ErrNotRunning.Error()) ||
		strings.Contains(err.Error(), "connection refused"))
}

// scanClamscanFallback shells out to clamscan.exe when clamd is down. It costs
// a database load per invocation, so it is a degraded mode, not the default.
func (e *Engine) scanClamscanFallback(ctx context.Context, path string, res *FileResult) {
	if !e.cfg.ClamAV.FallbackToClamscan {
		return
	}
	bin := e.cfg.ClamAV.ClamscanPath
	if bin == "" {
		return
	}
	if _, err := os.Stat(bin); err != nil {
		return
	}
	args := []string{"--no-summary", "--infected", "--stdout"}
	if db := e.cfg.ClamAV.DatabaseDir; db != "" {
		args = append(args, "--database="+db)
	}
	args = append(args, path)

	cctx, cancel := context.WithTimeout(ctx, e.cfg.ClamTimeout())
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, args...)
	procattr.HideConsole(cmd)
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err == nil {
		res.SignatureOK++ // exit 0: scanned and clean
		return
	}
	// clamscan exits 1 when it found something, and higher codes for errors
	// such as a missing signature database.
	if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1 {
		res.SignatureOK++
		sig := parseClamscanSignature(text)
		res.Detections = append(res.Detections, Detection{
			Engine: "clamav", Name: sig, Severity: "high", Detail: "via clamscan fallback",
		})
		return
	}
	res.ScanErrors = append(res.ScanErrors, "clamscan: "+firstLineOf(text, err))
}

// firstLineOf condenses tool output into one reportable line.
func firstLineOf(out string, fallback error) string {
	for _, line := range strings.Split(out, "\n") {
		if s := strings.TrimSpace(line); s != "" {
			return s
		}
	}
	if fallback != nil {
		return fallback.Error()
	}
	return "unknown error"
}

// parseClamscanSignature pulls "Signature FOUND" out of clamscan's output.
func parseClamscanSignature(out string) string {
	idx := strings.Index(out, " FOUND")
	if idx < 0 {
		return "unknown"
	}
	line := out[:idx]
	if nl := strings.LastIndexAny(line, "\r\n"); nl >= 0 {
		line = line[nl+1:]
	}
	if c := strings.Index(line, ": "); c >= 0 {
		line = line[c+2:]
	}
	return strings.TrimSpace(line)
}

func (e *Engine) scanYARA(ctx context.Context, path string, res *FileResult) {
	if e.yara == nil || !e.yara.Available() {
		return
	}
	matches, err := e.yara.ScanFile(path)
	if err != nil {
		// A failing YARA is a real loss of coverage, so it is reported at
		// warn level rather than buried in debug output. The latch keeps a
		// broken rule set from flooding the log during a full-disk scan.
		if e.yaraWarned.CompareAndSwap(false, true) {
			logx.L().Warn("yara scanning is failing; files are being scanned without rule coverage",
				"err", err)
		}
		res.ScanErrors = append(res.ScanErrors, "yara: "+err.Error())
		return
	}
	res.SignatureOK++
	for _, m := range matches {
		res.Detections = append(res.Detections, Detection{
			Engine: "yara", Name: m.Rule, Severity: "high",
		})
	}
}

func (e *Engine) scanHeuristics(path string, res *FileResult) {
	if !e.cfg.Heuristics.Enabled {
		return
	}
	pr, err := pescan.AnalyseFile(path)
	if err != nil || pr == nil || !pr.IsPE {
		return
	}
	res.PEScore = pr.Score
	res.PESeverity = pr.Severity()
	if pr.Score < e.cfg.Heuristics.ReportThreshold {
		return
	}
	detail := fmt.Sprintf("PE heuristic score %d", pr.Score)
	if pr.Packer != "" {
		detail += ", packer: " + pr.Packer
	}
	res.Detections = append(res.Detections, Detection{
		Engine: "heuristic", Name: "Suspicious.PE.Heuristics",
		Severity: pr.Severity(), Detail: detail,
	})
}

// reduce turns the collected detections into one verdict.
//
// The ordering matters. A named signature, rule or reputation hit is
// malicious. A heuristic hit alone is only suspicious, because heuristics are
// the layer most likely to be wrong. Crucially, an engine *failure* is never
// a detection: if nothing matched and no signature engine managed to complete,
// the honest answer is "unknown", not "clean" and certainly not "malicious".
func reduce(res *FileResult) Verdict {
	for _, d := range res.Detections {
		switch d.Engine {
		case "clamav", "yara", "reputation":
			return VerdictMalicious
		}
	}
	for _, d := range res.Detections {
		switch d.Severity {
		case "high", "medium", "low":
			return VerdictSuspicious
		}
	}
	if res.Err != "" {
		return VerdictError
	}
	// Nothing was found, but nothing examined the file either.
	if len(res.ScanErrors) > 0 && res.SignatureOK == 0 {
		return VerdictError
	}
	return VerdictClean
}

// ScanTree walks roots concurrently and reports every file through onResult.
// onResult may be nil. The returned Summary counts everything seen.
func (e *Engine) ScanTree(ctx context.Context, roots []string, onResult func(*FileResult)) (*Summary, error) {
	start := time.Now()
	sum := &Summary{Roots: roots}

	workers := e.cfg.Scan.Concurrency
	if workers < 1 {
		workers = 1
	}
	jobs := make(chan string, workers*4)

	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		errs []error
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range jobs {
				if ctx.Err() != nil {
					return
				}
				r := e.ScanFile(ctx, path)
				if onResult != nil {
					onResult(r)
				}
				mu.Lock()
				switch r.Verdict {
				case VerdictMalicious:
					sum.Malicious++
				case VerdictSuspicious:
					sum.Suspicious++
				case VerdictClean:
					sum.Clean++
				case VerdictSkipped:
					sum.Skipped++
				case VerdictError:
					sum.Errors++
				}
				sum.FilesScanned++
				if r.Verdict != VerdictSkipped {
					sum.BytesScanned += r.Size
				}
				mu.Unlock()
			}
		}()
	}

	walkErr := e.walk(ctx, roots, func(path string) {
		select {
		case jobs <- path:
		case <-ctx.Done():
		}
	})
	close(jobs)
	wg.Wait()

	sum.DurationMS = time.Since(start).Milliseconds()
	if walkErr != nil {
		errs = append(errs, walkErr)
	}
	if len(errs) > 0 {
		return sum, errs[0]
	}
	return sum, nil
}

// walk feeds every candidate file under roots to fn.
func (e *Engine) walk(ctx context.Context, roots []string, fn func(string)) error {
	var firstErr error
	for _, root := range roots {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				// Unreadable directories are normal (system dirs, ACLs);
				// note and continue rather than aborting the whole scan.
				if firstErr == nil {
					firstErr = err
				}
				return nil
			}
			if d.IsDir() {
				if e.cfg.IsExcluded(path) {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			fn(path)
			return nil
		})
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
