package gui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"avsuite/internal/desktop"
	"avsuite/internal/engine"
	"avsuite/internal/events"
	"avsuite/internal/logx"
	"avsuite/internal/virustotal"
)

// maxFindings caps how many findings one scan keeps for the dashboard. A scan
// of a malware corpus could otherwise hold every result in memory.
const maxFindings = 1000

// scanner runs one on-demand scan at a time and keeps the last one around
// for the dashboard.
type scanner struct {
	app *App

	mu   sync.Mutex
	job  *scanJob
	seq  int
	done chan struct{}
	// queued holds custom-scan paths that arrived while a scan was running.
	// Explorer launches "Scan with AVSuite" once per selected file, so a
	// multi-file selection arrives as a burst of separate requests.
	queued []string
}

type scanJob struct {
	ID       int       `json:"id"`
	Kind     string    `json:"kind"`
	Roots    []string  `json:"roots"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitzero"`
	Running  bool      `json:"running"`
	Cancel   bool      `json:"cancelled,omitempty"`
	Error    string    `json:"error,omitempty"`

	files, bytes, errs atomic.Int64
	current            atomic.Value // string

	findingsMu sync.Mutex
	findings   []*Finding
	dropped    int

	summary *engine.Summary
	cancel  context.CancelFunc
	source  string
}

// Finding is one malicious or suspicious file from a scan.
type Finding struct {
	Path        string             `json:"path"`
	Verdict     engine.Verdict     `json:"verdict"`
	Detections  []engine.Detection `json:"detections"`
	SHA256      string             `json:"sha256"`
	Size        int64              `json:"size"`
	Quarantined bool               `json:"quarantined,omitempty"`
	EntryID     string             `json:"entry_id,omitempty"`
	Error       string             `json:"error,omitempty"`

	// The VirusTotal second opinion, filled in from its cache when the
	// snapshot is taken, so a finding always shows the latest answer.
	VirusTotal *virustotal.Report `json:"virustotal,omitempty"`
	VTPending  bool               `json:"virustotal_pending,omitempty"`
}

// ScanSnapshot is the dashboard's view of a scan.
type ScanSnapshot struct {
	ID         int             `json:"id"`
	Kind       string          `json:"kind"`
	Roots      []string        `json:"roots"`
	Started    time.Time       `json:"started"`
	Finished   time.Time       `json:"finished,omitzero"`
	Running    bool            `json:"running"`
	Cancelled  bool            `json:"cancelled,omitempty"`
	Error      string          `json:"error,omitempty"`
	Files      int64           `json:"files"`
	Bytes      int64           `json:"bytes"`
	Errors     int64           `json:"errors"`
	Current    string          `json:"current,omitempty"`
	Threats    int             `json:"threats"`
	Findings   []*Finding      `json:"findings,omitempty"`
	Dropped    int             `json:"findings_dropped,omitempty"`
	Summary    *engine.Summary `json:"summary,omitempty"`
	ElapsedMS  int64           `json:"elapsed_ms"`
	AutoAction bool            `json:"auto_quarantine"`
}

func (s *scanner) snapshot(withFindings bool) *ScanSnapshot {
	s.mu.Lock()
	j := s.job
	s.mu.Unlock()
	if j == nil {
		return nil
	}
	cfg, _ := s.app.current()
	snap := &ScanSnapshot{
		ID: j.ID, Kind: j.Kind, Roots: j.Roots, Started: j.Started,
		Files: j.files.Load(), Bytes: j.bytes.Load(), Errors: j.errs.Load(),
		AutoAction: cfg.Quarantine.AutoQuarantine,
	}
	if c, ok := j.current.Load().(string); ok {
		snap.Current = c
	}
	s.mu.Lock()
	snap.Running, snap.Finished, snap.Cancelled, snap.Error = j.Running, j.Finished, j.Cancel, j.Error
	snap.Summary = j.summary
	s.mu.Unlock()
	end := time.Now()
	if !snap.Running && !snap.Finished.IsZero() {
		end = snap.Finished
	}
	snap.ElapsedMS = end.Sub(j.Started).Milliseconds()

	j.findingsMu.Lock()
	snap.Threats = len(j.findings) + j.dropped
	if withFindings {
		snap.Findings = make([]*Finding, len(j.findings))
		for i, f := range j.findings {
			c := *f
			snap.Findings[i] = &c
		}
		snap.Dropped = j.dropped
	}
	j.findingsMu.Unlock()
	for _, f := range snap.Findings {
		f.VirusTotal, f.VTPending = s.app.vt.report(f.SHA256)
	}
	return snap
}

var errScanRunning = errors.New("a scan is already running")

// start begins a scan. kind is quick, full or custom; custom needs roots.
func (s *scanner) start(kind string, roots []string, source string) (*ScanSnapshot, error) {
	switch kind {
	case "quick":
		roots = desktop.QuickScanPaths()
	case "full":
		roots = desktop.FixedDrives()
	case "custom":
		var clean []string
		for _, r := range roots {
			r = strings.TrimSpace(strings.Trim(strings.TrimSpace(r), `"`))
			if r == "" {
				continue
			}
			abs, err := filepath.Abs(r)
			if err != nil {
				return nil, err
			}
			if _, err := os.Stat(abs); err != nil {
				return nil, fmt.Errorf("cannot scan %s: %w", r, err)
			}
			clean = append(clean, abs)
		}
		roots = clean
	default:
		return nil, fmt.Errorf("unknown scan type %q", kind)
	}
	if len(roots) == 0 {
		return nil, errors.New("nothing to scan")
	}

	s.mu.Lock()
	if s.job != nil && s.job.Running {
		if kind == "custom" {
			s.queued = append(s.queued, roots...)
			s.mu.Unlock()
			logx.L().Info("scan queued", "roots", roots)
			return s.snapshot(true), nil
		}
		s.mu.Unlock()
		return nil, errScanRunning
	}
	s.seq++
	ctx, cancel := context.WithCancel(context.Background())
	j := &scanJob{ID: s.seq, Kind: kind, Roots: roots, Started: time.Now(), Running: true, cancel: cancel, source: source}
	s.job = j
	s.done = make(chan struct{})
	done := s.done
	s.mu.Unlock()

	logx.L().Info("scan started", "kind", kind, "roots", roots)
	s.app.changed()
	go s.run(ctx, j, done)
	return s.snapshot(true), nil
}

func (s *scanner) run(ctx context.Context, j *scanJob, done chan struct{}) {
	defer close(done)
	cfg, eng := s.app.current()
	auto := cfg.Quarantine.AutoQuarantine

	onResult := func(r *engine.FileResult) {
		j.files.Add(1)
		if r.Verdict != engine.VerdictSkipped {
			j.bytes.Add(r.Size)
		}
		if r.Verdict == engine.VerdictError {
			j.errs.Add(1)
		}
		j.current.Store(r.Path)
		if r.Verdict != engine.VerdictMalicious && r.Verdict != engine.VerdictSuspicious {
			return
		}
		f := &Finding{Path: r.Path, Verdict: r.Verdict, Detections: r.Detections, SHA256: r.Sums.SHA256, Size: r.Size}
		// Same rule as the real-time monitor: only a named signature or rule
		// hit is moved automatically; heuristic-only suspicion is reported.
		if auto && r.Verdict == engine.VerdictMalicious && len(r.Detections) > 0 {
			s.quarantineFinding(f)
		}
		s.app.record(events.Event{
			Kind: events.KindDetection, Level: events.LevelAlert, Source: j.source, Path: r.Path,
			Title: verdictTitle(r.Verdict) + " " + baseName(r.Path), Detail: detectionNames(r),
		})
		j.findingsMu.Lock()
		if len(j.findings) < maxFindings {
			j.findings = append(j.findings, f)
		} else {
			j.dropped++
		}
		j.findingsMu.Unlock()
		s.app.vt.autoCheck(f.SHA256, nil)
	}

	sum, err := eng.ScanTree(ctx, j.Roots, onResult)

	s.mu.Lock()
	j.Running = false
	j.Finished = time.Now()
	j.summary = sum
	j.Cancel = ctx.Err() != nil
	// A walk error is usually one unreadable directory, which ScanTree has
	// already stepped over; only report it when nothing at all was scanned.
	if err != nil && !j.Cancel && (sum == nil || sum.FilesScanned == 0) {
		j.Error = err.Error()
	}
	s.mu.Unlock()

	threats := int64(0)
	var files, errs, dur int64
	if sum != nil {
		threats = sum.Malicious + sum.Suspicious
		files, errs, dur = sum.FilesScanned, sum.Errors, sum.DurationMS
	}
	title := scanTitle(j.Kind) + " finished"
	level := events.LevelInfo
	switch {
	case j.Cancel:
		title = scanTitle(j.Kind) + " stopped"
	case threats > 0:
		level = events.LevelAlert
	case errs > 0 || j.Error != "":
		level = events.LevelWarn
	}
	detail := fmt.Sprintf("%d files, %d threat%s", files, threats, plural(int(threats)))
	if errs > 0 {
		detail += fmt.Sprintf(", %d could not be scanned", errs)
	}
	if j.Error != "" {
		detail += ": " + j.Error
	}
	s.app.record(events.Event{
		Kind: events.KindScan, Level: level, Source: j.source, Title: title, Detail: detail,
		Path: strings.Join(j.Roots, "; "), Files: files, Threats: threats, Errors: errs, DurationMS: dur,
	})
	logx.L().Info("scan finished", "kind", j.Kind, "files", files, "threats", threats, "cancelled", j.Cancel)

	s.mu.Lock()
	next := s.queued
	s.queued = nil
	s.mu.Unlock()
	if len(next) > 0 && !j.Cancel {
		go func() {
			if _, err := s.start("custom", next, j.source); err != nil {
				logx.L().Warn("queued scan", "err", err)
			}
		}()
	}

	if !j.Cancel {
		if threats > 0 {
			s.app.notify("AVSuite found "+fmt.Sprint(threats)+" threat"+plural(int(threats)),
				"Open AVSuite to review what the "+strings.ToLower(scanTitle(j.Kind))+" found.", events.LevelAlert)
		} else {
			s.app.notify(scanTitle(j.Kind)+" complete", fmt.Sprintf("No threats found in %d files.", files), events.LevelInfo)
		}
	}
}

func scanTitle(kind string) string {
	switch kind {
	case "quick":
		return "Quick scan"
	case "full":
		return "Full scan"
	}
	return "Custom scan"
}

func (s *scanner) cancel() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.job != nil && s.job.Running {
		s.job.cancel()
	}
}

func (s *scanner) wait(d time.Duration) {
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(d):
	}
}

// quarantineFinding moves one finding into the vault and records the result
// on the finding itself.
func (s *scanner) quarantineFinding(f *Finding) {
	name, eng, sev := "unnamed detection", "heuristics", "medium"
	if len(f.Detections) > 0 {
		name, eng, sev = f.Detections[0].Name, f.Detections[0].Engine, f.Detections[0].Severity
	}
	entry, err := s.app.vault.Quarantine(f.Path, name, eng, sev)
	if entry != nil {
		f.Quarantined, f.EntryID = true, entry.ID
		s.app.record(events.Event{Kind: events.KindQuarantine, Source: "gui", Path: f.Path,
			Title: "Quarantined " + baseName(f.Path), Detail: entry.ID})
	}
	if err != nil {
		f.Error = err.Error()
	}
}

// quarantine moves findings of the current scan into the vault: the one at
// path, or every malicious one when path is empty.
func (s *scanner) quarantine(path string) (int, error) {
	s.mu.Lock()
	j := s.job
	s.mu.Unlock()
	if j == nil {
		return 0, errors.New("no scan results")
	}
	j.findingsMu.Lock()
	var todo []*Finding
	for _, f := range j.findings {
		if f.Quarantined {
			continue
		}
		if path == "" && f.Verdict == engine.VerdictMalicious || path != "" && f.Path == path {
			todo = append(todo, f)
		}
	}
	j.findingsMu.Unlock()
	if len(todo) == 0 {
		if path != "" {
			return 0, errors.New("that file is not in the scan results")
		}
		return 0, nil
	}
	n := 0
	var firstErr error
	for _, f := range todo {
		j.findingsMu.Lock()
		s.quarantineFinding(f)
		ok, ferr := f.Quarantined, f.Error
		j.findingsMu.Unlock()
		if ok {
			n++
		}
		if ferr != "" && firstErr == nil {
			firstErr = errors.New(ferr)
		}
	}
	return n, firstErr
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 && i < len(p)-1 {
		return p[i+1:]
	}
	return p
}
