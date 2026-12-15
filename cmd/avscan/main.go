// Command avscan is the on-demand scanner and vault manager for AVSuite.
//
// It is deliberately a plain console program: the tray UI, the installer and
// the real-time monitor all shell out to it, and its exit code is meaningful
// (0 clean, 1 threat found, 2 error) so it can drive scripts and the Windows
// Explorer context menu.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"avsuite/internal/config"
	"avsuite/internal/engine"
	"avsuite/internal/events"
	"avsuite/internal/hashutil"
	"avsuite/internal/logx"
	"avsuite/internal/monitor"
	"avsuite/internal/paths"
	"avsuite/internal/quarantine"
	"avsuite/internal/virustotal"
)

// version is stamped at build time via -ldflags "-X main.version=...".
// It must be a var: -X cannot override a const, and a const silently keeps
// the placeholder value in release builds.
var version = "0.3.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "scan":
		os.Exit(cmdScan(os.Args[2:]))
	case "status":
		os.Exit(cmdStatus(os.Args[2:]))
	case "quarantine":
		os.Exit(cmdQuarantine(os.Args[2:]))
	case "update-db":
		os.Exit(cmdUpdateDB(os.Args[2:]))
	case "monitor":
		os.Exit(cmdMonitor(os.Args[2:]))
	case "compile-rules":
		os.Exit(cmdCompileRules(os.Args[2:]))
	case "config":
		os.Exit(cmdConfig(os.Args[2:]))
	case "vt":
		os.Exit(cmdVT(os.Args[2:]))
	case "version", "-v", "--version":
		fmt.Printf("avscan %s\n", version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `avscan - AVSuite scanner

Usage:
  avscan scan [flags] <path>...     scan files or directories
  avscan monitor                    run real-time protection in the foreground
  avscan status                     show which detection engines are live
  avscan quarantine list            list vaulted files
  avscan quarantine restore <id> [dest]
  avscan quarantine delete <id>
  avscan quarantine verify <id>
  avscan update-db                  refresh the ClamAV signature database
  avscan compile-rules              pre-compile the YARA rule set
  avscan config                     print the active configuration path
  avscan vt <file|sha256>...        VirusTotal second opinion (sends the hash only)
  avscan version

Exit codes: 0 clean, 1 threat found, 2 error
`)
}

// loadConfig resolves the config file, honouring -config when supplied.
func loadConfig(path string) (*config.Config, error) {
	if path == "" {
		path = paths.ConfigFile()
	}
	if err := paths.EnsureDirs(); err != nil {
		return nil, err
	}
	return config.Load(path)
}

func ctxWithSignals() (context.Context, context.CancelFunc) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	return ctx, cancel
}

func cmdScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	var (
		asJSON     = fs.Bool("json", false, "emit one JSON object per finding, plus a summary line")
		doQuar     = fs.Bool("quarantine", false, "quarantine detections (overrides config)")
		noQuar     = fs.Bool("no-quarantine", false, "never quarantine, report only")
		quiet      = fs.Bool("quiet", false, "only report findings and the summary")
		cfgPath    = fs.String("config", "", "path to config file")
		verbose    = fs.Bool("verbose", false, "debug logging")
		concurrent = fs.Int("concurrency", 0, "override worker count")
		pause      = fs.Bool("pause", false, "wait for Enter before exiting (used by the Explorer context menu)")
		source     = fs.String("source", "cli", "who started the scan, as shown in the dashboard history (cli, scheduled)")
	)
	fs.Parse(args)

	roots := fs.Args()
	if len(roots) == 0 {
		fmt.Fprintln(os.Stderr, "scan: at least one path is required")
		return 2
	}
	for i, r := range roots {
		abs, err := filepath.Abs(r)
		if err != nil {
			fmt.Fprintf(os.Stderr, "scan: resolving %q: %v\n", r, err)
			return 2
		}
		if _, err := os.Stat(abs); err != nil {
			fmt.Fprintf(os.Stderr, "scan: %v\n", err)
			return 2
		}
		roots[i] = abs
	}

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan: %v\n", err)
		return 2
	}
	if *concurrent > 0 {
		cfg.Scan.Concurrency = *concurrent
	}
	logx.Setup(cfg.Logging.Dir, *verbose)

	eng := engine.New(cfg)
	vault, err := quarantine.Open(cfg.Quarantine.Dir, paths.KeyFile())
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan: opening quarantine: %v\n", err)
		return 2
	}

	quarantineEnabled := cfg.Quarantine.AutoQuarantine || *doQuar
	if *noQuar {
		quarantineEnabled = false
	}

	ctx, cancel := ctxWithSignals()
	defer cancel()

	var enc *json.Encoder
	if *asJSON {
		enc = json.NewEncoder(os.Stdout)
	}

	onResult := func(r *engine.FileResult) {
		if r.Verdict != engine.VerdictMalicious && r.Verdict != engine.VerdictSuspicious {
			return
		}
		if enc != nil {
			enc.Encode(r)
			return
		}
		recordDetection(r, *source)
		printFinding(r)
		if quarantineEnabled && r.Verdict == engine.VerdictMalicious {
			det := r.Detections[0]
			entry, qerr := vault.Quarantine(r.Path, det.Name, det.Engine, det.Severity)
			if qerr != nil {
				fmt.Fprintf(os.Stderr, "  ! quarantine failed: %v\n", qerr)
			} else {
				fmt.Printf("  -> quarantined as %s\n", entry.ID)
				events.Append(paths.DataDir(), events.Event{Kind: events.KindQuarantine, Source: *source,
					Path: r.Path, Title: "Quarantined " + filepath.Base(r.Path), Detail: entry.ID})
			}
		}
	}

	if !*quiet && !*asJSON {
		fmt.Printf("Scanning %d path(s) with %d workers\n", len(roots), cfg.Scan.Concurrency)
	}

	sum, err := eng.ScanTree(ctx, roots, onResult)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan: %v\n", err)
	}

	if *asJSON {
		enc.Encode(map[string]any{"summary": sum})
	} else {
		printSummary(sum)
	}
	recordScan(sum, roots, *source, ctx.Err() != nil)
	if *pause {
		fmt.Print("\nPress Enter to close...")
		bufio.NewReader(os.Stdin).ReadString('\n')
	}
	if sum.Malicious > 0 || sum.Suspicious > 0 {
		return 1
	}
	return 0
}

// recordDetection and recordScan write to the activity log the dashboard
// reads, so a scheduled or context-menu scan shows up in its history.
func recordDetection(r *engine.FileResult, source string) {
	names := make([]string, 0, len(r.Detections))
	for _, d := range r.Detections {
		names = append(names, d.Name)
	}
	title := "Suspicious file " + filepath.Base(r.Path)
	if r.Verdict == engine.VerdictMalicious {
		title = "Threat found in " + filepath.Base(r.Path)
	}
	events.Append(paths.DataDir(), events.Event{Kind: events.KindDetection, Level: events.LevelAlert,
		Source: source, Path: r.Path, Title: title, Detail: strings.Join(names, ", ")})
}

func recordScan(s *engine.Summary, roots []string, source string, cancelled bool) {
	if s == nil {
		return
	}
	threats := s.Malicious + s.Suspicious
	title := "Scan finished"
	if source == "scheduled" {
		title = "Scheduled scan finished"
	}
	if cancelled {
		title = strings.Replace(title, "finished", "stopped", 1)
	}
	level := events.LevelInfo
	switch {
	case threats > 0:
		level = events.LevelAlert
	case s.Errors > 0:
		level = events.LevelWarn
	}
	detail := fmt.Sprintf("%d files, %d threat", s.FilesScanned, threats)
	if threats != 1 {
		detail += "s"
	}
	if s.Errors > 0 {
		detail += fmt.Sprintf(", %d could not be scanned", s.Errors)
	}
	events.Append(paths.DataDir(), events.Event{Kind: events.KindScan, Level: level, Source: source,
		Title: title, Detail: detail, Path: strings.Join(roots, "; "),
		Files: s.FilesScanned, Threats: threats, Errors: s.Errors, DurationMS: s.DurationMS})
}

func printFinding(r *engine.FileResult) {
	tag := "SUSPICIOUS"
	if r.Verdict == engine.VerdictMalicious {
		tag = "MALICIOUS "
	}
	var parts []string
	for _, d := range r.Detections {
		parts = append(parts, fmt.Sprintf("%s (%s)", d.Name, d.Engine))
	}
	fmt.Printf("[%s] %s\n", tag, r.Path)
	for _, p := range parts {
		fmt.Printf("             %s\n", p)
	}
	for _, d := range r.Detections {
		if d.Detail != "" {
			fmt.Printf("             %s\n", d.Detail)
		}
	}
	for _, e := range r.ScanErrors {
		fmt.Printf("             ! %s\n", e)
	}
	fmt.Printf("             sha256=%s\n", r.Sums.SHA256)
}

func printSummary(s *engine.Summary) {
	fmt.Printf("\nScanned %d files in %s (%.1f MB)\n",
		s.FilesScanned, (time.Duration(s.DurationMS) * time.Millisecond).Round(time.Millisecond),
		float64(s.BytesScanned)/(1<<20))
	fmt.Printf("  malicious  %d\n  suspicious %d\n  clean      %d\n  skipped    %d\n  errors     %d\n",
		s.Malicious, s.Suspicious, s.Clean, s.Skipped, s.Errors)
	// A file that no signature engine could examine is not a file that was
	// found clean, and saying nothing about it would overstate coverage.
	if s.Errors > 0 {
		fmt.Printf("\n  WARNING: %d file(s) could not be scanned. Run 'avscan status' to\n", s.Errors)
		fmt.Printf("  check whether clamd and the YARA rules are working.\n")
	}
}

func cmdStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to config file")
	asJSON := fs.Bool("json", false, "emit JSON")
	fs.Parse(args)

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "status: %v\n", err)
		return 2
	}
	logx.Setup(cfg.Logging.Dir, false)
	eng := engine.New(cfg)
	st := eng.Status(context.Background())

	if *asJSON {
		json.NewEncoder(os.Stdout).Encode(st)
	} else {
		fmt.Printf("avscan %s\n\n", version)
		fmt.Printf("  clamav daemon  %s\n", yesNo(st.ClamdReachable))
		if st.ClamdVersion != "" {
			fmt.Printf("                 %s\n", st.ClamdVersion)
		}
		if st.ClamdError != "" {
			fmt.Printf("                 %s\n", st.ClamdError)
		}
		fmt.Printf("  yara rules     %s", yesNo(st.YaraAvailable))
		if st.YaraAvailable {
			fmt.Printf(" (%d file(s) in %s)", st.YaraRuleCount, st.YaraRules)
		}
		fmt.Println()
		if st.YaraError != "" {
			fmt.Printf("                 %s\n", st.YaraError)
		}
		fmt.Printf("  heuristics     %s\n", yesNo(st.Heuristics))
		fmt.Printf("  reputation     %s\n", yesNo(st.Reputation))
		fmt.Printf("\n  config         %s\n", nonEmpty(*cfgPath, paths.ConfigFile()))
		fmt.Printf("  database       %s\n", cfg.ClamAV.DatabaseDir)
		fmt.Printf("  quarantine     %s\n", cfg.Quarantine.Dir)
	}
	if !st.ClamdReachable || st.YaraError != "" {
		return 1
	}
	return 0
}

func cmdQuarantine(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "quarantine: expected one of list, restore, delete, verify")
		return 2
	}
	sub, rest := args[0], args[1:]

	fs := flag.NewFlagSet("quarantine "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to config file")
	asJSON := fs.Bool("json", false, "emit JSON")
	fs.Parse(rest)

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "quarantine: %v\n", err)
		return 2
	}
	vault, err := quarantine.Open(cfg.Quarantine.Dir, paths.KeyFile())
	if err != nil {
		fmt.Fprintf(os.Stderr, "quarantine: %v\n", err)
		return 2
	}

	switch sub {
	case "list":
		entries := vault.List()
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(entries)
			return 0
		}
		if len(entries) == 0 {
			fmt.Println("quarantine is empty")
			return 0
		}
		for _, e := range entries {
			fmt.Printf("%s\n  %s\n  %s  %s  %s\n  %d bytes  %s\n",
				e.ID, e.OriginalPath, e.QuarantinedAt.Format(time.RFC3339),
				e.Engine, e.Detection, e.Size, e.SHA256)
		}
		return 0

	case "restore":
		if len(fs.Args()) < 1 {
			fmt.Fprintln(os.Stderr, "quarantine restore: an entry id is required")
			return 2
		}
		id := fs.Args()[0]
		dest := ""
		if len(fs.Args()) > 1 {
			dest = fs.Args()[1]
		}
		if err := vault.Restore(id, dest); err != nil {
			fmt.Fprintf(os.Stderr, "quarantine restore: %v\n", err)
			return 2
		}
		fmt.Printf("restored %s\n", id)
		return 0

	case "delete":
		if len(fs.Args()) < 1 {
			fmt.Fprintln(os.Stderr, "quarantine delete: an entry id is required")
			return 2
		}
		if err := vault.Delete(fs.Args()[0]); err != nil {
			fmt.Fprintf(os.Stderr, "quarantine delete: %v\n", err)
			return 2
		}
		fmt.Println("deleted")
		return 0

	case "verify":
		if len(fs.Args()) < 1 {
			fmt.Fprintln(os.Stderr, "quarantine verify: an entry id is required")
			return 2
		}
		if err := vault.Verify(fs.Args()[0]); err != nil {
			fmt.Fprintf(os.Stderr, "quarantine verify: %v\n", err)
			return 1
		}
		fmt.Println("ok")
		return 0
	}
	fmt.Fprintf(os.Stderr, "quarantine: unknown subcommand %q\n", sub)
	return 2
}

func cmdMonitor(args []string) int {
	fs := flag.NewFlagSet("monitor", flag.ExitOnError)
	var (
		cfgPath = fs.String("config", "", "path to config file")
		action  = fs.String("action", "", "override the monitor action: quarantine or report")
		verbose = fs.Bool("verbose", false, "debug logging")
	)
	fs.Parse(args)

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "monitor: %v\n", err)
		return 2
	}
	if *action != "" {
		cfg.Monitor.Action = *action
		cfg.NormaliseAction()
	}
	logx.Setup(cfg.Logging.Dir, *verbose)

	eng := engine.New(cfg)
	vault, err := quarantine.Open(cfg.Quarantine.Dir, paths.KeyFile())
	if err != nil {
		fmt.Fprintf(os.Stderr, "monitor: opening quarantine: %v\n", err)
		return 2
	}

	// Report the actual coverage before claiming to protect anything.
	st := eng.Status(context.Background())
	fmt.Printf("avscan %s - real-time protection\n", version)
	fmt.Printf("  clamav     %s\n", yesNo(st.ClamdReachable))
	if st.YaraError != "" {
		fmt.Printf("  yara       BROKEN: %s\n", st.YaraError)
	} else {
		fmt.Printf("  yara       %s\n", yesNo(st.YaraAvailable))
	}
	fmt.Printf("  heuristics %s\n", yesNo(st.Heuristics))
	fmt.Printf("  action     %s\n", cfg.Monitor.Action)
	if !st.ClamdReachable && !st.YaraAvailable {
		fmt.Fprintln(os.Stderr, "\nmonitor: no signature or rule engine is available; refusing to run and give a false sense of protection")
		return 1
	}

	mon := monitor.New(cfg, eng, vault)
	mon.OnEvent = func(ev monitor.Event) {
		if ev.Result == nil {
			return
		}
		r := ev.Result
		names := make([]string, 0, len(r.Detections))
		for _, d := range r.Detections {
			names = append(names, fmt.Sprintf("%s (%s)", d.Name, d.Engine))
		}
		fmt.Printf("[%s] %s\n", strings.ToUpper(string(r.Verdict)), r.Path)
		for _, n := range names {
			fmt.Printf("    %s\n", n)
		}
		switch {
		case ev.Quarantined:
			fmt.Printf("    quarantined as %s (restore with: avscan quarantine restore %s)\n", ev.EntryID, ev.EntryID)
		case ev.Error != "":
			fmt.Printf("    quarantine failed: %s\n", ev.Error)
		default:
			fmt.Printf("    left in place (action=report)\n")
		}
	}

	ctx, cancel := ctxWithSignals()
	defer cancel()
	if err := mon.Run(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "monitor: %v\n", err)
		return 2
	}
	return 0
}

func cmdUpdateDB(args []string) int {
	fs := flag.NewFlagSet("update-db", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to config file")
	timeout := fs.Duration("timeout", 15*time.Minute, "give up if freshclam has not finished by then")
	fs.Parse(args)

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "update-db: %v\n", err)
		return 2
	}
	bin := cfg.ClamAV.Freshclam
	if _, err := os.Stat(bin); err != nil {
		fmt.Fprintf(os.Stderr, "update-db: freshclam not found at %s\n", bin)
		return 2
	}
	if err := os.MkdirAll(cfg.ClamAV.DatabaseDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "update-db: %v\n", err)
		return 2
	}
	// freshclam has been seen to stall mid-download for good (0 bytes, no
	// timeout firing) when run by the installer, which then never finished.
	// Bound it; the freshclam service retries within two hours anyway.
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--datadir="+cfg.ClamAV.DatabaseDir, "--verbose")
	// freshclam's progress bar redraws one line with carriage returns and no
	// newline. Passed straight through, a whole download becomes a single
	// enormous "line", which crashes the installer's nsExec plugin (an access
	// violation in nsExec.dll). The orphaned freshclam then blocks on its full
	// output pipe, which looked like a download stalled at 0 bytes. Relay the
	// output line by line instead, with progress lines throttled.
	out, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Fprintf(os.Stderr, "update-db: %v\n", err)
		return 2
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "update-db: %v\n", err)
		return 2
	}
	relayDone := make(chan struct{})
	go func() {
		relayFreshclam(out, os.Stdout)
		close(relayDone)
	}()
	<-relayDone
	if err := cmd.Wait(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			fmt.Fprintf(os.Stderr, "update-db: freshclam did not finish within %s; stopped it\n", *timeout)
		} else {
			fmt.Fprintf(os.Stderr, "update-db: %v\n", err)
		}
		return 2
	}

	// A running daemon caches the old database, so tell it to reload.
	eng := engine.New(cfg)
	if st := eng.Status(context.Background()); st.ClamdReachable {
		if err := eng.ReloadClamAV(); err != nil {
			fmt.Fprintf(os.Stderr, "update-db: database updated but reload failed: %v\n", err)
		} else {
			fmt.Println("clamd reloaded")
		}
	}
	return 0
}

// relayFreshclam copies freshclam output to w one line at a time, treating a
// carriage return as a line end, showing at most one progress line every few
// seconds and capping line length.
func relayFreshclam(r io.Reader, w io.Writer) {
	const maxLine = 240
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	sc.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		for i, b := range data {
			if b == '\n' || b == '\r' {
				return i + 1, data[:i], nil
			}
		}
		if atEOF && len(data) > 0 {
			return len(data), data, nil
		}
		return 0, nil, nil
	})
	var lastProgress time.Time
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.Contains(line, "ETA:") {
			// Keep the final 100% line: it shows the size that arrived.
			done := strings.Contains(line, "ETA:    0.0s") || strings.Contains(line, "ETA: 0.0s")
			if !done && time.Since(lastProgress) < 3*time.Second {
				continue
			}
			lastProgress = time.Now()
		}
		if len(line) > maxLine {
			line = line[:maxLine] + "..."
		}
		fmt.Fprintln(w, line)
	}
}

func cmdCompileRules(args []string) int {
	fs := flag.NewFlagSet("compile-rules", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to config file")
	fs.Parse(args)

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "compile-rules: %v\n", err)
		return 2
	}
	eng := engine.New(cfg)
	if err := eng.CompileYARA(); err != nil {
		fmt.Fprintf(os.Stderr, "compile-rules: %v\n", err)
		return 2
	}
	fmt.Printf("compiled rules -> %s\n", cfg.YARA.CompiledRules)
	return 0
}

func cmdConfig(args []string) int {
	fs := flag.NewFlagSet("config", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to config file")
	fs.Parse(args)
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config: %v\n", err)
		return 2
	}
	p := nonEmpty(*cfgPath, paths.ConfigFile())
	fmt.Printf("%s\n\n", p)
	b, _ := os.ReadFile(p)
	os.Stdout.Write(b)
	_ = cfg
	return 0
}

func yesNo(b bool) string {
	if b {
		return "ok"
	}
	return "unavailable"
}

func nonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

// cmdVT asks VirusTotal about files or hashes. Only SHA-256 hashes are sent;
// a file argument is hashed locally. It shares the dashboard's cache and
// daily count, and waits out the per-minute limit rather than failing.
// Exit code 1 means VirusTotal's engines broadly agree a file is malicious.
func cmdVT(args []string) int {
	fs := flag.NewFlagSet("vt", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to config file")
	asJSON := fs.Bool("json", false, "print each report as JSON")
	fresh := fs.Bool("fresh", false, "ignore cached answers")
	fs.Parse(args)
	if fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "vt: give at least one file or SHA-256")
		return 2
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "vt: %v\n", err)
		return 2
	}
	if cfg.VirusTotal.APIKey == "" {
		fmt.Fprintln(os.Stderr, "vt: no API key. Add one under Settings > Detection engines, or set virustotal.api_key in "+nonEmpty(*cfgPath, paths.ConfigFile()))
		return 2
	}
	vc := cfg.VirusTotal
	client := virustotal.New(virustotal.Options{
		APIKey: vc.APIKey, BaseURL: vc.APIURL, PerMinute: vc.PerMinute, PerDay: vc.PerDay,
		Timeout:   time.Duration(vc.TimeoutSec) * time.Second,
		CachePath: filepath.Join(filepath.Dir(nonEmpty(*cfgPath, paths.ConfigFile())), "virustotal.json"),
	})
	ctx, cancel := ctxWithSignals()
	defer cancel()

	code := 0
	for _, arg := range fs.Args() {
		sha, label := strings.ToLower(arg), arg
		if !virustotal.ValidHash(sha) {
			sums, _, err := hashutil.File(arg, 0)
			if err != nil {
				fmt.Fprintf(os.Stderr, "vt: %s: %v\n", arg, err)
				code = 2
				continue
			}
			sha = sums.SHA256
		}
		r, err := client.Lookup(ctx, sha, virustotal.LookupOptions{Wait: true, Fresh: *fresh})
		if err != nil {
			fmt.Fprintf(os.Stderr, "vt: %s: %v\n", label, err)
			code = 2
			if errors.Is(err, virustotal.ErrBadKey) || errors.Is(err, virustotal.ErrDailyQuota) || ctx.Err() != nil {
				return code
			}
			continue
		}
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(r)
		} else {
			fmt.Printf("%s  %s\n  %s\n  %s\n", r.Assessment, label, r.Summary(), virustotal.GUILink(sha))
		}
		if r.Assessment == virustotal.AssessMalicious && code == 0 {
			code = 1
		}
	}
	return code
}
