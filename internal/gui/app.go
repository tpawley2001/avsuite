// Package gui is the AVSuite desktop front end: a tray icon, real-time
// protection running in the background, and a dashboard served on loopback
// to a chrome-less browser window.
//
// The dashboard is plain HTML and JavaScript embedded in the binary, talking
// to a JSON API on 127.0.0.1. Nothing is fetched from the network, and the
// API only answers requests that carry the per-launch secret.
package gui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"avsuite/internal/config"
	"avsuite/internal/desktop"
	"avsuite/internal/engine"
	"avsuite/internal/events"
	"avsuite/internal/logx"
	"avsuite/internal/paths"
	"avsuite/internal/quarantine"
)

// Notifier shows a desktop notification. Level is one of the events levels.
type Notifier func(title, text, level string)

// App is the running front end.
type App struct {
	Version string

	cfgPath string
	dataDir string

	mu    sync.Mutex
	cfg   *config.Config
	eng   *engine.Engine
	vault *quarantine.Vault

	prot   *protection
	scans  *scanner
	update *updater
	vt     *vtService

	statusMu   sync.Mutex
	status     engine.BackendStatus
	statusTime time.Time

	notify   Notifier
	onChange func()

	ackPath string
}

// Options configures New.
type Options struct {
	Version    string
	ConfigPath string // defaults to the standard location
	Notify     Notifier
	// OnChange is called (on its own goroutine) whenever the overall health
	// may have changed, so the tray icon can be refreshed.
	OnChange func()
}

// New loads the configuration and opens the vault. It does not start
// real-time protection; call Start.
func New(opts Options) (*App, error) {
	cfgPath := opts.ConfigPath
	if cfgPath == "" {
		cfgPath = paths.ConfigFile()
	}
	if err := paths.EnsureDirs(); err != nil {
		return nil, err
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	logx.Setup(cfg.Logging.Dir, cfg.Logging.Verbose)
	vault, err := quarantine.Open(cfg.Quarantine.Dir, paths.KeyFile())
	if err != nil {
		return nil, fmt.Errorf("opening quarantine: %w", err)
	}
	a := &App{
		Version:  opts.Version,
		cfgPath:  cfgPath,
		dataDir:  filepath.Dir(cfgPath),
		cfg:      cfg,
		eng:      engine.New(cfg),
		vault:    vault,
		notify:   opts.Notify,
		onChange: opts.OnChange,
		ackPath:  filepath.Join(desktop.StateDir(), "ack"),
	}
	if a.notify == nil {
		a.notify = func(string, string, string) {}
	}
	a.prot = newProtection(a)
	a.scans = &scanner{app: a}
	a.update = &updater{app: a}
	a.vt = newVTService(a, cfg)
	return a, nil
}

// Start runs real-time protection until ctx is cancelled.
func (a *App) Start(ctx context.Context) {
	go a.prot.loop(ctx)
	go a.watchSignatures(ctx)
	go a.vt.loop(ctx)
}

// current returns the active configuration and engine. The configuration is
// never mutated in place; a settings change swaps in a new one.
func (a *App) current() (*config.Config, *engine.Engine) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg, a.eng
}

func (a *App) changed() {
	if a.onChange != nil {
		go a.onChange()
	}
}

func (a *App) record(ev events.Event) {
	if err := events.Append(a.dataDir, ev); err != nil {
		logx.L().Warn("could not record event", "err", err)
	}
	a.changed()
}

// engineStatus is cached: checking YARA validates the rule set with a
// subprocess, far too slow to do on every dashboard poll.
func (a *App) engineStatus(force bool) engine.BackendStatus {
	a.statusMu.Lock()
	defer a.statusMu.Unlock()
	if force || time.Since(a.statusTime) > 30*time.Second {
		_, eng := a.current()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		a.status = eng.Status(ctx)
		cancel()
		a.statusTime = time.Now()
	}
	return a.status
}

func (a *App) invalidateStatus() {
	a.statusMu.Lock()
	a.statusTime = time.Time{}
	a.statusMu.Unlock()
}

// watchSignatures refreshes the engine status now and then, so the tray
// notices clamd going away without anyone opening the dashboard.
func (a *App) watchSignatures(ctx context.Context) {
	t := time.NewTicker(2 * time.Minute)
	defer t.Stop()
	var last string
	for {
		h := a.health(a.engineStatus(true))
		if h.Level != last {
			last = h.Level
			a.changed()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ---------------------------------------------------------------- health ----

// Health is the one-line answer to "am I protected?".
type Health struct {
	Level   string   `json:"level"` // ok, paused, warn, alert
	Title   string   `json:"title"`
	Reasons []string `json:"reasons,omitempty"`
}

// Signatures describes the ClamAV database.
type Signatures struct {
	Version   string    `json:"version,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
	AgeHours  float64   `json:"age_hours"`
	Known     bool      `json:"known"`
}

const staleSignatures = 72 * time.Hour

func (a *App) signatures(st engine.BackendStatus) Signatures {
	var s Signatures
	// clamd reports "ClamAV 1.5.4/27790/Mon Oct 12 07:42:03 2026": the
	// database version and the date it was built.
	if parts := strings.SplitN(st.ClamdVersion, "/", 3); len(parts) == 3 {
		s.Version = parts[1]
		// clamd formats it with ctime(), in local time.
		if t, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006", strings.TrimSpace(parts[2]), time.Local); err == nil {
			s.UpdatedAt, s.Known = t, true
		}
	}
	if !s.Known {
		cfg, _ := a.current()
		for _, name := range []string{"daily.cld", "daily.cvd"} {
			if fi, err := os.Stat(filepath.Join(cfg.ClamAV.DatabaseDir, name)); err == nil {
				if !s.Known || fi.ModTime().After(s.UpdatedAt) {
					s.UpdatedAt, s.Known = fi.ModTime(), true
				}
			}
		}
	}
	if s.Known {
		s.AgeHours = time.Since(s.UpdatedAt).Hours()
	}
	return s
}

// unseenThreats counts detections recorded since the user last looked.
func (a *App) unseenThreats() int {
	var since time.Time
	if b, err := os.ReadFile(a.ackPath); err == nil {
		since, _ = time.Parse(time.RFC3339Nano, strings.TrimSpace(string(b)))
	}
	n := 0
	for _, ev := range events.Recent(a.dataDir, 500) {
		if !ev.Time.After(since) {
			break
		}
		if ev.Kind == events.KindDetection {
			n++
		}
	}
	return n
}

func (a *App) acknowledge() error {
	if err := os.MkdirAll(filepath.Dir(a.ackPath), 0o700); err != nil {
		return err
	}
	err := os.WriteFile(a.ackPath, []byte(time.Now().Format(time.RFC3339Nano)), 0o600)
	a.changed()
	return err
}

func (a *App) health(st engine.BackendStatus) Health {
	var warn []string
	cfg, _ := a.current()
	if cfg.ClamAV.Enabled && !st.ClamdReachable {
		warn = append(warn, "The ClamAV service is not responding, so signature scans fall back to the much slower command-line scanner.")
	}
	if cfg.YARA.Enabled && st.YaraError != "" {
		warn = append(warn, "The YARA rules could not be loaded: "+st.YaraError)
	}
	if sig := a.signatures(st); cfg.ClamAV.Enabled && sig.Known && sig.AgeHours > staleSignatures.Hours() {
		warn = append(warn, fmt.Sprintf("Virus definitions are %d days old.", int(sig.AgeHours/24)))
	} else if cfg.ClamAV.Enabled && !sig.Known && !st.ClamdReachable {
		warn = append(warn, "No virus definitions have been downloaded yet.")
	}
	p := a.prot.snapshot()
	if p.State == "error" {
		warn = append(warn, "Real-time protection could not start: "+p.Error)
	}

	if n := a.unseenThreats(); n > 0 {
		h := Health{Level: "alert", Title: "Threats found", Reasons: warn}
		h.Reasons = append([]string{fmt.Sprintf("%d threat%s found since you last checked.", n, plural(n))}, warn...)
		return h
	}
	switch p.State {
	case "paused":
		return Health{Level: "paused", Title: "Real-time protection is paused", Reasons: warn}
	case "off":
		return Health{Level: "paused", Title: "Real-time protection is off", Reasons: warn}
	}
	if len(warn) > 0 {
		return Health{Level: "warn", Title: "Attention needed", Reasons: warn}
	}
	if p.State == "starting" {
		return Health{Level: "ok", Title: "Starting protection…"}
	}
	return Health{Level: "ok", Title: "You're protected"}
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// Tray state for the icon and tooltip.
func (a *App) TrayState() (level, tooltip string) {
	h := a.health(a.engineStatus(false))
	tip := "AVSuite - " + h.Title
	if s := a.scans.snapshot(false); s != nil && s.Running {
		tip = fmt.Sprintf("AVSuite - scanning (%d files)", s.Files)
	}
	return h.Level, tip
}

// ------------------------------------------------------- tray-level verbs ----

// QuickScan starts a quick scan, if none is running.
func (a *App) QuickScan() error {
	_, err := a.scans.start("quick", nil, "gui")
	return err
}

// ScanPaths starts a scan of specific paths (the Explorer context menu).
func (a *App) ScanPaths(p []string) error {
	_, err := a.scans.start("custom", p, "gui")
	return err
}

// UpdateSignatures starts a definition update.
func (a *App) UpdateSignatures() error { return a.update.start() }

// Paused reports whether real-time protection is paused by the user.
func (a *App) Paused() bool { return a.prot.snapshot().State == "paused" }

// Pause suspends real-time protection; it resumes by itself after d.
func (a *App) Pause(d time.Duration) { a.prot.pause(d) }

// Resume ends a pause.
func (a *App) Resume() { a.prot.resume() }

// Scanning reports whether an on-demand scan is running.
func (a *App) Scanning() bool {
	s := a.scans.snapshot(false)
	return s != nil && s.Running
}

// Shutdown stops a running scan so the vault is not left mid-write.
func (a *App) Shutdown() {
	a.scans.cancel()
	a.scans.wait(5 * time.Second)
}

// siblingExe finds another AVSuite executable next to this one.
func siblingExe(name string) (string, error) {
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	p := filepath.Join(filepath.Dir(self), name)
	if _, err := os.Stat(p); err == nil {
		return p, nil
	}
	p = filepath.Join(paths.InstallDir(), name)
	if _, err := os.Stat(p); err == nil {
		return p, nil
	}
	return "", errors.New(name + " not found next to the dashboard")
}
