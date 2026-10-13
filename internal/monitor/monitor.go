// Package monitor provides real-time file protection.
//
// It watches a set of directories and scans files shortly after they are
// written. Two design choices matter for safety:
//
//   - A file is only scanned once it has stopped changing for a settle period.
//     Scanning a file mid-download produces garbage results and wastes work.
//   - Detections are quarantined, never deleted. A quarantined file is
//     encrypted into the vault and can be restored byte-for-byte, so a false
//     positive costs the user an inconvenience rather than their data.
package monitor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"

	"avsuite/internal/config"
	"avsuite/internal/engine"
	"avsuite/internal/logx"
	"avsuite/internal/quarantine"
)

// maxWatchedDirs caps how many directories we will register watches for, so
// pointing the monitor at a drive root cannot exhaust handles or inotify slots.
const maxWatchedDirs = 20000

// Event is emitted for every file the monitor acts on.
type Event struct {
	Result      *engine.FileResult `json:"result"`
	Quarantined bool               `json:"quarantined,omitempty"`
	EntryID     string             `json:"entry_id,omitempty"`
	Error       string             `json:"error,omitempty"`
}

// Monitor watches directories and scans files as they appear.
type Monitor struct {
	// cfgMu guards cfg and eng, which Reconfigure swaps while running.
	cfgMu sync.RWMutex
	cfg   *config.Config
	eng   *engine.Engine
	vault *quarantine.Vault
	log   *slog.Logger

	watcher *fsnotify.Watcher

	mu      sync.Mutex
	pending map[string]time.Time // path -> time of the most recent change
	watched map[string]bool

	sem chan struct{}

	// OnEvent, when set, is called for each action taken. It must not block.
	OnEvent func(Event)
	// OnReady, when set, is called once every watch is registered. On a big
	// profile that takes tens of seconds, and nothing is protected before it.
	OnReady func()
}

// conf returns the configuration and engine currently in force.
func (m *Monitor) conf() (*config.Config, *engine.Engine) {
	m.cfgMu.RLock()
	defer m.cfgMu.RUnlock()
	return m.cfg, m.eng
}

// Reconfigure swaps in a new configuration and engine without dropping the
// watches. Registering watches is slow (one per directory), so restarting
// the monitor for an exclusion or an action change would leave a blind
// window. The watch paths themselves are not re-read; changing those needs a
// new Monitor.
func (m *Monitor) Reconfigure(cfg *config.Config, eng *engine.Engine) {
	m.cfgMu.Lock()
	m.cfg, m.eng = cfg, eng
	m.cfgMu.Unlock()
}

// New builds a monitor. The engine and vault are shared with the caller so the
// monitor and the on-demand scanner use one signature database and one vault.
func New(cfg *config.Config, eng *engine.Engine, vault *quarantine.Vault) *Monitor {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		// A nil watcher is handled in Run by returning the error.
		return &Monitor{cfg: cfg, eng: eng, vault: vault, pending: map[string]time.Time{},
			watched: map[string]bool{}, sem: make(chan struct{}, 1), log: logx.L(), watcher: nil}
	}
	conc := cfg.Scan.Concurrency
	if conc < 1 {
		conc = 1
	}
	return &Monitor{
		cfg:     cfg,
		eng:     eng,
		vault:   vault,
		watcher: w,
		pending: map[string]time.Time{},
		watched: map[string]bool{},
		sem:     make(chan struct{}, conc),
		log:     logx.L(),
	}
}

// Run watches until ctx is cancelled.
func (m *Monitor) Run(ctx context.Context) error {
	if m.watcher == nil {
		return errors.New("could not initialise the filesystem watcher")
	}
	defer m.watcher.Close()

	cfg, _ := m.conf()
	paths := cfg.Monitor.WatchPaths
	if len(paths) == 0 {
		return errors.New("no watch paths configured")
	}
	for _, p := range paths {
		if err := m.addRecursive(p); err != nil {
			m.log.Warn("cannot watch path", "path", p, "err", err)
		}
	}
	m.mu.Lock()
	n := len(m.watched)
	m.mu.Unlock()
	if n == 0 {
		return errors.New("none of the configured watch paths could be watched")
	}
	m.log.Info("real-time protection active",
		"directories", n, "action", cfg.Monitor.Action, "paths", paths)
	if m.OnReady != nil {
		m.OnReady()
	}

	// The ticker drives the settle logic: paths become eligible for scanning
	// once they have been quiet for SettleMS.
	interval := time.Duration(cfg.Monitor.SettleMS) * time.Millisecond / 2
	if interval < 100*time.Millisecond {
		interval = 100 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			m.log.Info("real-time protection stopped")
			return nil
		case ev, ok := <-m.watcher.Events:
			if !ok {
				return nil
			}
			m.handle(ev)
		case err, ok := <-m.watcher.Errors:
			if !ok {
				return nil
			}
			m.log.Warn("watcher error", "err", err)
		case <-ticker.C:
			m.drain(ctx)
		}
	}
}

// handle records an event for later scanning and picks up new directories.
func (m *Monitor) handle(ev fsnotify.Event) {
	if cfg, _ := m.conf(); cfg.IsExcluded(ev.Name) {
		return
	}
	// Chmod and Remove events carry no new content.
	if ev.Op&fsnotify.Chmod != 0 || ev.Op&fsnotify.Remove != 0 {
		return
	}
	if ev.Op&(fsnotify.Create|fsnotify.Write|fsnotify.Rename) == 0 {
		return
	}

	// A newly created directory needs its own watch, otherwise files dropped
	// into it later are invisible. Files created inside it between the mkdir
	// and the watch registration are enumerated here, because the watch API
	// cannot report them retroactively.
	if ev.Op&fsnotify.Create != 0 {
		if st, err := os.Stat(ev.Name); err == nil && st.IsDir() {
			if err := m.addRecursive(ev.Name); err != nil {
				m.log.Debug("could not watch new directory", "path", ev.Name, "err", err)
			}
			if entries, err := os.ReadDir(ev.Name); err == nil {
				for _, e := range entries {
					if !e.IsDir() {
						m.mark(filepath.Join(ev.Name, e.Name()))
					}
				}
			}
			return
		}
	}

	m.mark(ev.Name)
}

// mark records a path as changed and eligible for scanning once it settles.
func (m *Monitor) mark(path string) {
	m.mu.Lock()
	m.pending[path] = time.Now()
	m.mu.Unlock()
}

// drain scans every pending path that has settled.
func (m *Monitor) drain(ctx context.Context) {
	cfg, _ := m.conf()
	settle := time.Duration(cfg.Monitor.SettleMS) * time.Millisecond
	now := time.Now()

	var ready []string
	m.mu.Lock()
	for path, last := range m.pending {
		if now.Sub(last) >= settle {
			ready = append(ready, path)
			delete(m.pending, path)
		}
	}
	m.mu.Unlock()

	for _, path := range ready {
		if ctx.Err() != nil {
			return
		}
		m.scan(ctx, path)
	}
}

func (m *Monitor) scan(ctx context.Context, path string) {
	st, err := os.Stat(path)
	if err != nil || st.IsDir() || !st.Mode().IsRegular() {
		return
	}
	cfg, eng := m.conf()
	if cfg.IsExcluded(path) {
		return // excluded after the change was queued
	}
	if max := int64(cfg.Monitor.MaxFileSizeMB) << 20; max > 0 && st.Size() > max {
		m.log.Debug("skipping large file in real time", "path", path, "size", st.Size())
		return
	}

	select {
	case m.sem <- struct{}{}:
	case <-ctx.Done():
		return
	}
	defer func() { <-m.sem }()

	res := eng.ScanFile(ctx, path)
	if res.Verdict != engine.VerdictMalicious && res.Verdict != engine.VerdictSuspicious {
		return
	}

	ev := Event{Result: res}
	m.log.Warn("real-time detection",
		"path", path, "verdict", res.Verdict, "sha256", res.Sums.SHA256)

	// Only a named signature or rule hit is quarantined. A heuristic-only
	// "suspicious" verdict is reported but left alone, because that is the
	// layer most likely to be wrong.
	if cfg.Monitor.Action == "quarantine" && res.Verdict == engine.VerdictMalicious && len(res.Detections) > 0 {
		det := res.Detections[0]
		entry, err := m.vault.Quarantine(path, det.Name, det.Engine, det.Severity)
		switch {
		case err != nil:
			// The vault copy may still exist even when the original could
			// not be removed, so report what actually happened.
			ev.Error = err.Error()
			m.log.Error("quarantine failed", "path", path, "err", err)
		default:
			ev.Quarantined, ev.EntryID = true, entry.ID
			m.log.Info("file quarantined", "id", entry.ID, "detection", det.Name, "original", path)
		}
	}
	if m.OnEvent != nil {
		m.OnEvent(ev)
	}
}

// addRecursive registers a watch on dir and every directory beneath it.
func (m *Monitor) addRecursive(root string) error {
	root = filepath.Clean(root)
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable subtree: skip, do not abort the walk
		}
		if !d.IsDir() {
			return nil
		}
		if cfg, _ := m.conf(); cfg.IsExcluded(path) {
			return filepath.SkipDir
		}
		m.mu.Lock()
		already := m.watched[path]
		count := len(m.watched)
		m.mu.Unlock()
		if already {
			return nil
		}
		if count >= maxWatchedDirs {
			return filepath.SkipDir
		}
		if err := m.watcher.Add(path); err != nil {
			m.log.Debug("watch failed", "path", path, "err", err)
			return nil
		}
		m.mu.Lock()
		m.watched[path] = true
		m.mu.Unlock()
		return nil
	})
}

// WatchedCount reports how many directories are under watch.
func (m *Monitor) WatchedCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.watched)
}

// PendingCount reports how many files are waiting for their settle period.
func (m *Monitor) PendingCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.pending)
}

// Describe renders a one-line summary of the monitor's configuration.
func (m *Monitor) Describe() string {
	cfg, _ := m.conf()
	return fmt.Sprintf("action=%s settle=%dms max=%dMB paths=%s",
		cfg.Monitor.Action, cfg.Monitor.SettleMS, cfg.Monitor.MaxFileSizeMB,
		strings.Join(cfg.Monitor.WatchPaths, ", "))
}
