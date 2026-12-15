package gui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"avsuite/internal/config"
	"avsuite/internal/engine"
	"avsuite/internal/events"
)

// Settings is the part of config.yaml the dashboard edits. Engine paths,
// timeouts and the clamd address stay file-only: getting them wrong breaks
// scanning, and nobody needs to change them from a settings page.
type Settings struct {
	RealtimeEnabled     bool     `json:"realtime_enabled"`
	RealtimeAction      string   `json:"realtime_action"`
	WatchPaths          []string `json:"watch_paths"`
	AutoQuarantine      bool     `json:"auto_quarantine"`
	ExcludePaths        []string `json:"exclude_paths"`
	MaxFileSizeMB       int      `json:"max_file_size_mb"`
	ClamAVEnabled       bool     `json:"clamav_enabled"`
	YaraEnabled         bool     `json:"yara_enabled"`
	HeuristicsEnabled   bool     `json:"heuristics_enabled"`
	HeuristicsThreshold int      `json:"heuristics_threshold"`
	ReputationEnabled   bool     `json:"reputation_enabled"`
	ReputationAuthKey   string   `json:"reputation_auth_key"`
	VirusTotalEnabled   bool     `json:"virustotal_enabled"`
	VirusTotalAPIKey    string   `json:"virustotal_api_key"`
	VirusTotalAutoCheck bool     `json:"virustotal_auto_check"`
	UpdateEnabled       bool     `json:"update_enabled"`
	UpdateAutoInstall   bool     `json:"update_auto_install"`
	ConfigPath          string   `json:"config_path"`
}

func settingsFrom(c *config.Config, path string) Settings {
	return Settings{
		RealtimeEnabled:     c.Monitor.Enabled,
		RealtimeAction:      c.Monitor.Action,
		WatchPaths:          nonNil(c.Monitor.WatchPaths),
		AutoQuarantine:      c.Quarantine.AutoQuarantine,
		ExcludePaths:        nonNil(c.Scan.ExcludePaths),
		MaxFileSizeMB:       c.Scan.MaxFileSizeMB,
		ClamAVEnabled:       c.ClamAV.Enabled,
		YaraEnabled:         c.YARA.Enabled,
		HeuristicsEnabled:   c.Heuristics.Enabled,
		HeuristicsThreshold: c.Heuristics.ReportThreshold,
		ReputationEnabled:   c.Reputation.Enabled,
		ReputationAuthKey:   c.Reputation.AuthKey,
		VirusTotalEnabled:   c.VirusTotal.Enabled,
		VirusTotalAPIKey:    c.VirusTotal.APIKey,
		VirusTotalAutoCheck: c.VirusTotal.AutoCheck,
		UpdateEnabled:       c.Update.Enabled,
		UpdateAutoInstall:   c.Update.AutoInstall,
		ConfigPath:          path,
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func cleanList(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		s = strings.TrimSpace(strings.Trim(strings.TrimSpace(s), `"`))
		if s == "" || seen[strings.ToLower(s)] {
			continue
		}
		seen[strings.ToLower(s)] = true
		out = append(out, s)
	}
	return out
}

func (s Settings) validate() error {
	if s.RealtimeAction != "quarantine" && s.RealtimeAction != "report" {
		return errors.New("real-time action must be quarantine or report")
	}
	if s.RealtimeEnabled && len(cleanList(s.WatchPaths)) == 0 {
		return errors.New("real-time protection needs at least one folder to watch")
	}
	if s.MaxFileSizeMB < 1 || s.MaxFileSizeMB > 4096 {
		return errors.New("maximum file size must be between 1 and 4096 MB")
	}
	if s.HeuristicsThreshold < 1 || s.HeuristicsThreshold > 100 {
		return errors.New("heuristic threshold must be between 1 and 100")
	}
	if s.VirusTotalEnabled && strings.TrimSpace(s.VirusTotalAPIKey) == "" {
		return errors.New("VirusTotal lookups need an API key (free with a VirusTotal account)")
	}
	if !s.ClamAVEnabled && !s.YaraEnabled && !s.HeuristicsEnabled {
		return errors.New("at least one detection engine must stay on")
	}
	return nil
}

// cloneConfig deep-copies through YAML so the running monitor keeps reading
// its own, unmodified configuration while the new one is prepared.
func cloneConfig(c *config.Config) (*config.Config, error) {
	b, err := yaml.Marshal(c)
	if err != nil {
		return nil, err
	}
	n := config.Default()
	if err := yaml.Unmarshal(b, n); err != nil {
		return nil, err
	}
	return n, nil
}

// applySettings saves new settings and puts them into effect.
func (a *App) applySettings(s Settings) error {
	if err := s.validate(); err != nil {
		return err
	}
	return a.updateConfig(func(c *config.Config) {
		c.Monitor.Enabled = s.RealtimeEnabled
		c.Monitor.Action = s.RealtimeAction
		c.Monitor.WatchPaths = cleanList(s.WatchPaths)
		c.Quarantine.AutoQuarantine = s.AutoQuarantine
		c.Scan.ExcludePaths = cleanList(s.ExcludePaths)
		c.Scan.MaxFileSizeMB = s.MaxFileSizeMB
		c.ClamAV.Enabled = s.ClamAVEnabled
		c.YARA.Enabled = s.YaraEnabled
		c.Heuristics.Enabled = s.HeuristicsEnabled
		c.Heuristics.ReportThreshold = s.HeuristicsThreshold
		c.Reputation.Enabled = s.ReputationEnabled
		c.Reputation.AuthKey = strings.TrimSpace(s.ReputationAuthKey)
		c.VirusTotal.Enabled = s.VirusTotalEnabled
		c.VirusTotal.APIKey = strings.TrimSpace(s.VirusTotalAPIKey)
		c.VirusTotal.AutoCheck = s.VirusTotalAutoCheck
		c.Update.Enabled = s.UpdateEnabled
		c.Update.AutoInstall = s.UpdateAutoInstall
	}, "Settings changed")
}

// addExclusion adds one path to the scan exclusions.
func (a *App) addExclusion(path string) error {
	return a.updateConfig(func(c *config.Config) {
		c.Scan.ExcludePaths = cleanList(append(c.Scan.ExcludePaths, path))
	}, "Excluded "+path)
}

// updateConfig applies fn to a copy of the configuration, saves it, swaps it
// in and restarts real-time protection with it.
func (a *App) updateConfig(fn func(*config.Config), title string) error {
	cur, _ := a.current()
	next, err := cloneConfig(cur)
	if err != nil {
		return err
	}
	fn(next)
	next.NormaliseAction()
	if err := next.Save(a.cfgPath); err != nil {
		if os.IsPermission(err) || errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("cannot write %s: permission denied. Reinstalling AVSuite restores the folder permissions", a.cfgPath)
		}
		return fmt.Errorf("saving settings: %w", err)
	}
	eng := engine.New(next)
	a.mu.Lock()
	a.cfg, a.eng = next, eng
	a.mu.Unlock()
	a.invalidateStatus()
	a.prot.apply(next, eng)
	a.vt.configure(next)
	a.record(events.Event{Kind: events.KindSettings, Source: "gui", Title: title})
	return nil
}

// restoreTarget picks where a restored file goes. When something already
// sits at the original path the file is restored next to it under a new name
// rather than overwriting it.
func restoreTarget(original string, asCopy bool) string {
	if _, err := os.Stat(original); err != nil && !asCopy {
		return original
	}
	dir, base := filepath.Split(original)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	for i := 1; i < 1000; i++ {
		suffix := " (restored)"
		if i > 1 {
			suffix = fmt.Sprintf(" (restored %d)", i)
		}
		p := filepath.Join(dir, stem+suffix+ext)
		if _, err := os.Stat(p); os.IsNotExist(err) {
			return p
		}
	}
	return original + ".restored"
}
