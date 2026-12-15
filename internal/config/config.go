// Package config loads and persists AVSuite's settings.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"avsuite/internal/paths"
)

// Config is the whole on-disk configuration. Every section has a working
// default, so a missing or partial file still yields a runnable scanner.
type Config struct {
	ClamAV struct {
		Enabled      bool   `yaml:"enabled"`
		ClamdAddress string `yaml:"clamd_address"`
		ClamdPath    string `yaml:"clamd_path"`
		ClamscanPath string `yaml:"clamscan_path"`
		Freshclam    string `yaml:"freshclam_path"`
		DatabaseDir  string `yaml:"database_dir"`
		TimeoutSec   int    `yaml:"timeout_seconds"`
		// FallbackToClamscan runs clamscan.exe when the daemon is unreachable.
		// Much slower, but it means a dead service degrades instead of
		// silently disabling signature scanning.
		FallbackToClamscan bool `yaml:"fallback_to_clamscan"`
	} `yaml:"clamav"`

	YARA struct {
		Enabled       bool   `yaml:"enabled"`
		Binary        string `yaml:"binary"`
		Compiler      string `yaml:"compiler"`
		RulesDir      string `yaml:"rules_dir"`
		CompiledRules string `yaml:"compiled_rules"`
		TimeoutSec    int    `yaml:"timeout_seconds"`
	} `yaml:"yara"`

	Heuristics struct {
		Enabled bool `yaml:"enabled"`
		// ReportThreshold is the PE score at which a file is flagged.
		ReportThreshold int `yaml:"report_threshold"`
	} `yaml:"heuristics"`

	Scan struct {
		ExcludePaths  []string `yaml:"exclude_paths"`
		MaxFileSizeMB int      `yaml:"max_file_size_mb"`
		Concurrency   int      `yaml:"concurrency"`
		FollowLinks   bool     `yaml:"follow_symlinks"`
		SkipArchives  bool     `yaml:"skip_archives"`
	} `yaml:"scan"`

	Quarantine struct {
		Dir string `yaml:"dir"`
		// AutoQuarantine moves detections into the vault automatically.
		// When false the scanner only reports, which is the safe way to
		// trial the suite on a machine you care about.
		AutoQuarantine bool `yaml:"auto_quarantine"`
	} `yaml:"quarantine"`

	Monitor struct {
		Enabled    bool     `yaml:"enabled"`
		WatchPaths []string `yaml:"watch_paths"`
		// Action is "quarantine" or "report". Quarantine encrypts the file
		// into the vault, which is reversible; nothing is ever deleted.
		// "report" leaves the file in place and only logs the detection.
		Action string `yaml:"action"`
		// SettleMS is how long a file must stop changing before it is
		// scanned, so a partially downloaded file is not analysed.
		SettleMS int `yaml:"settle_ms"`
		// MaxFileSizeMB caps real-time scanning; large files are skipped to
		// avoid stalling the write.
		MaxFileSizeMB int `yaml:"max_file_size_mb"`
	} `yaml:"monitor"`

	Reputation struct {
		Enabled    bool   `yaml:"enabled"`
		APIURL     string `yaml:"api_url"`
		AuthKey    string `yaml:"auth_key"`
		TimeoutSec int    `yaml:"timeout_seconds"`
	} `yaml:"reputation"`

	// VirusTotal is a second opinion on files AVSuite has already flagged. It
	// sends the file's SHA-256 (never the file) and never changes a verdict.
	VirusTotal struct {
		Enabled bool   `yaml:"enabled"`
		APIKey  string `yaml:"api_key"`
		APIURL  string `yaml:"api_url"`
		// AutoCheck looks up every file a scan or real-time protection
		// flags. When false, lookups happen only when the user asks.
		AutoCheck bool `yaml:"auto_check"`
		// The free public API allows 4 lookups a minute and 500 a day.
		PerMinute  int `yaml:"requests_per_minute"`
		PerDay     int `yaml:"requests_per_day"`
		TimeoutSec int `yaml:"timeout_seconds"`
	} `yaml:"virustotal"`

	Logging struct {
		Dir     string `yaml:"dir"`
		Verbose bool   `yaml:"verbose"`
	} `yaml:"logging"`

	Update struct {
		// Enabled lets the AVSuite Update service check for new releases.
		Enabled bool `yaml:"enabled"`
		// AutoInstall installs a new release as soon as it is found. When
		// false the dashboard offers it and waits for the user.
		AutoInstall bool `yaml:"auto_install"`
		// Channels overrides the release channels built into the updater.
		// Every release is signature-checked whatever channel it came from.
		Channels   []string `yaml:"channels,omitempty"`
		CheckHours int      `yaml:"check_hours"`
	} `yaml:"update"`
}

// Default returns a configuration pre-filled for a stock Windows install.
func Default() *Config {
	c := &Config{}
	c.ClamAV.Enabled = true
	c.ClamAV.ClamdAddress = "127.0.0.1:3310"
	c.ClamAV.ClamdPath = filepath.Join(paths.ClamAVDir(), exeName("clamd"))
	c.ClamAV.ClamscanPath = filepath.Join(paths.ClamAVDir(), exeName("clamscan"))
	c.ClamAV.Freshclam = filepath.Join(paths.ClamAVDir(), exeName("freshclam"))
	c.ClamAV.DatabaseDir = paths.DatabaseDir()
	c.ClamAV.TimeoutSec = 60
	c.ClamAV.FallbackToClamscan = true

	c.YARA.Enabled = true
	c.YARA.Binary = filepath.Join(paths.YaraDir(), exeName("yara"))
	c.YARA.Compiler = filepath.Join(paths.YaraDir(), exeName("yarac"))
	c.YARA.RulesDir = paths.RulesDir()
	c.YARA.CompiledRules = filepath.Join(paths.DataDir(), "rules.yarc")
	c.YARA.TimeoutSec = 300

	c.Heuristics.Enabled = true
	c.Heuristics.ReportThreshold = 40

	c.Scan.MaxFileSizeMB = 256
	c.Scan.Concurrency = runtime.NumCPU()
	if c.Scan.Concurrency < 2 {
		c.Scan.Concurrency = 2
	}
	c.Scan.ExcludePaths = defaultExcludes()

	c.Quarantine.Dir = paths.QuarantineDir()
	c.Quarantine.AutoQuarantine = false

	c.Monitor.Enabled = true
	c.Monitor.WatchPaths = defaultWatchPaths()
	c.Monitor.Action = "quarantine"
	c.Monitor.SettleMS = 1500
	c.Monitor.MaxFileSizeMB = 64

	c.Reputation.Enabled = false
	c.Reputation.APIURL = "https://mb-api.abuse.ch/api/v1/"
	c.Reputation.TimeoutSec = 10

	c.VirusTotal.Enabled = false
	c.VirusTotal.APIURL = "https://www.virustotal.com/api/v3/"
	c.VirusTotal.AutoCheck = true
	c.VirusTotal.PerMinute = 4
	c.VirusTotal.PerDay = 500
	c.VirusTotal.TimeoutSec = 20

	c.Logging.Dir = paths.LogDir()

	c.Update.Enabled = true
	c.Update.AutoInstall = true
	c.Update.CheckHours = 6
	return c
}

func defaultExcludes() []string {
	if runtime.GOOS != "windows" {
		return []string{paths.DataDir()}
	}
	pd := os.Getenv("ProgramData")
	pf := os.Getenv("ProgramFiles")
	pf86 := os.Getenv("ProgramFiles(x86)")
	win := os.Getenv("SystemRoot")
	if win == "" {
		win = `C:\Windows`
	}
	return []string{
		paths.DataDir(),
		filepath.Join(win, "WinSxS"),
		filepath.Join(win, "servicing"),
		filepath.Join(win, "SoftwareDistribution"),
		filepath.Join(pd, "Microsoft", "Windows Defender"),
		filepath.Join(pf, "Windows Defender"),
		filepath.Join(pf86, "Windows Defender"),
		`C:\$Recycle.Bin`,
	}
}

func defaultWatchPaths() []string {
	if runtime.GOOS != "windows" {
		home, _ := os.UserHomeDir()
		return []string{home}
	}
	var out []string
	if up := os.Getenv("USERPROFILE"); up != "" {
		for _, sub := range []string{"Downloads", "Desktop", "Documents"} {
			out = append(out, filepath.Join(up, sub))
		}
	}
	if tmp := os.Getenv("TEMP"); tmp != "" {
		out = append(out, tmp)
	}
	return out
}

func exeName(base string) string {
	if runtime.GOOS == "windows" {
		return base + ".exe"
	}
	return base
}

// Load reads the config at path, writing defaults if it does not exist yet.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		c := Default()
		if werr := c.Save(path); werr != nil {
			return nil, fmt.Errorf("writing default config: %w", werr)
		}
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	c := Default()
	if err := yaml.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	c.normalise()
	return c, nil
}

// Save writes the config atomically so a crash cannot leave a truncated file.
func (c *Config) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// normalise repairs values that would otherwise cause trouble at runtime.
func (c *Config) normalise() {
	if c.Scan.Concurrency < 1 {
		c.Scan.Concurrency = 1
	}
	if c.Scan.MaxFileSizeMB <= 0 {
		c.Scan.MaxFileSizeMB = 256
	}
	if c.ClamAV.TimeoutSec <= 0 {
		c.ClamAV.TimeoutSec = 60
	}
	if c.YARA.TimeoutSec <= 0 {
		c.YARA.TimeoutSec = 300
	}
	if c.Heuristics.ReportThreshold <= 0 {
		c.Heuristics.ReportThreshold = 40
	}
	if c.Monitor.SettleMS <= 0 {
		c.Monitor.SettleMS = 1500
	}
	c.NormaliseAction()
	if c.Monitor.MaxFileSizeMB <= 0 {
		c.Monitor.MaxFileSizeMB = 64
	}
	if c.Update.CheckHours <= 0 {
		c.Update.CheckHours = 6
	}
	if c.VirusTotal.PerMinute <= 0 {
		c.VirusTotal.PerMinute = 4
	}
	if c.VirusTotal.PerDay <= 0 {
		c.VirusTotal.PerDay = 500
	}
	if c.VirusTotal.TimeoutSec <= 0 {
		c.VirusTotal.TimeoutSec = 20
	}
}

// NormaliseAction clamps Monitor.Action to a supported value.
func (c *Config) NormaliseAction() {
	if c.Monitor.Action != "report" {
		c.Monitor.Action = "quarantine"
	}
}

// ClamTimeout returns the daemon timeout as a duration.
func (c *Config) ClamTimeout() time.Duration {
	return time.Duration(c.ClamAV.TimeoutSec) * time.Second
}

// YaraTimeout returns the YARA timeout as a duration.
func (c *Config) YaraTimeout() time.Duration {
	return time.Duration(c.YARA.TimeoutSec) * time.Second
}

// MaxFileBytes is the on-demand scan size cap.
func (c *Config) MaxFileBytes() int64 { return int64(c.Scan.MaxFileSizeMB) << 20 }

// IsExcluded reports whether path falls under any configured exclusion.
//
// Matching is case-insensitive and accepts either separator, because Windows
// is case-insensitive, tools routinely hand back forward-slash paths, and a
// trusted exclusion that silently fails to match would put Defender's own
// signature files in front of the scanner. The separator guard stops a
// prefix-only match: excluding C:\data\secret must not exclude
// C:\data\secretariat.
func (c *Config) IsExcluded(path string) bool {
	p := normalisePath(path)
	for _, ex := range append(c.selfPaths(), c.Scan.ExcludePaths...) {
		e := normalisePath(ex)
		if e == "" {
			continue
		}
		if p == e {
			return true
		}
		if len(p) > len(e) && p[:len(e)] == e && (p[len(e)] == '/' || p[len(e)] == '\\') {
			return true
		}
	}
	return false
}

// selfPaths are AVSuite's own detection data, excluded whatever the user's
// exclusion list says. The YARA rule sources contain the very strings they
// look for (ransom-note phrases, download cradles), so scanning them reports
// the rule file as malware, and quarantining it would disable YARA. The
// signature database and the encrypted vault are excluded for the same kind
// of reason.
func (c *Config) selfPaths() []string {
	var out []string
	for _, p := range []string{c.YARA.RulesDir, c.YARA.CompiledRules, c.ClamAV.DatabaseDir, c.Quarantine.Dir} {
		if strings.TrimSpace(p) != "" {
			out = append(out, p)
		}
	}
	return out
}

// normalisePath renders a path in one canonical form for comparison:
// lowercased, with every separator mapped to backslash and the extended-length
// prefix removed. It deliberately avoids filepath.Clean, whose behaviour
// depends on the host separator and would make Windows-style paths unmatchable
// when the suite itself is compiled or tested off Windows.
func normalisePath(path string) string {
	p := strings.ToLower(strings.ReplaceAll(path, "/", "\\"))
	p = strings.TrimPrefix(p, `\\?\`)
	// A UNC path carries an extra prefix segment once \\?\ is stripped.
	p = strings.TrimPrefix(p, `\\?\unc\`)
	return p
}
