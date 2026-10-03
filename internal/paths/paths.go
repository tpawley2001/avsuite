// Package paths resolves the on-disk locations AVSuite uses.
//
// On Windows everything lives under %ProgramData%\AVSuite so the service
// account and every interactive user see the same quarantine and database.
// On other platforms we fall back to a per-user data dir, which exists so the
// engine can be exercised in tests without a Windows box.
package paths

import (
	"os"
	"path/filepath"
	"runtime"
)

const appDirName = "AVSuite"

// DataDir is the root of all mutable state (database, quarantine, logs).
func DataDir() string {
	if runtime.GOOS == "windows" {
		if pd := os.Getenv("ProgramData"); pd != "" {
			return filepath.Join(pd, appDirName)
		}
		return filepath.Join(`C:\ProgramData`, appDirName)
	}
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
		return filepath.Join(xdg, "avsuite")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(os.TempDir(), "avsuite")
	}
	return filepath.Join(home, ".local", "share", "avsuite")
}

// InstallDir is where the program's own binaries live. The installer places
// the engine next to the executables; a portable run keeps them side by side.
func InstallDir() string {
	if runtime.GOOS == "windows" {
		if pf := os.Getenv("ProgramFiles"); pf != "" {
			return filepath.Join(pf, appDirName)
		}
		return filepath.Join(`C:\Program Files`, appDirName)
	}
	if exe, err := os.Executable(); err == nil {
		return filepath.Dir(exe)
	}
	return "."
}

func LogDir() string        { return filepath.Join(DataDir(), "logs") }
func QuarantineDir() string { return filepath.Join(DataDir(), "quarantine") }
func DatabaseDir() string   { return filepath.Join(DataDir(), "database") }
func ConfigFile() string    { return filepath.Join(DataDir(), "config.yaml") }
func KeyFile() string       { return filepath.Join(DataDir(), "quarantine.key") }
func ManifestFile() string  { return filepath.Join(QuarantineDir(), "manifest.json") }

// ThirdPartyDir holds the vendored ClamAV and YARA trees.
func ThirdPartyDir() string { return filepath.Join(InstallDir(), "third_party") }

func ClamAVDir() string { return filepath.Join(ThirdPartyDir(), "clamav") }
func YaraDir() string   { return filepath.Join(ThirdPartyDir(), "yara") }
func RulesDir() string  { return filepath.Join(InstallDir(), "rules") }

// EnsureDirs creates every directory the engine writes to.
func EnsureDirs() error {
	for _, d := range []string{DataDir(), LogDir(), QuarantineDir(), DatabaseDir()} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	return nil
}
