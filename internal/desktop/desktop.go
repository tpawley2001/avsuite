// Package desktop holds the small platform-specific pieces the GUI needs:
// single-instance locking, opening the dashboard window, elevation, the
// folder picker and launching helpers without flashing a console.
//
// The Windows implementation is the one that ships. The other one exists so
// the GUI server can be built and exercised on the Linux build host.
package desktop

import (
	"os"
	"path/filepath"
	"runtime"
)

// QuickScanPaths are the places commodity malware lands first: downloads,
// the desktop, temp directories and the per-user startup folder.
func QuickScanPaths() []string {
	var out []string
	add := func(p string) {
		if p == "" {
			return
		}
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			out = append(out, p)
		}
	}
	home, _ := os.UserHomeDir()
	if runtime.GOOS == "windows" {
		up := os.Getenv("USERPROFILE")
		add(filepath.Join(up, "Downloads"))
		add(filepath.Join(up, "Desktop"))
		add(os.Getenv("TEMP"))
		if ad := os.Getenv("APPDATA"); ad != "" {
			add(filepath.Join(ad, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"))
		}
		if pd := os.Getenv("ProgramData"); pd != "" {
			add(filepath.Join(pd, "Microsoft", "Windows", "Start Menu", "Programs", "StartUp"))
		}
		return out
	}
	add(filepath.Join(home, "Downloads"))
	add(filepath.Join(home, "Desktop"))
	add(os.TempDir())
	return out
}

// StateDir is the per-user directory for GUI state such as the address of a
// running instance. It is private to the user, unlike the shared data dir.
func StateDir() string {
	if runtime.GOOS == "windows" {
		if la := os.Getenv("LOCALAPPDATA"); la != "" {
			return filepath.Join(la, "AVSuite")
		}
	}
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "avsuite")
	}
	return filepath.Join(os.TempDir(), "avsuite-gui")
}
