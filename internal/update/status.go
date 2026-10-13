package update

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// The updater service and the dashboard talk through two small files in the
// shared data directory. Both are writable by ordinary users, so neither is
// trusted for anything that matters: a forged status only misleads the
// dashboard, and a request can at most ask the service to check now or to
// install the newest validly signed release, which it would do anyway.

// Status is written by the updater service.
type Status struct {
	Current     string    `json:"current"`
	LastCheck   time.Time `json:"last_check,omitzero"`
	LastError   string    `json:"last_error,omitempty"`
	Available   *Manifest `json:"available,omitempty"`
	Channel     string    `json:"channel,omitempty"`
	State       string    `json:"state"` // idle, checking, downloading, installing, disabled
	AutoInstall bool      `json:"auto_install"`
	Installed   string    `json:"installed,omitempty"` // version installed by the last update
	InstalledAt time.Time `json:"installed_at,omitzero"`
	Updated     time.Time `json:"updated"`
}

// Request is written by the dashboard to ask the service to act now.
type Request struct {
	Action string    `json:"action"` // check or install
	Time   time.Time `json:"time"`
}

// Dir is where the status and request files live.
func Dir(dataDir string) string { return filepath.Join(dataDir, "update") }

func statusPath(dataDir string) string  { return filepath.Join(Dir(dataDir), "status.json") }
func requestPath(dataDir string) string { return filepath.Join(Dir(dataDir), "request.json") }

// ReadStatus returns the service's last status, or ok=false if the service
// has never written one (it is not installed or has not started).
func ReadStatus(dataDir string) (Status, bool) {
	var s Status
	b, err := os.ReadFile(statusPath(dataDir))
	if err != nil || json.Unmarshal(b, &s) != nil {
		return s, false
	}
	return s, true
}

// WriteStatus replaces the status file atomically.
func WriteStatus(dataDir string, s Status) error {
	s.Updated = time.Now()
	return writeJSON(statusPath(dataDir), s)
}

// WriteRequest asks the service to act.
func WriteRequest(dataDir, action string) error {
	return writeJSON(requestPath(dataDir), Request{Action: action, Time: time.Now()})
}

// TakeRequest reads and removes a pending request.
func TakeRequest(dataDir string) (Request, bool) {
	var r Request
	p := requestPath(dataDir)
	b, err := os.ReadFile(p)
	if err != nil {
		return r, false
	}
	os.Remove(p)
	if json.Unmarshal(b, &r) != nil || (r.Action != "check" && r.Action != "install") {
		return r, false
	}
	return r, true
}

func writeJSON(p string, v any) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(p), ".tmp-*")
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(f.Name())
		return err
	}
	f.Close()
	if err := os.Rename(f.Name(), p); err != nil {
		os.Remove(f.Name())
		return err
	}
	return nil
}
