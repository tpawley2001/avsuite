// Package events is the activity log shared by every AVSuite process.
//
// The GUI, the scheduled scan and the Explorer context menu each run as their
// own process, so "when did the last scan finish" cannot live in memory. Each
// process appends one JSON line per event to a file under the data directory;
// the GUI reads the tail back to build its history and dashboard.
package events

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Kinds of event.
const (
	KindScan       = "scan"       // an on-demand scan finished
	KindDetection  = "detection"  // a threat was found
	KindQuarantine = "quarantine" // a file was moved into the vault
	KindRestore    = "restore"    // a file was restored from the vault
	KindDelete     = "delete"     // a vault entry was permanently deleted
	KindUpdate     = "update"     // a signature update ran
	KindProtection = "protection" // real-time protection changed state
	KindSettings   = "settings"   // the configuration was changed
	// KindOpinion is a second opinion (VirusTotal) on an earlier detection.
	// It is not a detection itself, so it never counts as an unseen threat.
	KindOpinion = "opinion"
)

// Levels, from least to most important.
const (
	LevelInfo  = "info"
	LevelWarn  = "warn"
	LevelAlert = "alert"
)

// Event is one line of the activity log.
type Event struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"`
	Level  string    `json:"level"`
	Title  string    `json:"title"`
	Detail string    `json:"detail,omitempty"`
	Path   string    `json:"path,omitempty"`
	// Source names the process that recorded it: gui, realtime, cli, scheduled.
	Source string `json:"source,omitempty"`

	// Scan results, set on KindScan.
	Files      int64 `json:"files,omitempty"`
	Threats    int64 `json:"threats,omitempty"`
	Errors     int64 `json:"errors,omitempty"`
	DurationMS int64 `json:"duration_ms,omitempty"`
}

const (
	fileName = "events.jsonl"
	// Past maxBytes the log is rewritten to its newest keepLines entries.
	maxBytes  = 1 << 20
	keepLines = 1000
)

var mu sync.Mutex

// Path is the log file inside dataDir.
func Path(dataDir string) string { return filepath.Join(dataDir, fileName) }

// Append records ev. Errors are returned but callers usually ignore them: a
// full disk must never stop a scan from reporting its result.
func Append(dataDir string, ev Event) error {
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	if ev.Level == "" {
		ev.Level = LevelInfo
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	b = append(b, '\n')

	mu.Lock()
	defer mu.Unlock()
	p := Path(dataDir)
	// One write call per line under O_APPEND keeps lines from different
	// processes from interleaving.
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	st, serr := f.Stat()
	f.Close()
	if werr != nil {
		return werr
	}
	if serr == nil && st.Size() > maxBytes {
		trim(p)
	}
	return nil
}

// trim rewrites the log to its newest entries.
func trim(p string) {
	lines := readLines(p)
	// Keep the newest lines that fit in half the budget, so the next trim is
	// a long way off rather than on the very next append.
	start, size := len(lines), 0
	for start > 0 && len(lines)-start < keepLines && size+len(lines[start-1])+1 <= maxBytes/2 {
		start--
		size += len(lines[start]) + 1
	}
	lines = lines[start:]
	tmp := p + ".trim"
	if err := os.WriteFile(tmp, append(bytes.Join(lines, []byte{'\n'}), '\n'), 0o644); err != nil {
		return
	}
	os.Rename(tmp, p)
}

func readLines(p string) [][]byte {
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out [][]byte
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if line := bytes.TrimSpace(sc.Bytes()); len(line) > 0 {
			out = append(out, append([]byte(nil), line...))
		}
	}
	return out
}

// Recent returns up to limit events, newest first. Unparseable lines (a
// half-written line from a crashed process) are skipped.
func Recent(dataDir string, limit int) []Event {
	lines := readLines(Path(dataDir))
	out := make([]Event, 0, limit)
	for i := len(lines) - 1; i >= 0 && len(out) < limit; i-- {
		var ev Event
		if json.Unmarshal(lines[i], &ev) == nil {
			out = append(out, ev)
		}
	}
	return out
}

// Last returns the newest event of the given kind, if any.
func Last(dataDir, kind string) (Event, bool) {
	for _, ev := range Recent(dataDir, keepLines) {
		if ev.Kind == kind {
			return ev, true
		}
	}
	return Event{}, false
}
