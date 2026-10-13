package gui

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"

	"avsuite/internal/desktop"
	"avsuite/internal/events"
)

// updater runs `avscan update-db` in the background and keeps its output.
// Shelling out rather than calling freshclam directly keeps one code path
// (and one timeout) for the installer, the CLI and the dashboard.
type updater struct {
	app *App

	mu       sync.Mutex
	running  bool
	started  time.Time
	finished time.Time
	ok       bool
	errMsg   string
	lines    []string
}

// UpdateState is the dashboard's view of the last signature update.
type UpdateState struct {
	Running  bool      `json:"running"`
	Started  time.Time `json:"started,omitzero"`
	Finished time.Time `json:"finished,omitzero"`
	OK       bool      `json:"ok"`
	Error    string    `json:"error,omitempty"`
	Log      []string  `json:"log,omitempty"`
}

const maxUpdateLines = 300

func (u *updater) snapshot(withLog bool) UpdateState {
	u.mu.Lock()
	defer u.mu.Unlock()
	s := UpdateState{Running: u.running, Started: u.started, Finished: u.finished, OK: u.ok, Error: u.errMsg}
	if withLog {
		s.Log = append([]string(nil), u.lines...)
	}
	return s
}

func (u *updater) start() error {
	exe, err := siblingExe("avscan")
	if err != nil {
		return err
	}
	u.mu.Lock()
	if u.running {
		u.mu.Unlock()
		return errors.New("an update is already running")
	}
	u.running, u.started, u.finished, u.ok, u.errMsg, u.lines = true, time.Now(), time.Time{}, false, "", nil
	u.mu.Unlock()
	u.app.changed()

	go u.run(exe)
	return nil
}

func (u *updater) add(line string) {
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return
	}
	u.mu.Lock()
	u.lines = append(u.lines, line)
	if len(u.lines) > maxUpdateLines {
		u.lines = u.lines[len(u.lines)-maxUpdateLines:]
	}
	u.mu.Unlock()
}

func (u *updater) run(exe string) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "update-db")
	desktop.Hide(cmd)
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw

	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		// freshclam draws progress bars with carriage returns; split on
		// those too so the log shows the latest bar, not one giant line.
		sc.Split(splitCRLF)
		for sc.Scan() {
			u.add(sc.Text())
		}
	}()

	err := cmd.Run()
	pw.Close()
	<-readDone

	u.mu.Lock()
	u.running, u.finished, u.ok = false, time.Now(), err == nil
	if err != nil {
		u.errMsg = lastMeaningful(u.lines, err.Error())
	}
	ok, msg := u.ok, u.errMsg
	u.mu.Unlock()

	u.app.invalidateStatus()
	if ok {
		u.app.record(events.Event{Kind: events.KindUpdate, Source: "gui", Title: "Virus definitions updated"})
		u.app.notify("Virus definitions updated", "AVSuite has the latest ClamAV signatures.", events.LevelInfo)
	} else {
		u.app.record(events.Event{Kind: events.KindUpdate, Level: events.LevelWarn, Source: "gui",
			Title: "Definition update failed", Detail: msg})
		u.app.notify("Definition update failed", msg, events.LevelWarn)
	}
}

// lastMeaningful picks the most useful line to show for a failure.
func lastMeaningful(lines []string, fallback string) string {
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		low := strings.ToLower(l)
		if strings.Contains(low, "error") || strings.Contains(low, "update-db:") || strings.Contains(low, "failed") {
			return l
		}
	}
	return fallback
}

func splitCRLF(data []byte, atEOF bool) (int, []byte, error) {
	for i, b := range data {
		if b == '\n' || b == '\r' {
			return i + 1, data[:i], nil
		}
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}
