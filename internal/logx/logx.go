// Package logx wires up the process-wide structured logger.
//
// Detection decisions have to be auditable after the fact, so every scan
// result and quarantine action lands in a rolling file as well as the console.
package logx

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
)

const (
	maxLogBytes = 8 << 20 // rotate at 8 MiB
	keepRotated = 3
)

type rotatingWriter struct {
	mu   sync.Mutex
	path string
	f    *os.File
	size int64
}

func newRotatingWriter(path string) (*rotatingWriter, error) {
	w := &rotatingWriter{path: path}
	if err := w.open(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *rotatingWriter) open() error {
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	w.f, w.size = f, st.Size()
	return nil
}

func (w *rotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.size+int64(len(p)) > maxLogBytes {
		w.rotate()
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

// rotate shifts avsuite.log -> .1 -> .2 ... dropping the oldest. Failure to
// rotate must not lose the record, so we fall back to truncating in place.
func (w *rotatingWriter) rotate() {
	w.f.Close()
	for i := keepRotated - 1; i >= 1; i-- {
		os.Rename(w.path+"."+itoa(i), w.path+"."+itoa(i+1))
	}
	os.Rename(w.path, w.path+".1")
	if err := w.open(); err != nil {
		// Last resort: reopen without append so we at least keep logging.
		w.f, _ = os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
		w.size = 0
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [8]byte
	n := len(b)
	for i > 0 {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	return string(b[n:])
}

var (
	once   sync.Once
	logger *slog.Logger
)

// Setup initialises the global logger. verbose raises the level to Debug.
// A nil error from the file side is not fatal: we degrade to console-only.
func Setup(logDir string, verbose bool) *slog.Logger {
	once.Do(func() {
		level := slog.LevelInfo
		if verbose {
			level = slog.LevelDebug
		}
		var sinks []io.Writer
		sinks = append(sinks, os.Stderr)
		if logDir != "" {
			if err := os.MkdirAll(logDir, 0o755); err == nil {
				if w, err := newRotatingWriter(filepath.Join(logDir, "avsuite.log")); err == nil {
					sinks = append(sinks, w)
				}
			}
		}
		logger = slog.New(slog.NewTextHandler(fanout(sinks), &slog.HandlerOptions{Level: level}))
	})
	return logger
}

// fanout writes to every sink and ignores individual failures. io.MultiWriter
// stops at the first error, and a GUI-subsystem Windows process has no valid
// stderr, so it would never reach the log file.
type fanout []io.Writer

func (f fanout) Write(p []byte) (int, error) {
	for _, w := range f {
		w.Write(p)
	}
	return len(p), nil
}

// L returns the global logger, initialising a console-only one if needed.
func L() *slog.Logger {
	if logger == nil {
		return Setup("", false)
	}
	return logger
}
