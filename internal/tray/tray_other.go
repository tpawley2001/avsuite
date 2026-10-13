//go:build !windows

package tray

import "sync"

// Tray is a stand-in off Windows: there is no icon, and Run just blocks until
// Quit so the GUI process has the same lifecycle on the build host.
type Tray struct {
	opts Options
	once sync.Once
	done chan struct{}
}

// New prepares a tray stand-in.
func New(opts Options) (*Tray, error) { return &Tray{opts: opts, done: make(chan struct{})}, nil }

// Run blocks until Quit.
func (t *Tray) Run() error { <-t.done; return nil }

// Quit makes Run return.
func (t *Tray) Quit() { t.once.Do(func() { close(t.done) }) }

func (t *Tray) SetTooltip(string)            {}
func (t *Tray) SetIcon([]byte)               {}
func (t *Tray) Notify(string, string, Level) {}
