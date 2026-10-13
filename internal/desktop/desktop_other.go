//go:build !windows

package desktop

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// Hide is a no-op off Windows.
func Hide(cmd *exec.Cmd) {}

// Lock is a held single-instance lock.
type Lock struct{ f *os.File }

// Release gives the lock up.
func (l *Lock) Release() {
	if l != nil && l.f != nil {
		l.f.Close()
		l.f = nil
	}
}

// SingleInstance takes an exclusive lock on a file in the state directory.
func SingleInstance(name string) (*Lock, bool, error) {
	if err := os.MkdirAll(StateDir(), 0o700); err != nil {
		return nil, false, err
	}
	f, err := os.OpenFile(filepath.Join(StateDir(), name+".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, false, nil
	}
	return &Lock{f: f}, true, nil
}

// OpenWindow opens url in the desktop's default browser.
func OpenWindow(url string) error { return OpenURL(url) }

// OpenURL opens url in the default browser.
func OpenURL(url string) error { return exec.Command("xdg-open", url).Start() }

// OpenFolder opens the folder containing path.
func OpenFolder(path string) error {
	if st, err := os.Stat(path); err == nil && !st.IsDir() {
		path = filepath.Dir(path)
	}
	return exec.Command("xdg-open", path).Start()
}

// RunElevated is unsupported off Windows.
func RunElevated(exe string, args []string) error {
	return exec.Command("pkexec", append([]string{exe}, args...)...).Start()
}

// PickFolder has no portable implementation; the UI falls back to typing.
func PickFolder() (string, error) { return "", ErrUnsupported }

// FixedDrives returns the filesystem root.
func FixedDrives() []string { return []string{"/"} }

// Alert prints to stderr off Windows.
func Alert(title, text string) { os.Stderr.WriteString(title + ": " + text + "\n") }

// CloseWindowClass has nothing to close off Windows.
func CloseWindowClass(class string, d time.Duration) bool { return true }
