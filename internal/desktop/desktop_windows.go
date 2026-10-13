//go:build windows

package desktop

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const createNoWindow = 0x08000000

// Hide stops cmd from opening a console window. avsuite.exe is a GUI-subsystem
// program, so every console child it starts would otherwise flash one.
func Hide(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}

// Lock is a held single-instance lock.
type Lock struct{ h windows.Handle }

// Release gives the lock up.
func (l *Lock) Release() {
	if l != nil && l.h != 0 {
		windows.CloseHandle(l.h)
		l.h = 0
	}
}

// SingleInstance takes a session-wide named mutex. It returns ok=false when
// another instance in this logon session already holds it.
func SingleInstance(name string) (lock *Lock, ok bool, err error) {
	n, err := windows.UTF16PtrFromString(`Local\` + name)
	if err != nil {
		return nil, false, err
	}
	h, err := windows.CreateMutex(nil, true, n)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		if h != 0 {
			windows.CloseHandle(h)
		}
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return &Lock{h: h}, true, nil
}

// browserCandidates lists browsers that support a chrome-less --app window.
// Edge ships with every supported Windows release, so it is nearly always
// the one found.
func browserCandidates() []string {
	var out []string
	for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"} {
		base := os.Getenv(env)
		if base == "" {
			continue
		}
		out = append(out,
			filepath.Join(base, "Microsoft", "Edge", "Application", "msedge.exe"),
			filepath.Join(base, "Google", "Chrome", "Application", "chrome.exe"),
		)
	}
	return out
}

// OpenWindow shows url as a standalone app window: no tabs, no address bar,
// its own taskbar entry. It uses a private browser profile so the dashboard
// never shares cookies or extensions with the user's normal browsing.
func OpenWindow(url string) error {
	profile := filepath.Join(StateDir(), "window")
	for _, b := range browserCandidates() {
		if _, err := os.Stat(b); err != nil {
			continue
		}
		cmd := exec.Command(b,
			"--app="+url,
			"--user-data-dir="+profile,
			"--window-size=1180,800",
			"--no-first-run",
			"--no-default-browser-check",
			"--disable-extensions",
			"--disable-sync",
		)
		if err := cmd.Start(); err == nil {
			go cmd.Wait()
			return nil
		}
	}
	return OpenURL(url)
}

// OpenURL opens url in the default browser.
func OpenURL(url string) error {
	return shellExecute("open", url, "", "")
}

// OpenFolder shows dir in Explorer, selecting file when it is given.
func OpenFolder(path string) error {
	if st, err := os.Stat(path); err == nil && !st.IsDir() {
		return exec.Command("explorer.exe", "/select,", path).Start()
	}
	return shellExecute("open", path, "", "")
}

// RunElevated starts exe with args through UAC. It returns once the prompt
// has been accepted and the process started; it does not wait for it.
func RunElevated(exe string, args []string) error {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = syscall.EscapeArg(a)
	}
	return shellExecute("runas", exe, strings.Join(quoted, " "), filepath.Dir(exe))
}

func shellExecute(verb, file, args, dir string) error {
	var v, a, d *uint16
	var err error
	if v, err = windows.UTF16PtrFromString(verb); err != nil {
		return err
	}
	f, err := windows.UTF16PtrFromString(file)
	if err != nil {
		return err
	}
	if args != "" {
		if a, err = windows.UTF16PtrFromString(args); err != nil {
			return err
		}
	}
	if dir != "" {
		if d, err = windows.UTF16PtrFromString(dir); err != nil {
			return err
		}
	}
	return windows.ShellExecute(0, v, f, a, d, windows.SW_SHOWNORMAL)
}

// PickFolder shows the system folder picker and returns the chosen path, or
// "" when the user cancels. It borrows PowerShell's WinForms dialog: a native
// IFileOpenDialog needs COM vtable plumbing that is not worth hand-writing
// for one dialog.
func PickFolder() (string, error) {
	script := `Add-Type -AssemblyName System.Windows.Forms
$f = New-Object System.Windows.Forms.Form -Property @{TopMost=$true; ShowInTaskbar=$false; WindowState='Minimized'}
$d = New-Object System.Windows.Forms.FolderBrowserDialog
$d.Description = 'Choose a folder for AVSuite to scan'
$d.ShowNewFolderButton = $false
if ($d.ShowDialog($f) -eq 'OK') { [Console]::OutputEncoding = [Text.Encoding]::UTF8; $d.SelectedPath }`
	cmd := exec.Command("powershell.exe", "-NoProfile", "-STA", "-NonInteractive", "-Command", script)
	Hide(cmd)
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("folder picker: %w", err)
	}
	return strings.TrimSpace(strings.TrimPrefix(string(out), "\ufeff")), nil
}

var (
	kernel32         = windows.NewLazySystemDLL("kernel32.dll")
	procGetDriveType = kernel32.NewProc("GetDriveTypeW")
)

const driveFixed = 3

// FixedDrives lists local hard-disk roots, e.g. C:\ and D:\. Network, USB
// and optical drives are left out of a full scan.
func FixedDrives() []string {
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return []string{os.Getenv("SystemDrive") + `\`}
	}
	var out []string
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		p, _ := windows.UTF16PtrFromString(root)
		t, _, _ := procGetDriveType.Call(uintptr(unsafe.Pointer(p)))
		if t == driveFixed {
			out = append(out, root)
		}
	}
	return out
}

var (
	user32         = windows.NewLazySystemDLL("user32.dll")
	procMessageBox = user32.NewProc("MessageBoxW")
)

// Alert shows a modal error box. A GUI-subsystem program has no console, so
// this is the only way a startup failure reaches the user.
func Alert(title, text string) {
	t, _ := windows.UTF16PtrFromString(title)
	m, _ := windows.UTF16PtrFromString(text)
	const mbIconError, mbSetForeground = 0x10, 0x10000
	procMessageBox.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), mbIconError|mbSetForeground)
}

var (
	procFindWindow         = user32.NewProc("FindWindowW")
	procSendMessageTimeout = user32.NewProc("SendMessageTimeoutW")
	procIsWindow           = user32.NewProc("IsWindow")
)

// CloseWindowClass asks the window of the given class in this session to
// close (WM_CLOSE) and waits up to d for it to go.
func CloseWindowClass(class string, d time.Duration) bool {
	c, _ := windows.UTF16PtrFromString(class)
	h, _, _ := procFindWindow.Call(uintptr(unsafe.Pointer(c)), 0)
	if h == 0 {
		return true
	}
	const wmClose, smtoAbortIfHung = 0x0010, 0x0002
	var res uintptr
	procSendMessageTimeout.Call(h, wmClose, 0, 0, smtoAbortIfHung, 5000, uintptr(unsafe.Pointer(&res)))
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if ok, _, _ := procIsWindow.Call(h); ok == 0 {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}
