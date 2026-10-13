//go:build windows

package tray

import (
	"encoding/binary"
	"errors"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32  = windows.NewLazySystemDLL("user32.dll")
	shell32 = windows.NewLazySystemDLL("shell32.dll")

	pRegisterClassEx        = user32.NewProc("RegisterClassExW")
	pCreateWindowEx         = user32.NewProc("CreateWindowExW")
	pDefWindowProc          = user32.NewProc("DefWindowProcW")
	pDestroyWindow          = user32.NewProc("DestroyWindow")
	pGetMessage             = user32.NewProc("GetMessageW")
	pTranslateMessage       = user32.NewProc("TranslateMessage")
	pDispatchMessage        = user32.NewProc("DispatchMessageW")
	pPostMessage            = user32.NewProc("PostMessageW")
	pPostQuitMessage        = user32.NewProc("PostQuitMessage")
	pRegisterWindowMessage  = user32.NewProc("RegisterWindowMessageW")
	pCreatePopupMenu        = user32.NewProc("CreatePopupMenu")
	pAppendMenu             = user32.NewProc("AppendMenuW")
	pSetMenuDefaultItem     = user32.NewProc("SetMenuDefaultItem")
	pTrackPopupMenu         = user32.NewProc("TrackPopupMenu")
	pDestroyMenu            = user32.NewProc("DestroyMenu")
	pGetCursorPos           = user32.NewProc("GetCursorPos")
	pSetForegroundWindow    = user32.NewProc("SetForegroundWindow")
	pCreateIconFromResource = user32.NewProc("CreateIconFromResourceEx")
	pDestroyIcon            = user32.NewProc("DestroyIcon")
	pGetSystemMetrics       = user32.NewProc("GetSystemMetrics")
	pLoadCursor             = user32.NewProc("LoadCursorW")
	pShellNotifyIcon        = shell32.NewProc("Shell_NotifyIconW")
)

const (
	wmDestroy       = 0x0002
	wmClose         = 0x0010
	wmQueryEndSess  = 0x0011
	wmEndSession    = 0x0016
	wmNull          = 0x0000
	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205
	wmContextMenu   = 0x007B
	wmApp           = 0x8000
	wmTrayCallback  = wmApp + 1
	wmTrayUpdate    = wmApp + 2

	ninBalloonUserClick = 0x0405

	nimAdd    = 0
	nimModify = 1
	nimDelete = 2

	nifMessage = 0x01
	nifIcon    = 0x02
	nifTip     = 0x04
	nifInfo    = 0x10

	niifInfo    = 0x01
	niifWarning = 0x02
	niifError   = 0x03

	mfString    = 0x0000
	mfGrayed    = 0x0001
	mfChecked   = 0x0008
	mfSeparator = 0x0800

	tpmRightButton = 0x0002
	tpmBottomAlign = 0x0020
	tpmReturnCmd   = 0x0100

	smCxSmIcon = 49
	smCySmIcon = 50
	idcArrow   = 32512
)

type wndClassEx struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     windows.Handle
	HIcon         windows.Handle
	HCursor       windows.Handle
	HbrBackground windows.Handle
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       windows.Handle
}

type point struct{ X, Y int32 }

type msg struct {
	HWnd    windows.Handle
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
	private uint32
}

type notifyIconData struct {
	CbSize           uint32
	HWnd             windows.Handle
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            windows.Handle
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         windows.GUID
	HBalloonIcon     windows.Handle
}

// Tray is a running notification-area icon.
type Tray struct {
	opts Options
	hwnd windows.Handle

	taskbarCreated uint32
	added          bool

	mu       sync.Mutex
	tip      string
	iconData []byte
	hIcon    windows.Handle
	balloons []balloon
}

type balloon struct {
	title, text string
	level       Level
}

// The window procedure is a process-wide callback; it finds its Tray here.
var current *Tray

// New prepares a tray icon. Call Run to show it.
func New(opts Options) (*Tray, error) {
	if current != nil {
		return nil, errors.New("tray: only one icon per process")
	}
	if opts.ClassName == "" {
		opts.ClassName = "AVSuiteTrayWindowClass"
	}
	t := &Tray{opts: opts, tip: opts.Tooltip, iconData: opts.Icon}
	current = t
	return t, nil
}

// Run shows the icon and services its message loop until Quit is called or
// the window is closed (which is how the installer and uninstaller stop a
// running copy). It locks the calling goroutine to its OS thread.
func (t *Tray) Run() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hinst, err := getModuleHandle()
	if err != nil {
		return err
	}
	cls, _ := windows.UTF16PtrFromString(t.opts.ClassName)
	cursor, _, _ := pLoadCursor.Call(0, idcArrow)
	t.mu.Lock()
	t.hIcon = t.makeIcon(t.iconData)
	t.iconData = nil
	t.mu.Unlock()

	wc := wndClassEx{
		LpfnWndProc:   windows.NewCallback(wndProc),
		HInstance:     hinst,
		HIcon:         t.hIcon,
		HIconSm:       t.hIcon,
		HCursor:       windows.Handle(cursor),
		LpszClassName: cls,
	}
	wc.CbSize = uint32(unsafe.Sizeof(wc))
	if r, _, e := pRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return e
	}

	tbc, _ := windows.UTF16PtrFromString("TaskbarCreated")
	r, _, _ := pRegisterWindowMessage.Call(uintptr(unsafe.Pointer(tbc)))
	t.taskbarCreated = uint32(r)

	title, _ := windows.UTF16PtrFromString("AVSuite")
	// A real (hidden) top-level window rather than a message-only one:
	// FindWindow cannot see message-only windows, and the installer uses it.
	h, _, e := pCreateWindowEx.Call(0, uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(title)),
		0, 0, 0, 0, 0, 0, 0, uintptr(hinst), 0)
	if h == 0 {
		return e
	}
	t.hwnd = windows.Handle(h)
	t.addIcon()

	var m msg
	for {
		r, _, _ := pGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		pDispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}

// Quit removes the icon and makes Run return. Safe from any goroutine.
func (t *Tray) Quit() {
	if t.hwnd != 0 {
		pPostMessage.Call(uintptr(t.hwnd), wmClose, 0, 0)
	}
}

// SetTooltip changes the hover text. Safe from any goroutine.
func (t *Tray) SetTooltip(s string) {
	t.mu.Lock()
	t.tip = s
	t.mu.Unlock()
	t.poke()
}

// SetIcon swaps the icon, e.g. to show that protection is paused.
func (t *Tray) SetIcon(ico []byte) {
	t.mu.Lock()
	t.iconData = ico
	t.mu.Unlock()
	t.poke()
}

// Notify shows a balloon (a toast on Windows 10 and 11).
func (t *Tray) Notify(title, text string, level Level) {
	t.mu.Lock()
	t.balloons = append(t.balloons, balloon{title, text, level})
	t.mu.Unlock()
	t.poke()
}

func (t *Tray) poke() {
	if t.hwnd != 0 {
		pPostMessage.Call(uintptr(t.hwnd), wmTrayUpdate, 0, 0)
	}
}

func (t *Tray) baseData() notifyIconData {
	var d notifyIconData
	d.CbSize = uint32(unsafe.Sizeof(d))
	d.HWnd = t.hwnd
	d.UID = 1
	return d
}

func (t *Tray) addIcon() {
	d := t.baseData()
	d.UFlags = nifMessage | nifIcon | nifTip
	d.UCallbackMessage = wmTrayCallback
	d.HIcon = t.hIcon
	t.mu.Lock()
	copyUTF16(d.SzTip[:], t.tip)
	t.mu.Unlock()
	r, _, e := pShellNotifyIcon.Call(nimAdd, uintptr(unsafe.Pointer(&d)))
	t.added = r != 0
	if t.opts.Log != nil {
		if t.added {
			go t.opts.Log("tray icon added")
		} else {
			// Expected while Explorer is still starting at logon; the
			// TaskbarCreated broadcast triggers another attempt.
			go t.opts.Log("tray icon could not be added yet: " + e.Error())
		}
	}
}

// applyUpdate runs on the tray thread and pushes queued state to the shell.
func (t *Tray) applyUpdate() {
	t.mu.Lock()
	tip, data := t.tip, t.iconData
	queued := t.balloons
	t.iconData, t.balloons = nil, nil
	t.mu.Unlock()

	if !t.added {
		t.addIcon()
	}
	d := t.baseData()
	d.UFlags = nifTip | nifIcon
	copyUTF16(d.SzTip[:], tip)
	if data != nil {
		if h := t.makeIcon(data); h != 0 {
			old := t.hIcon
			t.hIcon = h
			if old != 0 {
				defer pDestroyIcon.Call(uintptr(old))
			}
		}
	}
	d.HIcon = t.hIcon
	pShellNotifyIcon.Call(nimModify, uintptr(unsafe.Pointer(&d)))

	for _, b := range queued {
		n := t.baseData()
		n.UFlags = nifInfo
		copyUTF16(n.SzInfoTitle[:], b.title)
		copyUTF16(n.SzInfo[:], b.text)
		switch b.level {
		case Warning:
			n.DwInfoFlags = niifWarning
		case Error:
			n.DwInfoFlags = niifError
		default:
			n.DwInfoFlags = niifInfo
		}
		pShellNotifyIcon.Call(nimModify, uintptr(unsafe.Pointer(&n)))
	}
}

func (t *Tray) showMenu() {
	if t.opts.Menu == nil {
		return
	}
	items := t.opts.Menu()
	h, _, _ := pCreatePopupMenu.Call()
	if h == 0 {
		return
	}
	defer pDestroyMenu.Call(h)
	for _, it := range items {
		if it.Separator {
			pAppendMenu.Call(h, mfSeparator, 0, 0)
			continue
		}
		flags := uintptr(mfString)
		if it.Disabled {
			flags |= mfGrayed
		}
		if it.Checked {
			flags |= mfChecked
		}
		label, _ := windows.UTF16PtrFromString(it.Label)
		pAppendMenu.Call(h, flags, uintptr(it.ID), uintptr(unsafe.Pointer(label)))
		if it.Default {
			pSetMenuDefaultItem.Call(h, uintptr(it.ID), 0)
		}
	}
	var pt point
	pGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	// Without this the menu does not close when the user clicks elsewhere.
	pSetForegroundWindow.Call(uintptr(t.hwnd))
	id, _, _ := pTrackPopupMenu.Call(h, tpmRightButton|tpmBottomAlign|tpmReturnCmd,
		uintptr(pt.X), uintptr(pt.Y), 0, uintptr(t.hwnd), 0)
	pPostMessage.Call(uintptr(t.hwnd), wmNull, 0, 0)
	if id != 0 && t.opts.OnMenu != nil {
		go t.opts.OnMenu(int(id))
	}
}

func wndProc(hwnd, message, wparam, lparam uintptr) uintptr {
	t := current
	if t == nil {
		r, _, _ := pDefWindowProc.Call(hwnd, message, wparam, lparam)
		return r
	}
	switch uint32(message) {
	case wmTrayCallback:
		switch uint32(lparam) {
		case wmLButtonUp, wmLButtonDblClk:
			if t.opts.OnActivate != nil {
				go t.opts.OnActivate()
			}
		case wmRButtonUp, wmContextMenu:
			t.showMenu()
		case ninBalloonUserClick:
			if f := t.opts.OnBalloonClick; f != nil {
				go f()
			} else if t.opts.OnActivate != nil {
				go t.opts.OnActivate()
			}
		}
		return 0
	case wmTrayUpdate:
		t.applyUpdate()
		return 0
	case wmQueryEndSess:
		return 1
	case wmEndSession:
		if wparam != 0 {
			t.removeIcon()
		}
		return 0
	case wmClose:
		pDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		t.removeIcon()
		pPostQuitMessage.Call(0)
		return 0
	}
	if t.taskbarCreated != 0 && uint32(message) == t.taskbarCreated {
		// Explorer restarted and forgot every tray icon.
		t.added = false
		t.addIcon()
		return 0
	}
	r, _, _ := pDefWindowProc.Call(hwnd, message, wparam, lparam)
	return r
}

func (t *Tray) removeIcon() {
	if !t.added {
		return
	}
	d := t.baseData()
	pShellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&d)))
	t.added = false
}

// makeIcon builds an HICON from an .ico file, picking the image closest to
// the small-icon size so the tray does not have to scale a large one down.
func (t *Tray) makeIcon(ico []byte) windows.Handle {
	if len(ico) < 6 {
		return 0
	}
	cx, _, _ := pGetSystemMetrics.Call(smCxSmIcon)
	cy, _, _ := pGetSystemMetrics.Call(smCySmIcon)
	img := pickImage(ico, int(cx))
	if img == nil {
		return 0
	}
	const lrDefaultColor = 0
	h, _, _ := pCreateIconFromResource.Call(uintptr(unsafe.Pointer(&img[0])), uintptr(len(img)),
		1, 0x00030000, cx, cy, lrDefaultColor)
	return windows.Handle(h)
}

// pickImage returns the image data of the ICO entry nearest to want pixels,
// preferring the smallest image at least that large.
func pickImage(ico []byte, want int) []byte {
	count := int(binary.LittleEndian.Uint16(ico[4:6]))
	best, bestSize := -1, 0
	for i := 0; i < count; i++ {
		off := 6 + 16*i
		if off+16 > len(ico) {
			break
		}
		size := int(ico[off])
		if size == 0 {
			size = 256
		}
		better := best < 0 ||
			(size >= want && (bestSize < want || size < bestSize)) ||
			(size < want && bestSize < want && size > bestSize)
		if better {
			best, bestSize = i, size
		}
	}
	if best < 0 {
		return nil
	}
	off := 6 + 16*best
	n := int(binary.LittleEndian.Uint32(ico[off+8:]))
	start := int(binary.LittleEndian.Uint32(ico[off+12:]))
	if start < 0 || n <= 0 || start+n > len(ico) {
		return nil
	}
	return ico[start : start+n]
}

func copyUTF16(dst []uint16, s string) {
	u, _ := windows.UTF16FromString(s)
	if len(u) > len(dst) {
		u = u[:len(dst)]
		u[len(u)-1] = 0
	}
	copy(dst, u)
}

func getModuleHandle() (windows.Handle, error) {
	var h windows.Handle
	err := windows.GetModuleHandleEx(0, nil, &h)
	return h, err
}
