// Package tray is the notification-area icon.
//
// It is written straight against the Win32 API (Shell_NotifyIcon and a hidden
// window) instead of a GUI toolkit: every toolkit that offers a tray icon on
// Windows either needs cgo or pulls in far more than one icon and a menu.
package tray

// Item is one entry of the right-click menu. An Item with Separator set only
// draws a line.
type Item struct {
	ID        int
	Label     string
	Disabled  bool
	Checked   bool
	Default   bool // drawn in bold; what a double-click does
	Separator bool
}

// Level picks the icon a notification balloon carries.
type Level int

const (
	Info Level = iota
	Warning
	Error
)

// Options configures a tray icon. Callbacks run on their own goroutine, so
// they may block.
type Options struct {
	// ClassName is the hidden window's class. The installer looks for it with
	// FindWindow to close a running copy before upgrading.
	ClassName string
	Tooltip   string
	Icon      []byte // an .ico file

	OnActivate     func()           // left click, or a click on a balloon
	Menu           func() []Item    // built fresh each time the menu opens
	OnMenu         func(id int)     // a menu item was chosen
	OnBalloonClick func()           // optional; defaults to OnActivate
	Log            func(msg string) // optional; reports the icon being added or failing
}
