package gui

import _ "embed"

var (
	//go:embed assets/tray-ok.ico
	trayOK []byte
	//go:embed assets/tray-paused.ico
	trayPaused []byte
	//go:embed assets/tray-warn.ico
	trayWarn []byte
	//go:embed assets/tray-alert.ico
	trayAlert []byte
)

// TrayIcon returns the tray icon for a health level.
func TrayIcon(level string) []byte {
	switch level {
	case "paused":
		return trayPaused
	case "warn":
		return trayWarn
	case "alert":
		return trayAlert
	}
	return trayOK
}
