// Command avsuite is the AVSuite desktop app: a tray icon, real-time
// protection, and the dashboard window.
//
// One copy runs per logon session. It is started at logon with --background
// (tray and protection only); starting it again, from the Start menu or the
// Explorer context menu, hands the request to the running copy and exits.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"avsuite/internal/desktop"
	"avsuite/internal/events"
	"avsuite/internal/gui"
	"avsuite/internal/logx"
	"avsuite/internal/tray"
)

// version is stamped at build time via -ldflags "-X main.version=...".
var version = "0.3.0"

const (
	instanceName = "AVSuiteDesktop"
	trayClass    = "AVSuiteTrayWindowClass" // the installer closes us by this
)

// instanceInfo is how a second launch finds the running copy.
type instanceInfo struct {
	URL   string `json:"url"`
	Token string `json:"token"`
	PID   int    `json:"pid"`
}

func infoPath() string { return filepath.Join(desktop.StateDir(), "instance.json") }

func main() {
	var (
		background = flag.Bool("background", false, "start in the tray without opening the window (used at logon)")
		scan       = flag.Bool("scan", false, "scan the paths given as arguments and show the results")
		view       = flag.String("view", "", "open the window on this page: overview, scan, quarantine, history, settings")
		cfgPath    = flag.String("config", "", "path to config.yaml (default: the installed one)")
		showVer    = flag.Bool("version", false, "print the version and exit")
		quit       = flag.Bool("quit", false, "close the copy running in this session (used by the updater)")
	)
	flag.Parse()
	if *showVer {
		fmt.Println("avsuite", version)
		return
	}
	if *quit {
		desktop.CloseWindowClass(trayClass, 10*time.Second)
		return
	}
	var scanPaths []string
	if *scan {
		scanPaths = flag.Args()
		if *view == "" {
			*view = "scan"
		}
	}

	lock, first, err := desktop.SingleInstance(instanceName)
	if err != nil {
		desktop.Alert("AVSuite", "Could not start: "+err.Error())
		os.Exit(1)
	}
	if !first {
		if err := handOff(*background, *view, scanPaths); err != nil {
			desktop.Alert("AVSuite", "AVSuite is already running but did not respond.\n\n"+err.Error())
			os.Exit(1)
		}
		return
	}
	defer lock.Release()

	if err := run(*background, *view, *cfgPath, scanPaths); err != nil {
		logx.L().Error("avsuite stopped", "err", err)
		desktop.Alert("AVSuite", err.Error())
		os.Exit(1)
	}
}

// handOff passes this launch's request to the copy that is already running.
func handOff(background bool, view string, scanPaths []string) error {
	if background && len(scanPaths) == 0 {
		return nil // already running in the tray: nothing to do
	}
	// The other copy may still be starting up and not have written its
	// address yet.
	var info instanceInfo
	var err error
	for i := 0; i < 20; i++ {
		if info, err = readInfo(); err == nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	if len(scanPaths) > 0 {
		body, _ := json.Marshal(map[string]any{"kind": "custom", "paths": scanPaths})
		req, _ := http.NewRequest("POST", info.URL+"/api/scan", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+info.Token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-AVSuite", "1")
		resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		// 409 means a scan is already running; the window shows it.
		if resp.StatusCode != 200 && resp.StatusCode != 409 {
			return fmt.Errorf("scan request failed: %s", resp.Status)
		}
	}
	return desktop.OpenWindow(launchURL(info, view))
}

func launchURL(info instanceInfo, view string) string {
	u := info.URL + "/launch?t=" + info.Token
	if view != "" {
		u += "&view=" + view
	}
	return u
}

func readInfo() (instanceInfo, error) {
	var info instanceInfo
	b, err := os.ReadFile(infoPath())
	if err != nil {
		return info, err
	}
	if err := json.Unmarshal(b, &info); err != nil {
		return info, err
	}
	if info.URL == "" || info.Token == "" {
		return info, errors.New("incomplete instance file")
	}
	return info, nil
}

func writeInfo(info instanceInfo) error {
	if err := os.MkdirAll(desktop.StateDir(), 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(info)
	tmp := infoPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, infoPath())
}

func run(background bool, view, cfgPath string, scanPaths []string) error {
	var t *tray.Tray
	var lastAlert sync.Mutex
	alertPending := false

	notify := func(title, text, level string) {
		if t == nil {
			return
		}
		lv := tray.Info
		switch level {
		case events.LevelAlert:
			lv = tray.Error
			lastAlert.Lock()
			alertPending = true
			lastAlert.Unlock()
		case events.LevelWarn:
			lv = tray.Warning
		}
		t.Notify(title, text, lv)
	}

	refresh := make(chan struct{}, 1)
	app, err := gui.New(gui.Options{
		Version:    version,
		ConfigPath: cfgPath,
		Notify:     notify,
		OnChange: func() {
			select {
			case refresh <- struct{}{}:
			default:
			}
		},
	})
	if err != nil {
		return fmt.Errorf("could not start AVSuite: %w", err)
	}

	srv, err := gui.NewServer(app)
	if err != nil {
		return fmt.Errorf("could not start the dashboard server: %w", err)
	}
	go func() {
		if err := srv.Serve(); err != nil {
			logx.L().Error("dashboard server", "err", err)
		}
	}()
	info := instanceInfo{URL: srv.BaseURL(), Token: srv.Token(), PID: os.Getpid()}
	if err := writeInfo(info); err != nil {
		logx.L().Warn("could not record the running instance", "err", err)
	}
	defer os.Remove(infoPath())

	open := func(v string) {
		if err := desktop.OpenWindow(srv.LaunchURL(v)); err != nil {
			logx.L().Warn("could not open the dashboard", "err", err)
		}
	}

	const (
		miOpen = iota + 1
		miQuick
		miUpdate
		miPause
		miResume
		miExit
	)
	level, tip := app.TrayState()
	t, err = tray.New(tray.Options{
		ClassName:  trayClass,
		Log:        func(msg string) { logx.L().Info(msg) },
		Tooltip:    tip,
		Icon:       gui.TrayIcon(level),
		OnActivate: func() { open("") },
		OnBalloonClick: func() {
			lastAlert.Lock()
			v := "overview"
			if alertPending {
				v, alertPending = "history", false
			}
			lastAlert.Unlock()
			open(v)
		},
		Menu: func() []tray.Item {
			items := []tray.Item{
				{ID: miOpen, Label: "Open AVSuite", Default: true},
				{Separator: true},
				{ID: miQuick, Label: "Quick scan", Disabled: app.Scanning()},
				{ID: miUpdate, Label: "Update virus definitions"},
				{Separator: true},
			}
			if app.Paused() {
				items = append(items, tray.Item{ID: miResume, Label: "Resume real-time protection"})
			} else {
				items = append(items, tray.Item{ID: miPause, Label: "Pause real-time protection for 1 hour"})
			}
			return append(items, tray.Item{Separator: true},
				tray.Item{ID: miExit, Label: "Exit (stops real-time protection)"})
		},
		OnMenu: func(id int) {
			switch id {
			case miOpen:
				open("")
			case miQuick:
				if err := app.QuickScan(); err != nil {
					notify("AVSuite", err.Error(), events.LevelWarn)
				} else {
					open("scan")
				}
			case miUpdate:
				if err := app.UpdateSignatures(); err != nil {
					notify("AVSuite", err.Error(), events.LevelWarn)
				} else {
					notify("Updating virus definitions", "AVSuite will tell you when it is done.", events.LevelInfo)
				}
			case miPause:
				app.Pause(time.Hour)
			case miResume:
				app.Resume()
			case miExit:
				t.Quit()
			}
		},
	})
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	app.Start(ctx)

	// Ctrl+C when run from a terminal (the build host); a GUI-subsystem
	// process on Windows never sees it.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	go func() {
		select {
		case <-sig:
			t.Quit()
		case <-ctx.Done():
		}
	}()

	// Keep the tray icon in step with the overall health.
	go func() {
		last := level
		for {
			select {
			case <-ctx.Done():
				return
			case <-refresh:
			}
			// Coalesce bursts (a scan finding many files fires one change
			// per file).
			time.Sleep(300 * time.Millisecond)
			select {
			case <-refresh:
			default:
			}
			lv, tip := app.TrayState()
			t.SetTooltip(tip)
			if lv != last {
				t.SetIcon(gui.TrayIcon(lv))
				last = lv
			}
		}
	}()

	if len(scanPaths) > 0 {
		if err := app.ScanPaths(scanPaths); err != nil {
			notify("AVSuite", err.Error(), events.LevelWarn)
		}
	}
	if !background || len(scanPaths) > 0 {
		go open(view)
	}
	logx.L().Info("avsuite started", "version", version, "dashboard", srv.BaseURL(),
		"background", background, "args", strings.Join(scanPaths, " "))

	err = t.Run()
	logx.L().Info("avsuite exiting")
	cancel()
	app.Shutdown()
	srv.Shutdown()
	return err
}
