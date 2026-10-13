//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"avsuite/internal/events"
	"avsuite/internal/logx"
	"avsuite/internal/paths"
	"avsuite/internal/update"
)

const (
	firstCheckDelay = 90 * time.Second
	pollInterval    = 5 * time.Second
)

// pending is written just before the installer runs and read by the next
// copy of the service, which the installer starts at the end. It says which
// sessions had the app running so they get it back.
type pending struct {
	Version  string    `json:"version"`
	From     string    `json:"from"`
	Sessions []uint32  `json:"sessions"`
	Started  time.Time `json:"started"`
}

func pendingPath() string { return filepath.Join(update.Dir(paths.DataDir()), "pending.json") }

// ------------------------------------------------------------- service ----

type handler struct{}

func runService() int {
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		fmt.Fprintln(os.Stderr, "avupdate: 'service' is run by the service manager; use 'avupdate install'")
		return 2
	}
	if err := svc.Run(serviceName, handler{}); err != nil {
		logx.L().Error("update service failed", "err", err)
		return 1
	}
	return 0
}

func (handler) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		worker(ctx)
	}()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(10 * time.Second):
				}
				return false, 0
			}
		case <-done:
			// The worker handed over to the installer, which replaces this
			// executable and starts the service again when it is done.
			cancel()
			return false, 0
		}
	}
}

type updater struct {
	ctx context.Context
	st  update.Status
}

func worker(ctx context.Context) {
	cfg := loadConfig()
	logx.Setup(cfg.Logging.Dir, cfg.Logging.Verbose)
	w := &updater{ctx: ctx}
	if prev, ok := update.ReadStatus(paths.DataDir()); ok {
		w.st = prev
	}
	w.st.Current = version
	w.st.State = "idle"
	w.st.Available = nil
	w.st.AutoInstall = cfg.Update.AutoInstall
	w.finishPending()
	w.save()
	logx.L().Info("update service started", "version", version, "channels", channelList(cfg))

	next := time.Now().Add(firstCheckDelay)
	t := time.NewTicker(pollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if r, ok := update.TakeRequest(paths.DataDir()); ok {
			if w.check(r.Action == "install", true) {
				return
			}
			continue
		}
		if time.Now().After(next) {
			if w.check(false, false) {
				return
			}
			hours := loadConfig().Update.CheckHours
			// Jitter, so many machines do not all hit the server at once.
			d := time.Duration(hours) * time.Hour
			next = time.Now().Add(d - d/10 + time.Duration(rand.Int63n(int64(d/5)+1)))
		}
	}
}

func (w *updater) save() {
	if err := update.WriteStatus(paths.DataDir(), w.st); err != nil {
		logx.L().Warn("writing update status", "err", err)
	}
}

func record(ev events.Event) {
	ev.Source = "updater"
	events.Append(paths.DataDir(), ev)
}

// check looks for a release and installs it if allowed. It reports true when
// the installer has been started and the service should exit.
func (w *updater) check(forceInstall, userAsked bool) bool {
	cfg := loadConfig()
	w.st.AutoInstall = cfg.Update.AutoInstall
	if !cfg.Update.Enabled && !userAsked {
		w.st.State = "disabled"
		w.save()
		return false
	}
	w.st.State = "checking"
	w.save()
	ctx, cancel := context.WithTimeout(w.ctx, 2*time.Minute)
	m, base, err := newClient(cfg).Check(ctx)
	cancel()
	w.st.LastCheck = time.Now()
	w.st.State = "idle"
	if err != nil {
		w.st.LastError = err.Error()
		w.save()
		logx.L().Warn("update check failed", "err", err)
		return false
	}
	w.st.LastError = ""
	newer, _ := update.Newer(m.Version, version)
	if !newer {
		w.st.Available = nil
		w.save()
		return false
	}
	announce := w.st.Available == nil || w.st.Available.Version != m.Version
	w.st.Available, w.st.Channel = m, base
	w.save()
	if !(cfg.Update.AutoInstall || forceInstall) {
		if announce {
			record(events.Event{Kind: events.KindUpdate, Title: "AVSuite " + m.Version + " is available",
				Detail: "Install it from Settings → Updates."})
		}
		return false
	}
	if err := w.install(m, base); err != nil {
		w.st.State = "idle"
		w.st.LastError = err.Error()
		w.save()
		logx.L().Error("update failed", "version", m.Version, "err", err)
		record(events.Event{Kind: events.KindUpdate, Level: events.LevelWarn,
			Title: "Update to AVSuite " + m.Version + " failed", Detail: err.Error()})
		return false
	}
	return true
}

func (w *updater) install(m *update.Manifest, base string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	installDir := filepath.Dir(self)
	dir := filepath.Join(installDir, "update")

	w.st.State = "downloading"
	w.save()
	if err := prepareDir(dir); err != nil {
		return fmt.Errorf("preparing %s: %w", dir, err)
	}
	ctx, cancel := context.WithTimeout(w.ctx, 30*time.Minute)
	defer cancel()
	inst, err := newClient(loadConfig()).Download(ctx, base, m, dir)
	if err != nil {
		return fmt.Errorf("downloading: %w", err)
	}
	if err := update.VerifyFile(inst, m); err != nil {
		return err
	}

	w.st.State = "installing"
	w.save()
	app := filepath.Join(installDir, "avsuite.exe")
	sessions := sessionsRunning("avsuite.exe")
	b, _ := json.Marshal(pending{Version: m.Version, From: version, Sessions: sessions, Started: time.Now()})
	if err := os.WriteFile(pendingPath(), b, 0o644); err != nil {
		return err
	}
	// Ask each running app to close itself, so tray icons go away cleanly
	// and a scan in progress is stopped rather than killed. The installer
	// force-closes anything left.
	for _, s := range sessions {
		if err := runInSession(s, app, "--quit"); err != nil {
			logx.L().Warn("asking the app to close", "session", s, "err", err)
		}
	}
	waitGone("avsuite.exe", 15*time.Second)

	logx.L().Info("installing update", "version", m.Version, "installer", inst, "sessions", sessions)
	record(events.Event{Kind: events.KindUpdate, Title: "Installing AVSuite " + m.Version})
	cmd := exec.Command(inst, "/S")
	cmd.Dir = dir
	// The installer stops and replaces this service, so it must outlive it.
	const detached, newGroup, breakaway = 0x00000008, 0x00000200, 0x01000000
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: detached | newGroup | breakaway}
	if err := cmd.Start(); err != nil {
		cmd = exec.Command(inst, "/S")
		cmd.Dir = dir
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: detached | newGroup}
		if err2 := cmd.Start(); err2 != nil {
			os.Remove(pendingPath())
			for _, s := range sessions {
				runInSession(s, app, "--background")
			}
			return fmt.Errorf("starting the installer: %w", err2)
		}
	}
	cmd.Process.Release()
	return nil
}

// finishPending runs in the service the installer started: it brings the app
// back in the sessions that had it and records how the update went.
func (w *updater) finishPending() {
	b, err := os.ReadFile(pendingPath())
	if err != nil {
		return
	}
	os.Remove(pendingPath())
	var p pending
	if json.Unmarshal(b, &p) != nil {
		return
	}
	self, _ := os.Executable()
	app := filepath.Join(filepath.Dir(self), "avsuite.exe")
	running := map[uint32]bool{}
	for _, s := range sessionsRunning("avsuite.exe") {
		running[s] = true
	}
	for _, s := range p.Sessions {
		if running[s] {
			continue
		}
		if err := runInSession(s, app, "--background"); err != nil {
			logx.L().Warn("restarting the app after update", "session", s, "err", err)
		}
	}
	if p.Version == version {
		w.st.Installed, w.st.InstalledAt = version, time.Now()
		logx.L().Info("update installed", "from", p.From, "to", version)
		record(events.Event{Kind: events.KindUpdate, Title: "AVSuite updated to " + version,
			Detail: "Updated automatically from " + p.From + "."})
	} else {
		record(events.Event{Kind: events.KindUpdate, Level: events.LevelWarn,
			Title:  "Update to AVSuite " + p.Version + " did not complete",
			Detail: "Still running " + version + "."})
	}
}

// prepareDir creates the download directory readable and writable only by
// SYSTEM and Administrators. The installer is run as SYSTEM from here, so if
// an ordinary user could write to it they could swap the file after the hash
// check and get their own program run as SYSTEM.
func prepareDir(dir string) error {
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// ------------------------------------------------------------ sessions ----

// sessionsRunning lists the sessions with a process of the given image name.
func sessionsRunning(image string) []uint32 {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	seen := map[uint32]bool{}
	var out []uint32
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if !strings.EqualFold(windows.UTF16ToString(e.ExeFile[:]), image) {
			continue
		}
		var sid uint32
		if windows.ProcessIdToSessionId(e.ProcessID, &sid) == nil && sid != 0 && !seen[sid] {
			seen[sid] = true
			out = append(out, sid)
		}
	}
	return out
}

func waitGone(image string, d time.Duration) {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) && len(sessionsRunning(image)) > 0 {
		time.Sleep(250 * time.Millisecond)
	}
}

// runInSession starts exe as the user logged on to a session, on their
// desktop and with their environment, which needs the SYSTEM account.
func runInSession(session uint32, exe, args string) error {
	var tok windows.Token
	if err := windows.WTSQueryUserToken(session, &tok); err != nil {
		return fmt.Errorf("no user token for session %d: %w", session, err)
	}
	defer tok.Close()
	var primary windows.Token
	if err := windows.DuplicateTokenEx(tok, windows.MAXIMUM_ALLOWED, nil,
		windows.SecurityIdentification, windows.TokenPrimary, &primary); err != nil {
		return err
	}
	defer primary.Close()
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, primary, false); err != nil {
		return err
	}
	defer windows.DestroyEnvironmentBlock(env)

	desktop, _ := windows.UTF16PtrFromString(`winsta0\default`)
	cmdline, _ := windows.UTF16PtrFromString(syscall.EscapeArg(exe) + " " + args)
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	si := windows.StartupInfo{Desktop: desktop}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(primary, nil, cmdline, nil, nil, false,
		windows.CREATE_UNICODE_ENVIRONMENT, env, dir, &si, &pi); err != nil {
		return err
	}
	windows.CloseHandle(pi.Thread)
	windows.CloseHandle(pi.Process)
	return nil
}

// --------------------------------------------------------- registration ----

func cmdInstall() int {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "avupdate:", err)
		return 2
	}
	m, err := mgr.Connect()
	if err != nil {
		fmt.Fprintln(os.Stderr, "avupdate: connecting to the service manager (run elevated):", err)
		return 2
	}
	defer m.Disconnect()

	c := mgr.Config{
		DisplayName:      "AVSuite Update",
		Description:      "Keeps AVSuite up to date. Installs only releases signed by the AVSuite release key.",
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
	}
	s, err := m.OpenService(serviceName)
	if err == nil {
		// Already registered (an upgrade): point it at this binary.
		cur, cerr := s.Config()
		if cerr == nil {
			cur.BinaryPathName = syscall.EscapeArg(exe) + " service"
			cur.DisplayName, cur.Description, cur.StartType, cur.DelayedAutoStart = c.DisplayName, c.Description, c.StartType, c.DelayedAutoStart
			err = s.UpdateConfig(cur)
		}
	} else {
		s, err = m.CreateService(serviceName, exe, c, "service")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "avupdate: registering the service:", err)
		return 2
	}
	defer s.Close()
	// Come back after a crash; a clean exit to hand over to the installer is
	// not a failure and is not affected.
	s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: time.Minute},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Minute},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Minute},
	}, 24*60*60)
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		fmt.Fprintln(os.Stderr, "avupdate: starting the service:", err)
		return 1
	}
	fmt.Println("AVSuite Update service registered and started")
	return 0
}

func cmdUninstall() int {
	m, err := mgr.Connect()
	if err != nil {
		fmt.Fprintln(os.Stderr, "avupdate:", err)
		return 2
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return 0 // not installed
	}
	defer s.Close()
	if st, err := s.Control(svc.Stop); err == nil {
		deadline := time.Now().Add(15 * time.Second)
		for st.State != svc.Stopped && time.Now().Before(deadline) {
			time.Sleep(300 * time.Millisecond)
			if st, err = s.Query(); err != nil {
				break
			}
		}
	}
	if err := s.Delete(); err != nil {
		fmt.Fprintln(os.Stderr, "avupdate: removing the service:", err)
		return 1
	}
	fmt.Println("AVSuite Update service removed")
	return 0
}
