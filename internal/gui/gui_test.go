package gui

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"avsuite/internal/config"
	"avsuite/internal/paths"
)

// newTestApp builds an App on a throwaway data directory with no ClamAV or
// YARA available, which is enough to drive the API.
func newTestApp(t *testing.T) (*App, *Server) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(dir, "data"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "cfg"))
	cfg := config.Default()
	cfg.ClamAV.ClamdAddress = "127.0.0.1:1" // nothing listens there
	cfg.ClamAV.FallbackToClamscan = false
	cfg.YARA.Binary = filepath.Join(dir, "no-yara")
	cfg.Monitor.WatchPaths = []string{dir}
	if err := cfg.Save(paths.ConfigFile()); err != nil {
		t.Fatal(err)
	}
	app, err := New(Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	app.Start(ctx)
	t.Cleanup(cancel)
	srv, err := NewServer(app)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	t.Cleanup(srv.Shutdown)
	return app, srv
}

func do(t *testing.T, srv *Server, method, path string, body any, hdr map[string]string) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, srv.BaseURL()+path, r)
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func TestAPIRequiresTheSecret(t *testing.T) {
	_, srv := newTestApp(t)
	auth := map[string]string{"Authorization": "Bearer " + srv.Token()}

	if code, _ := do(t, srv, "GET", "/api/state", nil, nil); code != 401 {
		t.Errorf("no credentials: %d, want 401", code)
	}
	if code, _ := do(t, srv, "GET", "/api/state", nil, map[string]string{"Authorization": "Bearer wrong"}); code != 401 {
		t.Errorf("wrong token: %d, want 401", code)
	}
	if code, _ := do(t, srv, "GET", "/", nil, nil); code != 401 {
		t.Errorf("page without cookie: %d, want 401", code)
	}
	if code, _ := do(t, srv, "GET", "/api/state", nil, auth); code != 200 {
		t.Errorf("valid token: %d, want 200", code)
	}
	// DNS rebinding: a hostile name resolving to 127.0.0.1.
	rebind := map[string]string{"Authorization": "Bearer " + srv.Token(), "Host": "evil.example:80"}
	if code, _ := do(t, srv, "GET", "/api/state", nil, rebind); code != http.StatusMisdirectedRequest {
		t.Errorf("foreign Host: %d, want 421", code)
	}
	// A cross-site form cannot add custom headers.
	if code, _ := do(t, srv, "POST", "/api/ack", map[string]any{}, auth); code != 403 {
		t.Errorf("POST without X-AVSuite: %d, want 403", code)
	}
	auth["X-AVSuite"] = "1"
	if code, _ := do(t, srv, "POST", "/api/ack", map[string]any{}, auth); code != 200 {
		t.Errorf("POST with X-AVSuite: %d, want 200", code)
	}
}

func TestLaunchSetsStrictCookieAndRedirects(t *testing.T) {
	_, srv := newTestApp(t)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(srv.LaunchURL("quarantine"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/#quarantine" {
		t.Fatalf("launch: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	c := resp.Cookies()
	if len(c) != 1 || !c[0].HttpOnly || c[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie: %+v", c)
	}
	// An unknown view must not become an open redirect.
	resp, _ = client.Get(srv.LaunchURL("//evil.example"))
	resp.Body.Close()
	if loc := resp.Header.Get("Location"); loc != "/" {
		t.Errorf("unknown view redirected to %q", loc)
	}
}

func TestRestoreWithExclusion(t *testing.T) {
	app, srv := newTestApp(t)
	f := filepath.Join(t.TempDir(), "tool.exe")
	os.WriteFile(f, []byte("not really malware"), 0o644)
	e, err := app.vault.Quarantine(f, "Test.Detection", "yara", "high")
	if err != nil {
		t.Fatal(err)
	}
	hdr := map[string]string{"Authorization": "Bearer " + srv.Token(), "X-AVSuite": "1"}
	code, body := do(t, srv, "POST", "/api/quarantine/restore", map[string]any{"id": e.ID, "exclude": true}, hdr)
	if code != 200 {
		t.Fatalf("restore: %d %s", code, body)
	}
	if b, err := os.ReadFile(f); err != nil || string(b) != "not really malware" {
		t.Fatalf("restored content %q, %v", b, err)
	}
	cfg, _ := app.current()
	if !cfg.IsExcluded(f) {
		t.Error("restored file was not excluded")
	}
	saved, _ := config.Load(paths.ConfigFile())
	if !saved.IsExcluded(f) {
		t.Error("exclusion was not saved to config.yaml")
	}

	// Restoring onto an occupied path keeps the existing file.
	e2, _ := app.vault.Quarantine(f, "Test.Detection", "yara", "high")
	os.WriteFile(f, []byte("newer file"), 0o644)
	code, body = do(t, srv, "POST", "/api/quarantine/restore", map[string]any{"id": e2.ID}, hdr)
	if code != 200 {
		t.Fatalf("second restore: %d %s", code, body)
	}
	if b, _ := os.ReadFile(f); string(b) != "newer file" {
		t.Error("restore overwrote an existing file")
	}
	if !strings.Contains(string(body), "(restored)") {
		t.Errorf("restore target not renamed: %s", body)
	}
}

func TestCustomScanQueuesWhileRunning(t *testing.T) {
	app, _ := newTestApp(t)
	dir := t.TempDir()
	for i := 0; i < 3; i++ {
		os.WriteFile(filepath.Join(dir, string(rune('a'+i))+".txt"), []byte("x"), 0o644)
	}
	app.scans.mu.Lock()
	app.scans.job = &scanJob{Running: true, cancel: func() {}}
	app.scans.mu.Unlock()
	if _, err := app.scans.start("custom", []string{dir}, "gui"); err != nil {
		t.Fatalf("queueing: %v", err)
	}
	if _, err := app.scans.start("quick", nil, "gui"); err != errScanRunning {
		t.Errorf("quick scan while running: %v, want errScanRunning", err)
	}
	if len(app.scans.queued) != 1 {
		t.Fatalf("queued = %v", app.scans.queued)
	}
	// Finish the fake job the way run does, then check the queue drains.
	app.scans.mu.Lock()
	app.scans.job.Running = false
	app.scans.mu.Unlock()
	app.scans.start("custom", app.scans.queued, "gui")
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if s := app.scans.snapshot(false); s != nil && !s.Running && s.Files == 3 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("queued scan did not run: %+v", app.scans.snapshot(false))
}

func TestSettingsValidation(t *testing.T) {
	app, _ := newTestApp(t)
	cfg, _ := app.current()
	s := settingsFrom(cfg, "")
	s.ClamAVEnabled, s.YaraEnabled, s.HeuristicsEnabled = false, false, false
	if err := app.applySettings(s); err == nil {
		t.Error("turning every engine off was accepted")
	}
	s = settingsFrom(cfg, "")
	s.RealtimeAction = "delete"
	if err := app.applySettings(s); err == nil {
		t.Error("unknown action was accepted")
	}
	s = settingsFrom(cfg, "")
	s.RealtimeAction = "report"
	s.ExcludePaths = append(s.ExcludePaths, "  C:\\Trusted  ", "c:\\trusted", "")
	if err := app.applySettings(s); err != nil {
		t.Fatal(err)
	}
	cfg, _ = app.current()
	if cfg.Monitor.Action != "report" {
		t.Errorf("action = %q", cfg.Monitor.Action)
	}
	n := 0
	for _, p := range cfg.Scan.ExcludePaths {
		if strings.EqualFold(p, `C:\Trusted`) {
			n++
		}
	}
	if n != 1 {
		t.Errorf("exclusions not cleaned: %q", cfg.Scan.ExcludePaths)
	}
}

func TestSignatureDateFromClamdVersion(t *testing.T) {
	app, _ := newTestApp(t)
	var st = app.engineStatus(false)
	st.ClamdVersion = "ClamAV 1.5.4/28113/Thu Sep  3 23:25:45 2026"
	sig := app.signatures(st)
	if !sig.Known || sig.Version != "28113" || sig.UpdatedAt.Day() != 3 || sig.UpdatedAt.Hour() != 23 {
		t.Errorf("signatures = %+v", sig)
	}
}

// Changing exclusions must not tear down the watcher: re-registering every
// directory watch takes long enough on a real profile to leave a blind spot.
func TestExclusionChangeKeepsMonitorRunning(t *testing.T) {
	app, _ := newTestApp(t)
	// Give the monitor something to run on: YARA via a stub is not needed,
	// the loop only needs a monitor instance to exist.
	cfg, eng := app.current()
	mon := monitorForTest(app, cfg, eng)
	if err := app.addExclusion(`C:\somewhere\trusted.exe`); err != nil {
		t.Fatal(err)
	}
	app.prot.mu.Lock()
	still := app.prot.mon == mon
	app.prot.mu.Unlock()
	if !still {
		t.Fatal("an exclusion change restarted the monitor")
	}
	if c, _ := app.current(); !c.IsExcluded(`C:\somewhere\trusted.exe`) {
		t.Error("exclusion not applied")
	}
}
