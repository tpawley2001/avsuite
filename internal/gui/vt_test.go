package gui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"avsuite/internal/config"
	"avsuite/internal/events"
	"avsuite/internal/virustotal"
)

// fakeVT flags every hash with 3 engines, so answers read as "few".
func fakeVT(t *testing.T, calls *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("x-apikey") != "goodkey" {
			w.WriteHeader(401)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/api/v3/files/")
		w.Write([]byte(`{"data":{"id":"` + id + `","attributes":{"last_analysis_stats":{"malicious":3,"undetected":67}}}}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func enableVT(t *testing.T, app *App, url string, auto bool) {
	t.Helper()
	err := app.updateConfig(func(c *config.Config) {
		c.VirusTotal.Enabled = true
		c.VirusTotal.APIKey = "goodkey"
		c.VirusTotal.APIURL = url + "/api/v3/"
		c.VirusTotal.AutoCheck = auto
	}, "test")
	if err != nil {
		t.Fatal(err)
	}
}

func TestVTSettingsNeedAKey(t *testing.T) {
	app, srv := newTestApp(t)
	cfg, _ := app.current()
	s := settingsFrom(cfg, "")
	s.VirusTotalEnabled = true
	hdr := map[string]string{"Authorization": "Bearer " + srv.Token(), "X-AVSuite": "1"}
	if code, body := do(t, srv, "PUT", "/api/settings", s, hdr); code != 400 || !strings.Contains(string(body), "API key") {
		t.Fatalf("enabling without a key: %d %s", code, body)
	}
	s.VirusTotalAPIKey = "  somekey  "
	if code, body := do(t, srv, "PUT", "/api/settings", s, hdr); code != 200 {
		t.Fatalf("enabling with a key: %d %s", code, body)
	}
	if cfg, _ := app.current(); cfg.VirusTotal.APIKey != "somekey" || !cfg.VirusTotal.Enabled {
		t.Fatalf("not saved: %+v", cfg.VirusTotal)
	}
	if !app.vt.status().Enabled {
		t.Fatal("service not reconfigured after settings change")
	}
}

func TestVTLookupOffIsConflict(t *testing.T) {
	_, srv := newTestApp(t)
	hdr := map[string]string{"Authorization": "Bearer " + srv.Token(), "X-AVSuite": "1"}
	if code, _ := do(t, srv, "POST", "/api/virustotal", map[string]string{"sha256": virustotal.EICARSHA256}, hdr); code != 409 {
		t.Fatalf("lookup while off: %d, want 409", code)
	}
	if code, _ := do(t, srv, "POST", "/api/virustotal/open", map[string]string{"sha256": "https://evil.example/"}, hdr); code != 400 {
		t.Fatalf("open with a non-hash: %d, want 400", code)
	}
}

func TestVTOnDemandAnnotatesQuarantine(t *testing.T) {
	var calls atomic.Int32
	vt := fakeVT(t, &calls)
	app, srv := newTestApp(t)
	enableVT(t, app, vt.URL, false)

	f := filepath.Join(t.TempDir(), "tool.exe")
	os.WriteFile(f, []byte("flagged by heuristics"), 0o644)
	e, err := app.vault.Quarantine(f, "Suspicious.PE.Heuristics", "heuristic", "medium")
	if err != nil {
		t.Fatal(err)
	}
	hdr := map[string]string{"Authorization": "Bearer " + srv.Token(), "X-AVSuite": "1"}
	code, body := do(t, srv, "POST", "/api/virustotal", map[string]string{"sha256": e.SHA256}, hdr)
	if code != 200 || !strings.Contains(string(body), "3 of 70 engines") {
		t.Fatalf("lookup: %d %s", code, body)
	}
	code, body = do(t, srv, "GET", "/api/quarantine", nil, hdr)
	var out struct {
		Entries []struct {
			ID         string             `json:"id"`
			SHA256     string             `json:"sha256"`
			VirusTotal *virustotal.Report `json:"virustotal"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(body, &out); err != nil || code != 200 || len(out.Entries) != 1 {
		t.Fatalf("list: %d %s", code, body)
	}
	got := out.Entries[0]
	if got.ID != e.ID || got.SHA256 != e.SHA256 || got.VirusTotal == nil || got.VirusTotal.Assessment != virustotal.AssessFew {
		t.Fatalf("entry not annotated: %+v", got)
	}
	// A second lookup is served from the cache.
	do(t, srv, "POST", "/api/virustotal", map[string]string{"sha256": e.SHA256}, hdr)
	if calls.Load() != 1 {
		t.Fatalf("VirusTotal called %d times, want 1", calls.Load())
	}
}

func TestVTAutoCheckRecordsOpinionNotThreat(t *testing.T) {
	var calls atomic.Int32
	vt := fakeVT(t, &calls)
	app, _ := newTestApp(t)
	enableVT(t, app, vt.URL, true)
	app.acknowledge()
	time.Sleep(5 * time.Millisecond)

	sha := strings.Repeat("ab", 32)
	done := make(chan struct{})
	cb := app.realtimeSecondOpinion(`C:\Users\x\Downloads\setup.exe`)
	app.vt.autoCheck(sha, func(r *virustotal.Report) { cb(r); close(done) })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("background lookup never ran")
	}
	if r, pending := app.vt.report(sha); r == nil || pending {
		t.Fatalf("report %v pending %v", r, pending)
	}
	evs := events.Recent(app.dataDir, 5)
	if len(evs) == 0 || evs[0].Kind != events.KindOpinion || !strings.Contains(evs[0].Detail, "3 of 70") {
		t.Fatalf("no opinion event: %+v", evs)
	}
	if n := app.unseenThreats(); n != 0 {
		t.Fatalf("a second opinion counted as %d unseen threats", n)
	}

	// With auto-check off, nothing is queued.
	enableVT(t, app, vt.URL, false)
	app.vt.autoCheck(strings.Repeat("cd", 32), nil)
	if st := app.vt.status(); st.Pending != 0 {
		t.Fatalf("queued with auto-check off: %+v", st)
	}
}
