package gui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"avsuite/internal/desktop"
	"avsuite/internal/events"
	"avsuite/internal/logx"
	"avsuite/internal/quarantine"
	"avsuite/internal/update"
	"avsuite/internal/virustotal"
)

//go:embed web
var webFS embed.FS

//go:embed assets/avsuite.ico
var faviconICO []byte

const cookieName = "avsuite_session"

// Server is the dashboard's HTTP side, bound to loopback only.
//
// Loopback is not a security boundary on its own: any local process, and any
// web page the user visits, can send requests to 127.0.0.1. So every request
// must prove it knows the per-launch secret (as a cookie set by /launch, or a
// bearer token for the second-instance hand-off), the Host header must be our
// own address (which defeats DNS rebinding), and state-changing requests must
// carry a custom header that a cross-site form cannot set.
type Server struct {
	app   *App
	token string
	ln    net.Listener
	srv   *http.Server
	host  string
}

// NewServer listens on a random loopback port.
func NewServer(app *App) (*Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		ln.Close()
		return nil, err
	}
	s := &Server{app: app, token: hex.EncodeToString(b[:]), ln: ln, host: ln.Addr().String()}
	s.srv = &http.Server{Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second}
	return s, nil
}

// BaseURL is http://127.0.0.1:<port>.
func (s *Server) BaseURL() string { return "http://" + s.host }

// Token is the per-launch secret.
func (s *Server) Token() string { return s.token }

// LaunchURL opens the dashboard on the given view (overview, scan, ...).
func (s *Server) LaunchURL(view string) string {
	u := s.BaseURL() + "/launch?t=" + s.token
	if view != "" {
		u += "&view=" + view
	}
	return u
}

// Serve blocks until Shutdown.
func (s *Server) Serve() error {
	err := s.srv.Serve(s.ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown stops the server.
func (s *Server) Shutdown() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	s.srv.Shutdown(ctx)
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(webFS, "web")
	files := http.FileServer(http.FS(static))

	mux.HandleFunc("GET /launch", s.handleLaunch)
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/x-icon")
		w.Write(faviconICO)
	})
	mux.Handle("GET /", files)

	mux.HandleFunc("GET /api/state", s.handleState)
	mux.HandleFunc("POST /api/refresh", s.handleRefresh)
	mux.HandleFunc("POST /api/ack", s.handleAck)

	mux.HandleFunc("GET /api/scan", s.handleScanGet)
	mux.HandleFunc("POST /api/scan", s.handleScanStart)
	mux.HandleFunc("POST /api/scan/cancel", s.handleScanCancel)
	mux.HandleFunc("POST /api/scan/quarantine", s.handleScanQuarantine)

	mux.HandleFunc("GET /api/quarantine", s.handleQuarantineList)
	mux.HandleFunc("POST /api/quarantine/restore", s.handleRestore)
	mux.HandleFunc("POST /api/quarantine/verify", s.handleVerify)
	mux.HandleFunc("POST /api/quarantine/delete", s.handleDelete)

	mux.HandleFunc("GET /api/events", s.handleEvents)
	mux.HandleFunc("GET /api/settings", s.handleSettingsGet)
	mux.HandleFunc("PUT /api/settings", s.handleSettingsPut)

	mux.HandleFunc("POST /api/protection", s.handleProtection)
	mux.HandleFunc("POST /api/update", s.handleUpdate)
	mux.HandleFunc("GET /api/update", s.handleUpdateGet)
	mux.HandleFunc("POST /api/repair", s.handleRepair)
	mux.HandleFunc("POST /api/app-update", s.handleAppUpdate)
	mux.HandleFunc("POST /api/browse", s.handleBrowse)
	mux.HandleFunc("POST /api/open", s.handleOpen)

	mux.HandleFunc("POST /api/virustotal", s.handleVTLookup)
	mux.HandleFunc("POST /api/virustotal/test", s.handleVTTest)
	mux.HandleFunc("POST /api/virustotal/open", s.handleVTOpen)

	return s.guard(mux)
}

func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy",
			"default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'")

		if r.Host != s.host {
			http.Error(w, "bad host", http.StatusMisdirectedRequest)
			return
		}
		if r.URL.Path == "/launch" {
			next.ServeHTTP(w, r)
			return
		}
		if !s.authorised(r) {
			if r.Method == http.MethodGet && !strings.HasPrefix(r.URL.Path, "/api/") {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `<!doctype html><meta charset="utf-8"><title>AVSuite</title><body>This dashboard link has expired. Open AVSuite from the Start menu or the tray icon.`)
				return
			}
			http.Error(w, "unauthorised", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet && r.Header.Get("X-AVSuite") != "1" {
			http.Error(w, "missing request header", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authorised(r *http.Request) bool {
	if c, err := r.Cookie(cookieName); err == nil && s.tokenOK(c.Value) {
		return true
	}
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		return s.tokenOK(strings.TrimPrefix(auth, "Bearer "))
	}
	return false
}

func (s *Server) tokenOK(v string) bool {
	return subtle.ConstantTimeCompare([]byte(v), []byte(s.token)) == 1
}

// handleLaunch trades the secret in the URL for a cookie, then redirects so
// the secret does not linger in the address or history.
func (s *Server) handleLaunch(w http.ResponseWriter, r *http.Request) {
	if !s.tokenOK(r.URL.Query().Get("t")) {
		http.Error(w, "This dashboard link has expired. Open AVSuite from the Start menu or the tray icon.", http.StatusUnauthorized)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: s.token, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	target := "/"
	switch v := r.URL.Query().Get("view"); v {
	case "overview", "scan", "quarantine", "history", "settings":
		target = "/#" + v
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// ------------------------------------------------------------- helpers ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func readJSON(r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		return fmt.Errorf("bad request: %w", err)
	}
	return nil
}

// ------------------------------------------------------------- handlers ----

type stateResponse struct {
	Version    string          `json:"version"`
	Health     Health          `json:"health"`
	Protection ProtectionState `json:"protection"`
	Engines    any             `json:"engines"`
	Signatures Signatures      `json:"signatures"`
	Scan       *ScanSnapshot   `json:"scan,omitempty"`
	LastScan   *events.Event   `json:"last_scan,omitempty"`
	Update     UpdateState     `json:"update"`
	Quarantine int             `json:"quarantine_count"`
	Unseen     int             `json:"unseen_threats"`
	Recent     []events.Event  `json:"recent"`
	Config     struct {
		ClamAV     bool `json:"clamav"`
		YARA       bool `json:"yara"`
		Heuristics bool `json:"heuristics"`
		Reputation bool `json:"reputation"`
		AutoQuar   bool `json:"auto_quarantine"`
	} `json:"config"`
	DataDir    string         `json:"data_dir"`
	AppUpdate  *update.Status `json:"app_update,omitempty"`
	VirusTotal VTStatus       `json:"virustotal"`
}

func (s *Server) buildState() stateResponse {
	a := s.app
	st := a.engineStatus(false)
	cfg, _ := a.current()
	resp := stateResponse{
		Version:    a.Version,
		Health:     a.health(st),
		Protection: a.prot.snapshot(),
		Engines:    st,
		Signatures: a.signatures(st),
		Scan:       a.scans.snapshot(false),
		Update:     a.update.snapshot(false),
		Unseen:     a.unseenThreats(),
		DataDir:    a.dataDir,
		VirusTotal: a.vt.status(),
	}
	resp.Config.ClamAV = cfg.ClamAV.Enabled
	resp.Config.YARA = cfg.YARA.Enabled
	resp.Config.Heuristics = cfg.Heuristics.Enabled
	resp.Config.Reputation = cfg.Reputation.Enabled
	resp.Config.AutoQuar = cfg.Quarantine.AutoQuarantine
	for _, e := range a.vault.List() {
		if !e.Restored {
			resp.Quarantine++
		}
	}
	if ev, ok := events.Last(a.dataDir, events.KindScan); ok {
		resp.LastScan = &ev
	}
	resp.Recent = events.Recent(a.dataDir, 8)
	if us, ok := update.ReadStatus(a.dataDir); ok {
		resp.AppUpdate = &us
	}
	return resp
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.buildState())
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	s.app.engineStatus(true)
	s.app.changed()
	writeJSON(w, 200, s.buildState())
}

func (s *Server) handleAck(w http.ResponseWriter, r *http.Request) {
	if err := s.app.acknowledge(); err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleScanGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"scan":        s.app.scans.snapshot(true),
		"quick_paths": desktop.QuickScanPaths(),
		"full_paths":  desktop.FixedDrives(),
	})
}

func (s *Server) handleScanStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind  string   `json:"kind"`
		Paths []string `json:"paths"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err)
		return
	}
	snap, err := s.app.scans.start(req.Kind, req.Paths, "gui")
	if errors.Is(err, errScanRunning) {
		writeErr(w, 409, err)
		return
	}
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, map[string]any{"scan": snap})
}

func (s *Server) handleScanCancel(w http.ResponseWriter, r *http.Request) {
	s.app.scans.cancel()
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleScanQuarantine(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
		All  bool   `json:"all"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err)
		return
	}
	if !req.All && req.Path == "" {
		writeErr(w, 400, errors.New("path or all is required"))
		return
	}
	path := req.Path
	if req.All {
		path = ""
	}
	n, err := s.app.scans.quarantine(path)
	resp := map[string]any{"quarantined": n, "scan": s.app.scans.snapshot(true)}
	if err != nil {
		resp["error"] = err.Error()
	}
	writeJSON(w, 200, resp)
}

// qEntry is a vault entry with its VirusTotal second opinion, if any.
type qEntry struct {
	quarantine.Entry
	VirusTotal *virustotal.Report `json:"virustotal,omitempty"`
	VTPending  bool               `json:"virustotal_pending,omitempty"`
}

func (s *Server) handleQuarantineList(w http.ResponseWriter, r *http.Request) {
	list := s.app.vault.List()
	out := make([]qEntry, len(list))
	for i, e := range list {
		out[i].Entry = e
		out[i].VirusTotal, out[i].VTPending = s.app.vt.report(e.SHA256)
	}
	writeJSON(w, 200, map[string]any{"entries": out})
}

func (s *Server) handleRestore(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID      string `json:"id"`
		Exclude bool   `json:"exclude"`
		AsCopy  bool   `json:"as_copy"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err)
		return
	}
	a := s.app
	e, err := a.vault.Get(req.ID)
	if err != nil {
		writeErr(w, 404, err)
		return
	}
	dest := restoreTarget(e.OriginalPath, req.AsCopy)
	// Exclude first and wait for the monitor to restart with the exclusion:
	// otherwise real-time protection sees the restored file appear and puts
	// it straight back into quarantine.
	if req.Exclude {
		if err := a.addExclusion(dest); err != nil {
			writeErr(w, 500, err)
			return
		}
	}
	if err := a.vault.Restore(req.ID, dest); err != nil {
		writeErr(w, 500, err)
		return
	}
	a.record(events.Event{Kind: events.KindRestore, Source: "gui", Path: dest,
		Title: "Restored " + baseName(dest), Detail: e.Detection})
	writeJSON(w, 200, map[string]any{"ok": true, "path": dest, "excluded": req.Exclude})
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err)
		return
	}
	if err := s.app.vault.Verify(req.ID); err != nil {
		status := 200
		if errors.Is(err, quarantine.ErrNotFound) {
			status = 404
		}
		writeJSON(w, status, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err)
		return
	}
	e, err := s.app.vault.Get(req.ID)
	if err != nil {
		writeErr(w, 404, err)
		return
	}
	if err := s.app.vault.Delete(req.ID); err != nil {
		writeErr(w, 500, err)
		return
	}
	s.app.record(events.Event{Kind: events.KindDelete, Level: events.LevelWarn, Source: "gui", Path: e.OriginalPath,
		Title: "Permanently deleted " + baseName(e.OriginalPath), Detail: e.Detection})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 300
	}
	writeJSON(w, 200, map[string]any{"events": events.Recent(s.app.dataDir, limit)})
}

func (s *Server) handleSettingsGet(w http.ResponseWriter, r *http.Request) {
	cfg, _ := s.app.current()
	writeJSON(w, 200, settingsFrom(cfg, s.app.cfgPath))
}

func (s *Server) handleSettingsPut(w http.ResponseWriter, r *http.Request) {
	var req Settings
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err)
		return
	}
	if err := s.app.applySettings(req); err != nil {
		writeErr(w, 400, err)
		return
	}
	cfg, _ := s.app.current()
	writeJSON(w, 200, settingsFrom(cfg, s.app.cfgPath))
}

func (s *Server) handleProtection(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action  string `json:"action"`
		Minutes int    `json:"minutes"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err)
		return
	}
	switch req.Action {
	case "pause":
		if req.Minutes <= 0 || req.Minutes > 24*60 {
			req.Minutes = 60
		}
		s.app.Pause(time.Duration(req.Minutes) * time.Minute)
	case "resume":
		s.app.Resume()
	default:
		writeErr(w, 400, errors.New("action must be pause or resume"))
		return
	}
	// Let the supervisor act so the response reflects the new state.
	time.Sleep(150 * time.Millisecond)
	writeJSON(w, 200, s.buildState())
}

func (s *Server) handleUpdate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Elevated bool `json:"elevated"`
	}
	readJSON(r, &req)
	if req.Elevated {
		exe, err := siblingExe("avscan")
		if err == nil {
			err = desktop.RunElevated(exe, []string{"update-db"})
		}
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	if err := s.app.UpdateSignatures(); err != nil {
		writeErr(w, 409, err)
		return
	}
	writeJSON(w, 200, map[string]any{"update": s.app.update.snapshot(true)})
}

func (s *Server) handleUpdateGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"update": s.app.update.snapshot(true)})
}

// handleRepair re-registers and starts the ClamAV services through UAC.
func (s *Server) handleRepair(w http.ResponseWriter, r *http.Request) {
	exe, err := siblingExe("avsetup")
	if err == nil {
		err = desktop.RunElevated(exe, []string{"install-service"})
	}
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	// The services take a few seconds to answer; drop the cached status so
	// the next poll after that sees the truth.
	go func() {
		for i := 0; i < 12; i++ {
			time.Sleep(5 * time.Second)
			if s.app.engineStatus(true).ClamdReachable {
				s.app.prot.poke()
				s.app.changed()
				return
			}
		}
	}()
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleBrowse(w http.ResponseWriter, r *http.Request) {
	p, err := desktop.PickFolder()
	if errors.Is(err, desktop.ErrUnsupported) {
		writeErr(w, 501, err)
		return
	}
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]string{"path": p})
}

// handleOpen shows a folder in Explorer. Only known AVSuite folders and
// paths that exist can be opened.
func (s *Server) handleOpen(w http.ResponseWriter, r *http.Request) {
	var req struct {
		What string `json:"what"`
		Path string `json:"path"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err)
		return
	}
	cfg, _ := s.app.current()
	target := ""
	switch req.What {
	case "logs":
		target = cfg.Logging.Dir
	case "data":
		target = s.app.dataDir
	case "path":
		target = req.Path
	default:
		writeErr(w, 400, errors.New("unknown folder"))
		return
	}
	if _, err := os.Stat(target); err != nil {
		writeErr(w, 404, err)
		return
	}
	if err := desktop.OpenFolder(target); err != nil {
		logx.L().Warn("open folder", "path", target, "err", err)
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// handleAppUpdate asks the AVSuite Update service to check or install now.
// The service does the work (and the signature checks); this only drops a
// request file it polls.
func (s *Server) handleAppUpdate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err)
		return
	}
	if req.Action != "check" && req.Action != "install" {
		writeErr(w, 400, errors.New("action must be check or install"))
		return
	}
	if err := update.WriteRequest(s.app.dataDir, req.Action); err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------------------------------------------------------- virustotal ----

// vtError maps a lookup failure to an HTTP status the dashboard can explain.
func vtError(w http.ResponseWriter, err error) {
	var rl *virustotal.RateLimitError
	switch {
	case errors.As(err, &rl):
		w.Header().Set("Retry-After", strconv.Itoa(int(rl.RetryAfter.Seconds())+1))
		writeErr(w, http.StatusTooManyRequests, err)
	case errors.Is(err, virustotal.ErrDailyQuota):
		writeErr(w, http.StatusTooManyRequests, errors.New("today's 500 free VirusTotal lookups are used up; they reset at midnight UTC"))
	case errors.Is(err, errVTOff):
		writeErr(w, http.StatusConflict, err)
	case errors.Is(err, virustotal.ErrBadHash):
		writeErr(w, http.StatusBadRequest, err)
	case errors.Is(err, virustotal.ErrBadKey), errors.Is(err, virustotal.ErrNoKey):
		writeErr(w, http.StatusUnprocessableEntity, err)
	case errors.Is(err, context.DeadlineExceeded):
		writeErr(w, http.StatusGatewayTimeout, errors.New("VirusTotal did not answer in time; try again shortly"))
	default:
		writeErr(w, http.StatusBadGateway, err)
	}
}

// handleVTLookup checks one hash now. Only the hash leaves the PC.
func (s *Server) handleVTLookup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SHA256 string `json:"sha256"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err)
		return
	}
	rep, err := s.app.vt.lookupNow(r.Context(), req.SHA256)
	if err != nil {
		vtError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"report": rep, "summary": rep.Summary(), "virustotal": s.app.vt.status()})
}

// handleVTTest checks an API key, typed but not yet saved, against the EICAR
// test file's hash.
func (s *Server) handleVTTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		APIKey string `json:"api_key"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err)
		return
	}
	rep, err := s.app.vt.testKey(r.Context(), strings.TrimSpace(req.APIKey))
	if err != nil {
		vtError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "summary": rep.Summary()})
}

// handleVTOpen opens a hash's VirusTotal page in the default browser. Only a
// validated hash is accepted, so this cannot be used to open arbitrary URLs.
func (s *Server) handleVTOpen(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SHA256 string `json:"sha256"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err)
		return
	}
	if !virustotal.ValidHash(req.SHA256) {
		writeErr(w, 400, virustotal.ErrBadHash)
		return
	}
	if err := desktop.OpenURL(virustotal.GUILink(req.SHA256)); err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
