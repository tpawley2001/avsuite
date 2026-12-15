package gui

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"avsuite/internal/config"
	"avsuite/internal/engine"
	"avsuite/internal/events"
	"avsuite/internal/logx"
	"avsuite/internal/monitor"
)

// protection supervises the real-time monitor: it starts it, restarts it
// when the settings change, pauses it on request, and keeps retrying when it
// cannot start (typically at logon, before the ClamAV service is up).
type protection struct {
	app  *App
	wake chan struct{}

	mu          sync.Mutex
	state       string // starting, on, paused, off, error
	err         string
	since       time.Time
	pausedUntil time.Time
	mon         *monitor.Monitor
	monPaths    string // watch paths the running monitor registered
	generation  int    // bumped by every restart request
	running     int    // generation the monitor was last started with
	ran         *sync.Cond
}

// ProtectionState is what the dashboard shows.
type ProtectionState struct {
	State       string    `json:"state"`
	Error       string    `json:"error,omitempty"`
	Since       time.Time `json:"since"`
	PausedUntil time.Time `json:"paused_until,omitzero"`
	Action      string    `json:"action"`
	Directories int       `json:"directories"`
	WatchPaths  []string  `json:"watch_paths"`
}

const (
	retryNoEngine = 30 * time.Second
	retryFailed   = 60 * time.Second
)

func newProtection(a *App) *protection {
	p := &protection{app: a, wake: make(chan struct{}, 1), state: "starting", since: time.Now()}
	p.ran = sync.NewCond(&p.mu)
	return p
}

func (p *protection) snapshot() ProtectionState {
	cfg, _ := p.app.current()
	p.mu.Lock()
	defer p.mu.Unlock()
	s := ProtectionState{
		State: p.state, Error: p.err, Since: p.since, PausedUntil: p.pausedUntil,
		Action: cfg.Monitor.Action, WatchPaths: cfg.Monitor.WatchPaths,
	}
	if p.mon != nil {
		s.Directories = p.mon.WatchedCount()
	}
	return s
}

func (p *protection) setState(state, err string) {
	p.mu.Lock()
	changed := p.state != state || p.err != err
	if p.state != state {
		p.since = time.Now()
	}
	p.state, p.err = state, err
	p.mu.Unlock()
	if changed {
		logx.L().Info("real-time protection state", "state", state, "err", err)
		p.app.changed()
	}
}

func (p *protection) poke() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *protection) pause(d time.Duration) {
	p.mu.Lock()
	p.pausedUntil = time.Now().Add(d)
	p.mu.Unlock()
	p.app.record(events.Event{Kind: events.KindProtection, Level: events.LevelWarn, Source: "gui",
		Title: "Real-time protection paused", Detail: fmt.Sprintf("Resumes automatically after %s.", humanDuration(d))})
	p.poke()
}

func (p *protection) resume() {
	p.mu.Lock()
	wasPaused := !p.pausedUntil.IsZero()
	p.pausedUntil = time.Time{}
	p.mu.Unlock()
	if wasPaused {
		p.app.record(events.Event{Kind: events.KindProtection, Source: "gui", Title: "Real-time protection resumed"})
	}
	p.poke()
}

// apply puts a new configuration into effect. When only exclusions, the
// action or engine settings changed, the running monitor takes it on the spot:
// re-registering thousands of directory watches takes long enough to leave a
// real blind window. Otherwise the monitor is restarted. Either way it
// returns once the new configuration is what the monitor uses, so a caller
// about to restore a newly excluded file is safe.
func (p *protection) apply(cfg *config.Config, eng *engine.Engine) {
	p.mu.Lock()
	mon, paths := p.mon, p.monPaths
	p.mu.Unlock()
	if mon != nil && cfg.Monitor.Enabled && paths == watchKey(cfg) {
		mon.Reconfigure(cfg, eng)
		p.app.changed()
		return
	}
	p.restart()
}

func watchKey(cfg *config.Config) string {
	return strings.ToLower(strings.Join(cfg.Monitor.WatchPaths, "\x00"))
}

// restart stops the monitor and waits until the loop has started a new one
// (or decided not to).
func (p *protection) restart() {
	p.mu.Lock()
	p.generation++
	want := p.generation
	p.mu.Unlock()
	p.poke()

	done := make(chan struct{})
	go func() {
		p.mu.Lock()
		for p.running < want {
			p.ran.Wait()
		}
		p.mu.Unlock()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
	}
}

// markRan records that the monitor loop has applied the current generation,
// whether it started a monitor or decided not to.
func (p *protection) markRan(gen int) {
	p.mu.Lock()
	if gen > p.running {
		p.running = gen
	}
	p.ran.Broadcast()
	p.mu.Unlock()
}

// wait sleeps for d, or until poked or cancelled. It reports false on cancel.
func (p *protection) wait(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-p.wake:
	case <-t.C:
	}
	return true
}

func (p *protection) loop(ctx context.Context) {
	for ctx.Err() == nil {
		cfg, eng := p.app.current()
		p.mu.Lock()
		gen := p.generation
		until := p.pausedUntil
		p.mon = nil
		p.mu.Unlock()

		if !until.IsZero() {
			if time.Now().Before(until) {
				p.setState("paused", "")
				p.markRan(gen)
				if !p.wait(ctx, time.Until(until)) {
					return
				}
				continue
			}
			p.mu.Lock()
			p.pausedUntil = time.Time{}
			p.mu.Unlock()
			p.app.record(events.Event{Kind: events.KindProtection, Source: "gui", Title: "Real-time protection resumed"})
		}
		if !cfg.Monitor.Enabled {
			p.setState("off", "")
			p.markRan(gen)
			if !p.wait(ctx, time.Hour) {
				return
			}
			continue
		}

		// Same rule as `avscan monitor`: with no signature or rule engine the
		// watcher would only run heuristics, and claiming protection on that
		// basis would be misleading.
		st := p.app.engineStatus(true)
		if !st.ClamdReachable && !st.YaraAvailable {
			p.setState("error", "neither the ClamAV service nor the YARA rules are available")
			p.markRan(gen)
			if !p.wait(ctx, retryNoEngine) {
				return
			}
			continue
		}

		mctx, cancel := context.WithCancel(ctx)
		mon := monitor.New(cfg, eng, p.app.vault)
		mon.OnEvent = p.onEvent
		// Not "on" until every watch is registered: on a large profile that
		// takes tens of seconds, and files changed before then go unseen.
		mon.OnReady = func() {
			if mctx.Err() == nil {
				p.setState("on", "")
			}
		}
		done := make(chan error, 1)
		p.setState("starting", "")
		go func() { done <- mon.Run(mctx) }()
		p.mu.Lock()
		p.mon, p.monPaths = mon, watchKey(cfg)
		p.mu.Unlock()
		p.markRan(gen)

		select {
		case <-ctx.Done():
			cancel()
			<-done
			return
		case <-p.wake:
			cancel()
			<-done
		case err := <-done:
			cancel()
			msg := "the watcher stopped unexpectedly"
			if err != nil {
				msg = err.Error()
			}
			p.setState("error", msg)
			if !p.wait(ctx, retryFailed) {
				return
			}
		}
	}
}

// onEvent runs for every real-time detection. It must not block the monitor.
func (p *protection) onEvent(ev monitor.Event) {
	r := ev.Result
	if r == nil {
		return
	}
	names := detectionNames(r)
	e := events.Event{
		Kind: events.KindDetection, Level: events.LevelAlert, Source: "realtime",
		Path: r.Path, Title: verdictTitle(r.Verdict) + " " + baseName(r.Path),
	}
	var note string
	switch {
	case ev.Quarantined:
		e.Detail = names + " — moved to quarantine."
		note = "It was moved to quarantine and can be restored."
	case ev.Error != "":
		e.Detail = names + " — quarantine failed: " + ev.Error
		note = "AVSuite could not quarantine it: " + ev.Error
	default:
		e.Detail = names + " — left in place."
		if r.Verdict == engine.VerdictSuspicious {
			note = "Suspicious files are reported but never moved automatically."
		} else {
			note = "Real-time protection is set to report only."
		}
	}
	p.app.record(e)
	p.app.vt.autoCheck(r.Sums.SHA256, p.app.realtimeSecondOpinion(r.Path))
	if ev.Quarantined {
		p.app.record(events.Event{Kind: events.KindQuarantine, Source: "realtime", Path: r.Path,
			Title: "Quarantined " + baseName(r.Path), Detail: ev.EntryID})
	}
	p.app.notify("AVSuite: "+strings.ToLower(verdictTitle(r.Verdict))+" "+baseName(r.Path), names+"\n"+note, events.LevelAlert)
}

func detectionNames(r *engine.FileResult) string {
	var parts []string
	for _, d := range r.Detections {
		parts = append(parts, d.Name)
	}
	if len(parts) == 0 {
		return "unnamed detection"
	}
	return strings.Join(parts, ", ")
}

func verdictTitle(v engine.Verdict) string {
	if v == engine.VerdictMalicious {
		return "Threat found in"
	}
	return "Suspicious file"
}

func humanDuration(d time.Duration) string {
	switch {
	case d >= time.Hour && d%time.Hour == 0:
		h := int(d / time.Hour)
		return fmt.Sprintf("%d hour%s", h, plural(h))
	case d >= time.Minute:
		m := int(d / time.Minute)
		return fmt.Sprintf("%d minute%s", m, plural(m))
	}
	return d.String()
}
