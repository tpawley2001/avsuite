package gui

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"time"

	"avsuite/internal/config"
	"avsuite/internal/events"
	"avsuite/internal/logx"
	"avsuite/internal/virustotal"
)

// maxVTQueue caps the background queue. At 4 lookups a minute a malware
// folder could otherwise queue hours of work; anything past the cap can still
// be checked by hand from the dashboard.
const maxVTQueue = 200

var errVTOff = errors.New("VirusTotal lookups are turned off. Turn them on and add an API key in Settings")

// vtJob is one background lookup. done, when set, runs with the answer.
type vtJob struct {
	sha  string
	done func(*virustotal.Report)
}

// vtService is the VirusTotal second opinion: a client whose cache and quota
// outlive settings changes, plus one background worker that checks flagged
// files at the pace the free API allows.
type vtService struct {
	app    *App
	client *virustotal.Client

	mu      sync.Mutex
	enabled bool
	auto    bool
	queue   []vtJob
	pending map[string]bool
	lastErr string
	wake    chan struct{}
}

func newVTService(a *App, cfg *config.Config) *vtService {
	v := &vtService{
		app:     a,
		client:  virustotal.New(virustotal.Options{CachePath: filepath.Join(a.dataDir, "virustotal.json")}),
		pending: map[string]bool{},
		wake:    make(chan struct{}, 1),
	}
	v.configure(cfg)
	return v
}

// configure applies the settings. Turning the feature off drops the queue.
func (v *vtService) configure(cfg *config.Config) {
	vc := cfg.VirusTotal
	v.client.Configure(vc.APIKey, vc.APIURL, vc.PerMinute, vc.PerDay, time.Duration(vc.TimeoutSec)*time.Second)
	v.mu.Lock()
	v.enabled = vc.Enabled && vc.APIKey != ""
	v.auto = vc.AutoCheck
	v.lastErr = ""
	if !v.enabled {
		v.queue = nil
		v.pending = map[string]bool{}
	}
	v.mu.Unlock()
	v.poke()
}

func (v *vtService) poke() {
	select {
	case v.wake <- struct{}{}:
	default:
	}
}

// autoCheck queues a flagged file for a background lookup when the user has
// asked for that. A cached answer needs no lookup.
func (v *vtService) autoCheck(sha string, done func(*virustotal.Report)) {
	if !virustotal.ValidHash(sha) {
		return
	}
	v.mu.Lock()
	ok := v.enabled && v.auto
	v.mu.Unlock()
	if !ok {
		return
	}
	if r, hit := v.client.Cached(sha); hit {
		if done != nil {
			go done(r)
		}
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.pending[sha] || len(v.queue) >= maxVTQueue {
		return
	}
	v.pending[sha] = true
	v.queue = append(v.queue, vtJob{sha: sha, done: done})
	v.poke()
}

// report returns the cached answer for sha, and whether a lookup is queued.
func (v *vtService) report(sha string) (*virustotal.Report, bool) {
	if sha == "" {
		return nil, false
	}
	r, _ := v.client.Cached(sha)
	v.mu.Lock()
	p := v.pending[sha]
	v.mu.Unlock()
	return r, p
}

// lookupNow is an on-demand check from the dashboard. It waits for a free
// slot for up to a minute, which is the longest the per-minute limit holds.
func (v *vtService) lookupNow(ctx context.Context, sha string) (*virustotal.Report, error) {
	v.mu.Lock()
	on := v.enabled
	v.mu.Unlock()
	if !on {
		return nil, errVTOff
	}
	ctx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	r, err := v.client.Lookup(ctx, sha, virustotal.LookupOptions{Wait: true})
	if err == nil {
		v.mu.Lock()
		delete(v.pending, r.SHA256)
		v.mu.Unlock()
		v.app.changed()
	}
	return r, err
}

// testKey checks a key against the EICAR test hash. It skips the cache so
// the key is really exercised, and spends one lookup.
func (v *vtService) testKey(ctx context.Context, key string) (*virustotal.Report, error) {
	if key == "" {
		return nil, virustotal.ErrNoKey
	}
	ctx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	return v.client.Lookup(ctx, virustotal.EICARSHA256, virustotal.LookupOptions{Wait: true, Fresh: true, APIKey: key})
}

// VTStatus is the dashboard's view of the feature.
type VTStatus struct {
	Enabled   bool             `json:"enabled"`
	AutoCheck bool             `json:"auto_check"`
	Pending   int              `json:"pending"`
	LastError string           `json:"last_error,omitempty"`
	Usage     virustotal.Usage `json:"usage"`
}

func (v *vtService) status() VTStatus {
	v.mu.Lock()
	s := VTStatus{Enabled: v.enabled, AutoCheck: v.auto, Pending: len(v.queue), LastError: v.lastErr}
	v.mu.Unlock()
	s.Usage = v.client.Usage()
	return s
}

func (v *vtService) next(ctx context.Context) (vtJob, bool) {
	for {
		v.mu.Lock()
		if v.enabled && v.lastErr == "" && len(v.queue) > 0 {
			j := v.queue[0]
			v.queue = v.queue[1:]
			v.mu.Unlock()
			return j, true
		}
		v.mu.Unlock()
		select {
		case <-ctx.Done():
			return vtJob{}, false
		case <-v.wake:
		}
	}
}

// requeue puts a job back at the front after a temporary failure.
func (v *vtService) requeue(j vtJob) {
	v.mu.Lock()
	if v.enabled {
		v.queue = append([]vtJob{j}, v.queue...)
	}
	v.mu.Unlock()
}

func (v *vtService) finish(sha string) {
	v.mu.Lock()
	delete(v.pending, sha)
	v.mu.Unlock()
}

// loop is the background worker. It runs one lookup at a time; the client's
// limiter decides the pace.
func (v *vtService) loop(ctx context.Context) {
	for {
		j, ok := v.next(ctx)
		if !ok {
			return
		}
		r, err := v.client.Lookup(ctx, j.sha, virustotal.LookupOptions{Wait: true})
		var rl *virustotal.RateLimitError
		switch {
		case err == nil:
			v.finish(j.sha)
			if j.done != nil {
				j.done(r)
			}
			v.app.changed()
		case ctx.Err() != nil:
			return
		case errors.As(err, &rl):
			v.requeue(j)
			sleep(ctx, rl.RetryAfter)
		case errors.Is(err, virustotal.ErrDailyQuota):
			v.requeue(j)
			logx.L().Info("virustotal: daily allowance used up; background checks resume at midnight UTC")
			sleep(ctx, time.Until(v.client.Usage().ResetAt))
		case errors.Is(err, virustotal.ErrBadKey):
			// Retrying cannot help. Hold the queue until the key changes.
			v.requeue(j)
			v.mu.Lock()
			v.lastErr = err.Error()
			v.mu.Unlock()
			logx.L().Warn("virustotal: API key rejected; background checks paused until it is changed")
			v.app.changed()
		default:
			// Network trouble: drop this one (it can be checked by hand) and
			// pause briefly so an outage does not burn the queue.
			v.finish(j.sha)
			logx.L().Warn("virustotal lookup failed", "sha256", j.sha, "err", err)
			v.mu.Lock()
			v.lastErr = err.Error()
			v.mu.Unlock()
			sleep(ctx, 30*time.Second)
			v.mu.Lock()
			v.lastErr = ""
			v.mu.Unlock()
		}
	}
}

func sleep(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// realtimeSecondOpinion records VirusTotal's answer for a real-time
// detection in the history, and raises it when VirusTotal agrees the file is
// malicious, since real-time hits are the ones the user was just alerted to.
func (a *App) realtimeSecondOpinion(path string) func(*virustotal.Report) {
	return func(r *virustotal.Report) {
		level := events.LevelInfo
		if r.Assessment == virustotal.AssessMalicious {
			level = events.LevelWarn
		}
		a.record(events.Event{Kind: events.KindOpinion, Level: level, Source: "virustotal", Path: path,
			Title: "VirusTotal: " + baseName(path), Detail: r.Summary()})
	}
}
