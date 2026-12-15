// Package virustotal asks VirusTotal what its engines make of a file hash.
//
// It is a second opinion, not a detection source: the lookup never changes a
// verdict, it only tells the user how ~70 other engines see the same file.
// Only the SHA-256 is ever sent. Files are never uploaded, because uploading
// to VirusTotal shares the file itself with every paying VirusTotal customer.
//
// The free public API allows 4 lookups a minute and 500 a day, so every
// lookup goes through a limiter and every answer is cached on disk.
package virustotal

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// DefaultBaseURL is VirusTotal's v3 API.
const DefaultBaseURL = "https://www.virustotal.com/api/v3/"

// MaliciousThreshold is how many engines must call a file malicious before
// the second opinion reads as "malicious". One to a few hits on an otherwise
// clean report are usually false positives from over-eager engines.
const MaliciousThreshold = 5

// EICARSHA256 is the hash of the EICAR test file, which every engine knows.
// Testing an API key with it gives a predictable, harmless answer.
const EICARSHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

var (
	// ErrNoKey means no API key is configured.
	ErrNoKey = errors.New("no VirusTotal API key is configured")
	// ErrBadKey means VirusTotal rejected the API key.
	ErrBadKey = errors.New("VirusTotal rejected the API key")
	// ErrDailyQuota means today's lookup allowance is used up.
	ErrDailyQuota = errors.New("today's VirusTotal lookup allowance is used up")
	// ErrBadHash means the value is not a SHA-256.
	ErrBadHash = errors.New("not a SHA-256 hash")
)

// RateLimitError means a lookup would exceed the per-minute limit, or
// VirusTotal itself said to slow down.
type RateLimitError struct{ RetryAfter time.Duration }

func (e *RateLimitError) Error() string {
	s := int(e.RetryAfter.Round(time.Second) / time.Second)
	if s < 1 {
		s = 1
	}
	return fmt.Sprintf("VirusTotal's free API allows only a few lookups a minute; try again in %d s", s)
}

// Assessments of a report.
const (
	AssessUnknown   = "unknown"   // VirusTotal has never seen the file
	AssessClean     = "clean"     // no engine flags it
	AssessFew       = "few"       // flagged by fewer than MaliciousThreshold engines
	AssessMalicious = "malicious" // flagged by MaliciousThreshold or more
)

// Report is what VirusTotal knows about one hash.
type Report struct {
	SHA256 string `json:"sha256"`
	// Found is false when VirusTotal has never seen the file. That is common
	// for files built locally and says nothing either way about safety.
	Found      bool `json:"found"`
	Malicious  int  `json:"malicious"`
	Suspicious int  `json:"suspicious"`
	Undetected int  `json:"undetected"`
	Harmless   int  `json:"harmless"`
	// Engines is how many engines produced a result.
	Engines      int       `json:"engines"`
	Label        string    `json:"label,omitempty"`
	Name         string    `json:"name,omitempty"`
	Type         string    `json:"type,omitempty"`
	FirstSeen    time.Time `json:"first_seen,omitzero"`
	LastAnalysis time.Time `json:"last_analysis,omitzero"`
	CheckedAt    time.Time `json:"checked_at"`
	Assessment   string    `json:"assessment"`
}

func (r *Report) assess() {
	switch {
	case !r.Found:
		r.Assessment = AssessUnknown
	case r.Malicious >= MaliciousThreshold:
		r.Assessment = AssessMalicious
	case r.Malicious > 0 || r.Suspicious > 0:
		r.Assessment = AssessFew
	default:
		r.Assessment = AssessClean
	}
}

// Summary is a one-line description, e.g. "34 of 71 engines flag it".
func (r *Report) Summary() string {
	if !r.Found {
		return "VirusTotal has never seen this file"
	}
	s := fmt.Sprintf("%d of %d engines flag it", r.Malicious, r.Engines)
	if r.Malicious == 0 && r.Suspicious > 0 {
		s = fmt.Sprintf("0 of %d engines flag it, %d call it suspicious", r.Engines, r.Suspicious)
	}
	if r.Label != "" && r.Malicious > 0 {
		s += " (" + r.Label + ")"
	}
	return s
}

// GUILink is the VirusTotal web page for a hash.
func GUILink(sha256 string) string {
	return "https://www.virustotal.com/gui/file/" + strings.ToLower(sha256)
}

// ValidHash reports whether s is a SHA-256 in hex.
func ValidHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// Options configures a Client.
type Options struct {
	APIKey    string
	BaseURL   string
	CachePath string // "" keeps the cache in memory only
	PerMinute int
	PerDay    int
	Timeout   time.Duration
}

// Client looks hashes up. It is safe for concurrent use, and its cache and
// limits survive SetAPIKey, so changing settings does not reset the quota.
type Client struct {
	mu      sync.Mutex
	key     string
	baseURL string
	hc      *http.Client
	lim     *limiter
	cache   *cache
	now     func() time.Time
}

// New builds a client and loads its cache.
func New(o Options) *Client {
	if o.BaseURL == "" {
		o.BaseURL = DefaultBaseURL
	}
	if !strings.HasSuffix(o.BaseURL, "/") {
		o.BaseURL += "/"
	}
	if o.PerMinute <= 0 {
		o.PerMinute = 4
	}
	if o.PerDay <= 0 {
		o.PerDay = 500
	}
	if o.Timeout <= 0 {
		o.Timeout = 20 * time.Second
	}
	c := &Client{
		key:     strings.TrimSpace(o.APIKey),
		baseURL: o.BaseURL,
		hc:      &http.Client{Timeout: o.Timeout},
		cache:   loadCache(o.CachePath),
		now:     time.Now,
	}
	c.lim = &limiter{perMin: o.PerMinute, perDay: o.PerDay, day: c.cache.Day, used: c.cache.Used}
	return c
}

// Configure changes the key, endpoint and limits without dropping the cache
// or today's count.
func (c *Client) Configure(key, baseURL string, perMin, perDay int, timeout time.Duration) {
	c.mu.Lock()
	c.key = strings.TrimSpace(key)
	if baseURL != "" {
		if !strings.HasSuffix(baseURL, "/") {
			baseURL += "/"
		}
		c.baseURL = baseURL
	}
	if timeout > 0 {
		c.hc = &http.Client{Timeout: timeout}
	}
	c.mu.Unlock()
	c.lim.setLimits(perMin, perDay)
}

// HasKey reports whether an API key is set.
func (c *Client) HasKey() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.key != ""
}

// Cached returns a still-fresh cached report without touching the network.
func (c *Client) Cached(sha256 string) (*Report, bool) {
	return c.cache.get(strings.ToLower(sha256), c.now())
}

// Usage describes the lookup allowance.
type Usage struct {
	UsedToday    int       `json:"used_today"`
	DailyLimit   int       `json:"daily_limit"`
	PerMinute    int       `json:"per_minute"`
	BackoffUntil time.Time `json:"backoff_until,omitzero"`
	// ResetAt is when the daily count starts again (midnight UTC, which is
	// when VirusTotal resets its own counter).
	ResetAt time.Time `json:"reset_at"`
}

func (c *Client) Usage() Usage { return c.lim.usage(c.now()) }

// LookupOptions controls one lookup.
type LookupOptions struct {
	// Wait blocks until the per-minute limit allows the lookup, instead of
	// returning a RateLimitError.
	Wait bool
	// Fresh skips the cache.
	Fresh bool
	// APIKey overrides the configured key, to test a key before saving it.
	APIKey string
}

// Lookup returns VirusTotal's report for sha256. A hash VirusTotal has never
// seen yields a report with Found false, not an error.
func (c *Client) Lookup(ctx context.Context, sha256 string, o LookupOptions) (*Report, error) {
	sha256 = strings.ToLower(strings.TrimSpace(sha256))
	if !ValidHash(sha256) {
		return nil, ErrBadHash
	}
	if !o.Fresh {
		if r, ok := c.Cached(sha256); ok {
			return r, nil
		}
	}
	c.mu.Lock()
	key, base, hc := c.key, c.baseURL, c.hc
	c.mu.Unlock()
	if o.APIKey != "" {
		key = strings.TrimSpace(o.APIKey)
	}
	if key == "" {
		return nil, ErrNoKey
	}

	for {
		wait, err := c.lim.reserve(c.now())
		if err != nil {
			return nil, err
		}
		if wait <= 0 {
			break
		}
		if !o.Wait {
			return nil, &RateLimitError{RetryAfter: wait}
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
	// The slot is spent whatever happens next, so persist the count either way.
	defer c.saveCache()

	rep, err := c.fetch(ctx, hc, base, key, sha256)
	if err != nil {
		return nil, err
	}
	c.lim.ok()
	c.cache.put(rep)
	return rep, nil
}

func (c *Client) saveCache() {
	u := c.lim.usage(c.now())
	c.cache.setUsage(c.lim.dayKey(), u.UsedToday)
	c.cache.save()
}

type apiError struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type fileResponse struct {
	Data struct {
		ID         string `json:"id"`
		Attributes struct {
			Stats struct {
				Malicious  int `json:"malicious"`
				Suspicious int `json:"suspicious"`
				Undetected int `json:"undetected"`
				Harmless   int `json:"harmless"`
			} `json:"last_analysis_stats"`
			LastAnalysis int64  `json:"last_analysis_date"`
			FirstSeen    int64  `json:"first_submission_date"`
			Name         string `json:"meaningful_name"`
			Type         string `json:"type_description"`
			Popular      struct {
				Label string `json:"suggested_threat_label"`
			} `json:"popular_threat_classification"`
		} `json:"attributes"`
	} `json:"data"`
}

func (c *Client) fetch(ctx context.Context, hc *http.Client, base, key, sha256 string) (*Report, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"files/"+sha256, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("x-apikey", key)
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("VirusTotal is not reachable: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	now := c.now().UTC()

	switch resp.StatusCode {
	case http.StatusOK:
		var fr fileResponse
		if err := json.Unmarshal(body, &fr); err != nil {
			return nil, fmt.Errorf("VirusTotal sent an unreadable answer: %w", err)
		}
		a := fr.Data.Attributes
		r := &Report{
			SHA256: sha256, Found: true,
			Malicious: a.Stats.Malicious, Suspicious: a.Stats.Suspicious,
			Undetected: a.Stats.Undetected, Harmless: a.Stats.Harmless,
			Label: a.Popular.Label, Name: a.Name, Type: a.Type,
			CheckedAt: now,
		}
		r.Engines = r.Malicious + r.Suspicious + r.Undetected + r.Harmless
		if a.FirstSeen > 0 {
			r.FirstSeen = time.Unix(a.FirstSeen, 0).UTC()
		}
		if a.LastAnalysis > 0 {
			r.LastAnalysis = time.Unix(a.LastAnalysis, 0).UTC()
		}
		r.assess()
		return r, nil
	case http.StatusNotFound:
		r := &Report{SHA256: sha256, CheckedAt: now}
		r.assess()
		return r, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, ErrBadKey
	case http.StatusTooManyRequests:
		// VirusTotal says QuotaExceededError for both the minute and the day,
		// so back off and let the next attempt find out which it was.
		return nil, &RateLimitError{RetryAfter: c.lim.backoff(c.now())}
	default:
		var ae apiError
		msg := http.StatusText(resp.StatusCode)
		if json.Unmarshal(body, &ae) == nil && ae.Error.Message != "" {
			msg = ae.Error.Message
		}
		return nil, fmt.Errorf("VirusTotal answered HTTP %d: %s", resp.StatusCode, msg)
	}
}

// ---------------------------------------------------------------- limiter --

type limiter struct {
	mu           sync.Mutex
	perMin       int
	perDay       int
	recent       []time.Time
	day          string
	used         int
	backoffUntil time.Time
	backoffStep  time.Duration
}

func dayOf(t time.Time) string { return t.UTC().Format("2006-01-02") }

func (l *limiter) setLimits(perMin, perDay int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if perMin > 0 {
		l.perMin = perMin
	}
	if perDay > 0 {
		l.perDay = perDay
	}
}

// reserve takes a slot now (returning 0), or says how long to wait for one.
func (l *limiter) reserve(now time.Time) (time.Duration, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if d := dayOf(now); d != l.day {
		l.day, l.used = d, 0
	}
	if l.used >= l.perDay {
		return 0, ErrDailyQuota
	}
	if now.Before(l.backoffUntil) {
		return l.backoffUntil.Sub(now), nil
	}
	cut := now.Add(-time.Minute)
	keep := l.recent[:0]
	for _, t := range l.recent {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	l.recent = keep
	if len(l.recent) >= l.perMin {
		return l.recent[0].Add(time.Minute).Sub(now) + 50*time.Millisecond, nil
	}
	l.recent = append(l.recent, now)
	l.used++
	return 0, nil
}

// backoff is called on HTTP 429: wait a minute, doubling up to an hour.
func (l *limiter) backoff(now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.backoffStep == 0 {
		l.backoffStep = time.Minute
	} else if l.backoffStep < time.Hour {
		l.backoffStep *= 2
	}
	l.backoffUntil = now.Add(l.backoffStep)
	return l.backoffStep
}

func (l *limiter) ok() {
	l.mu.Lock()
	l.backoffStep = 0
	l.backoffUntil = time.Time{}
	l.mu.Unlock()
}

func (l *limiter) dayKey() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.day
}

func (l *limiter) usage(now time.Time) Usage {
	l.mu.Lock()
	defer l.mu.Unlock()
	used := l.used
	if dayOf(now) != l.day {
		used = 0
	}
	y, m, d := now.UTC().Date()
	u := Usage{UsedToday: used, DailyLimit: l.perDay, PerMinute: l.perMin,
		ResetAt: time.Date(y, m, d+1, 0, 0, 0, 0, time.UTC)}
	if now.Before(l.backoffUntil) {
		u.BackoffUntil = l.backoffUntil
	}
	return u
}
