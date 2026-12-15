package virustotal

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	knownHash   = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
	unknownHash = "0000000000000000000000000000000000000000000000000000000000000001"
)

// fakeVT answers like the v3 files endpoint.
func fakeVT(t *testing.T, calls *atomic.Int32, status *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("x-apikey") != "goodkey" {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":{"code":"WrongCredentialsError","message":"Wrong API key"}}`))
			return
		}
		if s := status.Load(); s != 0 {
			w.WriteHeader(int(s))
			w.Write([]byte(`{"error":{"code":"QuotaExceededError","message":"Quota exceeded"}}`))
			return
		}
		switch strings.TrimPrefix(r.URL.Path, "/api/v3/files/") {
		case knownHash:
			w.Write([]byte(`{"data":{"id":"` + knownHash + `","attributes":{
				"last_analysis_stats":{"malicious":60,"suspicious":1,"undetected":9,"harmless":0,"type-unsupported":5},
				"last_analysis_date":1765000000,"first_submission_date":1146000000,
				"meaningful_name":"eicar.com","type_description":"DOS COM",
				"popular_threat_classification":{"suggested_threat_label":"virus.eicar/test"}}}}`))
		default:
			w.WriteHeader(404)
			w.Write([]byte(`{"error":{"code":"NotFoundError","message":"not found"}}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newTestClient(t *testing.T, url string, perMin, perDay int) *Client {
	return New(Options{APIKey: "goodkey", BaseURL: url + "/api/v3", CachePath: filepath.Join(t.TempDir(), "vt.json"),
		PerMinute: perMin, PerDay: perDay})
}

func TestLookupFoundAndCached(t *testing.T) {
	var calls, status atomic.Int32
	srv := fakeVT(t, &calls, &status)
	c := newTestClient(t, srv.URL, 4, 500)

	r, err := c.Lookup(context.Background(), strings.ToUpper(knownHash), LookupOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Found || r.Malicious != 60 || r.Engines != 70 || r.Label != "virus.eicar/test" || r.Assessment != AssessMalicious {
		t.Fatalf("unexpected report %+v", r)
	}
	if r.FirstSeen.Year() != 2006 {
		t.Fatalf("first seen %v", r.FirstSeen)
	}
	if _, err := c.Lookup(context.Background(), knownHash, LookupOptions{}); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("cached lookup hit the network: %d calls", calls.Load())
	}
	if u := c.Usage(); u.UsedToday != 1 {
		t.Fatalf("used today = %d", u.UsedToday)
	}
}

func TestNotFoundIsAReport(t *testing.T) {
	var calls, status atomic.Int32
	srv := fakeVT(t, &calls, &status)
	c := newTestClient(t, srv.URL, 4, 500)
	r, err := c.Lookup(context.Background(), unknownHash, LookupOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Found || r.Assessment != AssessUnknown {
		t.Fatalf("unexpected report %+v", r)
	}
}

func TestBadKeyAndBadHash(t *testing.T) {
	var calls, status atomic.Int32
	srv := fakeVT(t, &calls, &status)
	c := newTestClient(t, srv.URL, 4, 500)
	if _, err := c.Lookup(context.Background(), knownHash, LookupOptions{APIKey: "wrong"}); !errors.Is(err, ErrBadKey) {
		t.Fatalf("want ErrBadKey, got %v", err)
	}
	if _, err := c.Lookup(context.Background(), "C:\\evil.exe", LookupOptions{}); !errors.Is(err, ErrBadHash) {
		t.Fatalf("want ErrBadHash, got %v", err)
	}
	c.Configure("", "", 0, 0, 0)
	if _, err := c.Lookup(context.Background(), knownHash, LookupOptions{Fresh: true}); !errors.Is(err, ErrNoKey) {
		t.Fatalf("want ErrNoKey, got %v", err)
	}
}

func TestPerMinuteLimit(t *testing.T) {
	var calls, status atomic.Int32
	srv := fakeVT(t, &calls, &status)
	c := newTestClient(t, srv.URL, 2, 500)
	now := time.Date(2026, 12, 15, 23, 59, 0, 0, time.UTC)
	c.now = func() time.Time { return now }

	for i := 0; i < 2; i++ {
		if _, err := c.Lookup(context.Background(), knownHash, LookupOptions{Fresh: true}); err != nil {
			t.Fatal(err)
		}
	}
	var rl *RateLimitError
	if _, err := c.Lookup(context.Background(), knownHash, LookupOptions{Fresh: true}); !errors.As(err, &rl) {
		t.Fatalf("want RateLimitError, got %v", err)
	}
	if rl.RetryAfter <= 0 || rl.RetryAfter > time.Minute+time.Second {
		t.Fatalf("retry after %v", rl.RetryAfter)
	}
	if calls.Load() != 2 {
		t.Fatalf("rate-limited lookup reached the network: %d calls", calls.Load())
	}

	now = now.Add(61 * time.Second) // past the minute, and into the next UTC day
	if u := c.Usage(); u.UsedToday != 0 {
		t.Fatalf("count did not reset at midnight UTC: %d", u.UsedToday)
	}
	if _, err := c.Lookup(context.Background(), knownHash, LookupOptions{Fresh: true}); err != nil {
		t.Fatalf("slot did not free after a minute: %v", err)
	}
}

func TestDailyLimit(t *testing.T) {
	var calls, status atomic.Int32
	srv := fakeVT(t, &calls, &status)
	c := newTestClient(t, srv.URL, 10, 2)
	for i := 0; i < 2; i++ {
		if _, err := c.Lookup(context.Background(), knownHash, LookupOptions{Fresh: true}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.Lookup(context.Background(), knownHash, LookupOptions{Fresh: true, Wait: true}); !errors.Is(err, ErrDailyQuota) {
		t.Fatalf("want ErrDailyQuota, got %v", err)
	}
	// A cached answer still works once the allowance is gone.
	if _, err := c.Lookup(context.Background(), knownHash, LookupOptions{}); err != nil {
		t.Fatalf("cached lookup refused after quota: %v", err)
	}
}

func Test429BacksOff(t *testing.T) {
	var calls, status atomic.Int32
	srv := fakeVT(t, &calls, &status)
	c := newTestClient(t, srv.URL, 4, 500)
	status.Store(429)
	var rl *RateLimitError
	if _, err := c.Lookup(context.Background(), knownHash, LookupOptions{}); !errors.As(err, &rl) {
		t.Fatalf("want RateLimitError, got %v", err)
	}
	status.Store(0)
	before := calls.Load()
	if _, err := c.Lookup(context.Background(), knownHash, LookupOptions{}); !errors.As(err, &rl) {
		t.Fatalf("backoff not honoured: %v", err)
	}
	if calls.Load() != before {
		t.Fatal("request sent during backoff")
	}
	if c.Usage().BackoffUntil.IsZero() {
		t.Fatal("usage does not report the backoff")
	}
}

func TestWaitHonoursContext(t *testing.T) {
	var calls, status atomic.Int32
	srv := fakeVT(t, &calls, &status)
	c := newTestClient(t, srv.URL, 1, 500)
	if _, err := c.Lookup(context.Background(), knownHash, LookupOptions{Fresh: true}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.Lookup(ctx, knownHash, LookupOptions{Fresh: true, Wait: true}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want deadline exceeded, got %v", err)
	}
}

func TestCachePersistsReportsAndQuota(t *testing.T) {
	var calls, status atomic.Int32
	srv := fakeVT(t, &calls, &status)
	path := filepath.Join(t.TempDir(), "vt.json")
	c := New(Options{APIKey: "goodkey", BaseURL: srv.URL + "/api/v3/", CachePath: path})
	if _, err := c.Lookup(context.Background(), knownHash, LookupOptions{}); err != nil {
		t.Fatal(err)
	}
	c2 := New(Options{APIKey: "goodkey", BaseURL: srv.URL + "/api/v3/", CachePath: path})
	if r, ok := c2.Cached(knownHash); !ok || r.Malicious != 60 {
		t.Fatalf("report not persisted: %v %+v", ok, r)
	}
	if u := c2.Usage(); u.UsedToday != 1 {
		t.Fatalf("quota not persisted: %d", u.UsedToday)
	}
}

func TestCacheExpiry(t *testing.T) {
	c := loadCache("")
	now := time.Now()
	c.put(&Report{SHA256: unknownHash, CheckedAt: now.Add(-7 * time.Hour)})
	if _, ok := c.get(unknownHash, now); ok {
		t.Fatal("stale not-found answer served from cache")
	}
	c.put(&Report{SHA256: knownHash, Found: true, CheckedAt: now.Add(-7 * time.Hour)})
	if _, ok := c.get(knownHash, now); !ok {
		t.Fatal("fresh found answer not served from cache")
	}
}

func TestAssessment(t *testing.T) {
	for _, tc := range []struct {
		r    Report
		want string
	}{
		{Report{Found: false}, AssessUnknown},
		{Report{Found: true, Undetected: 70}, AssessClean},
		{Report{Found: true, Malicious: 2, Undetected: 68}, AssessFew},
		{Report{Found: true, Suspicious: 1, Undetected: 69}, AssessFew},
		{Report{Found: true, Malicious: MaliciousThreshold}, AssessMalicious},
	} {
		tc.r.assess()
		if tc.r.Assessment != tc.want {
			t.Errorf("%+v: got %s want %s", tc.r, tc.r.Assessment, tc.want)
		}
	}
}
