package clamd

import (
	"strings"
	"testing"
	"time"
)

func TestDownLatch(t *testing.T) {
	c := New("127.0.0.1:1", 100*time.Millisecond)
	if c.IsDown() {
		t.Fatal("a fresh client must not start latched down")
	}
	c.SetDown(true)
	if !c.IsDown() {
		t.Fatal("SetDown(true) did not latch")
	}
	c.SetDown(false)
	if c.IsDown() {
		t.Fatal("SetDown(false) did not clear the latch")
	}
	c.ResetDownLatch()
	if c.IsDown() {
		t.Fatal("ResetDownLatch did not clear the latch")
	}
}

// TestLatchIsConcurrencySafe exercises the mutex from several goroutines; the
// race detector provides the actual assertion.
func TestLatchIsConcurrencySafe(t *testing.T) {
	c := New("127.0.0.1:1", 100*time.Millisecond)
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func(i int) {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 200; j++ {
				if i%2 == 0 {
					c.SetDown(j%2 == 0)
				} else {
					_ = c.IsDown()
				}
			}
		}(i)
	}
	for i := 0; i < 8; i++ {
		<-done
	}
}

// TestDialRetriesBeforeReportingDown pins the retry behaviour: a refused
// connection is retried before ErrNotRunning is reported, so a daemon that is
// mid-restart is not treated as gone.
func TestDialRetriesBeforeReportingDown(t *testing.T) {
	// Port 1 is refused instantly, so the retries are pure backoff.
	c := New("127.0.0.1:1", 100*time.Millisecond)
	start := time.Now()
	_, err := c.ScanStream(strings.NewReader("x"))
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected an error from an unreachable daemon")
	}
	if !strings.Contains(err.Error(), ErrNotRunning.Error()) {
		t.Fatalf("error %q does not identify an unreachable daemon", err)
	}
	// (attempts-1) * backoff as a floor; generous ceiling keeps this stable
	// on a loaded CI box.
	if floor := time.Duration(dialRetries-1) * dialBackoff; elapsed < floor {
		t.Errorf("gave up after %s; expected at least %s of retries", elapsed, floor)
	}
	if ceiling := 5 * time.Second; elapsed > ceiling {
		t.Errorf("retries took %s; expected under %s", elapsed, ceiling)
	}
}
