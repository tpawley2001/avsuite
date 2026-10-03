package engine

import (
	"testing"
	"time"

	"avsuite/internal/config"
)

// TestClamProbeSingleFlight pins the anti-stampede gate: within probeInterval
// only the first caller may health-check the daemon, and the gate reopens
// after the interval.
func TestClamProbeSingleFlight(t *testing.T) {
	e := &Engine{}
	now := time.Now()

	e.probeMu.Lock()
	e.lastProbe = now.Add(-2 * probeInterval) // long ago
	e.probeMu.Unlock()

	if !e.clamAvailabilityProbe() {
		t.Fatal("first caller after a long silence should win the probe")
	}
	for i := 0; i < 5; i++ {
		if e.clamAvailabilityProbe() {
			t.Fatal("a second probe was allowed inside the interval")
		}
	}

	e.probeMu.Lock()
	e.lastProbe = time.Now().Add(-probeInterval - time.Millisecond)
	e.probeMu.Unlock()
	if !e.clamAvailabilityProbe() {
		t.Fatal("gate did not reopen after the interval")
	}
}

// TestReduceUncoveredFilesAreErrors covers the honesty rule added with
// SignatureOK: nothing matched and no signature engine ran is an error, not a
// clean result.
func TestReduceUncoveredFilesAreErrors(t *testing.T) {
	tests := []struct {
		name string
		res  FileResult
		want Verdict
	}{
		{
			name: "empty result",
			res:  FileResult{},
			want: VerdictClean,
		},
		{
			name: "clamav failed, yara never ran",
			res: FileResult{
				ScanErrors: []string{"clamscan: no database"},
			},
			want: VerdictError,
		},
		{
			name: "yara failed but clamav completed",
			res: FileResult{
				SignatureOK: 1,
				ScanErrors:  []string{"yara: boom"},
			},
			want: VerdictClean,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := reduce(&tc.res); got != tc.want {
				t.Errorf("reduce() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSignatureEnginesConfigured(t *testing.T) {
	e := &Engine{cfg: mustCfg()}
	if !e.signatureEnginesConfigured() {
		t.Error("defaults enable ClamAV and YARA; got false")
	}
	e.cfg.ClamAV.Enabled = false
	e.cfg.YARA.Enabled = false
	if e.signatureEnginesConfigured() {
		t.Error("both engines disabled; got true")
	}
}

// mustCfg builds the default configuration for engine tests.
func mustCfg() *config.Config {
	return config.Default()
}
