package clamd

import (
	"strings"
	"testing"
	"time"
)

func TestParseReply(t *testing.T) {
	tests := []struct {
		name         string
		raw          string
		wantInfected bool
		wantSig      string
		wantErr      bool
	}{
		{"clean stream", "stream: OK", false, "", false},
		{"infected stream", "stream: Eicar-Test-Signature FOUND", true, "Eicar-Test-Signature", false},
		{"infected with spaces in signature", "stream: Win.Trojan.Agent FOUND", true, "Win.Trojan.Agent", false},
		{"scan path clean", "/tmp/file.txt: OK", false, "", false},
		{"scan path infected", "/tmp/file.txt: Unix.Trojan.Mirai FOUND", true, "Unix.Trojan.Mirai", false},
		{"trailing null", "stream: OK\x00", false, "", false},
		{"error reply", "stream: INSTREAM size limit exceeded ERROR", false, "", true},
		{"empty reply", "", false, "", true},
		{"garbage reply", "something unexpected", false, "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseReply(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected an error for %q", tc.raw)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Infected != tc.wantInfected {
				t.Errorf("Infected = %v, want %v", got.Infected, tc.wantInfected)
			}
			if got.Signature != tc.wantSig {
				t.Errorf("Signature = %q, want %q", got.Signature, tc.wantSig)
			}
		})
	}
}

// TestScanStreamAgainstUnreachableDaemon asserts the error is recognisable,
// because the engine latches on it to switch to the clamscan fallback.
func TestScanStreamAgainstUnreachableDaemon(t *testing.T) {
	c := New("127.0.0.1:1", 500*time.Millisecond)
	_, err := c.ScanStream(strings.NewReader("data"))
	if err == nil {
		t.Fatal("expected an error connecting to a dead port")
	}
	if !strings.Contains(err.Error(), ErrNotRunning.Error()) {
		t.Errorf("error %q does not identify an unreachable daemon", err)
	}
}

func TestDefaultAddressApplied(t *testing.T) {
	if c := New("", time.Second); c.Address != DefaultAddress {
		t.Errorf("Address = %q, want %q", c.Address, DefaultAddress)
	}
	if c := New("127.0.0.1:9999", 0); c.Timeout != 30*time.Second {
		t.Errorf("Timeout = %v, want the 30s default", c.Timeout)
	}
}
