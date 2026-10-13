package main

import (
	"bytes"
	"strings"
	"testing"
)

// freshclam's progress bar is carriage-return separated with no newline. The
// relay must turn it into short, separate lines (an unbroken multi-kilobyte
// line is what crashed the installer's nsExec plugin).
func TestRelayFreshclamSplitsProgressBars(t *testing.T) {
	var in bytes.Buffer
	in.WriteString("Retrieving https://database.clamav.net/daily.cvd\n")
	for i := 0; i < 2000; i++ {
		in.WriteString("Time:    1.2s, ETA:    3.4s [=====>                  ]    1.00MiB/61.43MiB\r")
	}
	in.WriteString("Time:    9.0s, ETA:    0.0s [========================>]   61.43MiB/61.43MiB\r\n")
	in.WriteString("daily.cvd updated (version: 28152, sigs: 355000)\n")
	in.WriteString(strings.Repeat("x", 5000) + "\n")

	var out bytes.Buffer
	relayFreshclam(&in, &out)
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(lines) > 6 {
		t.Errorf("progress not throttled: %d lines", len(lines))
	}
	for _, l := range lines {
		if len(l) > 260 {
			t.Errorf("line of %d bytes passed through", len(l))
		}
		if strings.Contains(l, "\r") {
			t.Error("carriage return passed through")
		}
	}
	if !strings.Contains(out.String(), "ETA:    0.0s") || !strings.Contains(out.String(), "daily.cvd updated") {
		t.Errorf("lost the final progress or result line:\n%s", out.String())
	}
}
