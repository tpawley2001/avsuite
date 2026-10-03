package engine

import "testing"

// TestReduce pins the rule that only a named signature, rule or reputation hit
// is treated as malicious; heuristic findings alone never condemn a file.
func TestReduce(t *testing.T) {
	tests := []struct {
		name string
		res  FileResult
		want Verdict
	}{
		{
			name: "no detections is clean",
			res:  FileResult{},
			want: VerdictClean,
		},
		{
			name: "clamav signature is malicious",
			res: FileResult{Detections: []Detection{
				{Engine: "clamav", Name: "Eicar-Test-Signature", Severity: "high"},
			}},
			want: VerdictMalicious,
		},
		{
			name: "yara rule is malicious",
			res: FileResult{Detections: []Detection{
				{Engine: "yara", Name: "Some_Rule", Severity: "medium"},
			}},
			want: VerdictMalicious,
		},
		{
			name: "reputation hit is malicious",
			res: FileResult{Detections: []Detection{
				{Engine: "reputation", Name: "known malware", Severity: "high"},
			}},
			want: VerdictMalicious,
		},
		{
			name: "heuristic alone is only suspicious",
			res: FileResult{Detections: []Detection{
				{Engine: "heuristic", Name: "Suspicious.PE.Heuristics", Severity: "high"},
			}},
			want: VerdictSuspicious,
		},
		{
			name: "low severity heuristic is still suspicious",
			res: FileResult{Detections: []Detection{
				{Engine: "heuristic", Name: "Suspicious.PE.Heuristics", Severity: "low"},
			}},
			want: VerdictSuspicious,
		},
		{
			name: "an error with no detections is an error",
			res:  FileResult{Err: "permission denied"},
			want: VerdictError,
		},
		{
			// The bug this guards: a ClamAV failure was stored as a
			// detection, so every unscannable file was reported malicious.
			name: "an engine failure is never malicious",
			res: FileResult{
				ScanErrors: []string{"clamscan: No supported database files found"},
			},
			want: VerdictError,
		},
		{
			name: "a failed engine alongside a working one stays clean",
			res: FileResult{
				SignatureOK: 1,
				ScanErrors:  []string{"yara: timed out"},
			},
			want: VerdictClean,
		},
		{
			name: "a real detection still wins over a failure elsewhere",
			res: FileResult{
				SignatureOK: 1,
				ScanErrors:  []string{"yara: timed out"},
				Detections: []Detection{
					{Engine: "clamav", Name: "Eicar-Test-Signature", Severity: "high"},
				},
			},
			want: VerdictMalicious,
		},
		{
			name: "clamav wins over a heuristic hit",
			res: FileResult{Detections: []Detection{
				{Engine: "heuristic", Name: "Suspicious.PE.Heuristics", Severity: "low"},
				{Engine: "clamav", Name: "Some.Sig", Severity: "high"},
			}},
			want: VerdictMalicious,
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

func TestParseClamscanSignature(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"/tmp/x: Eicar-Test-Signature FOUND", "Eicar-Test-Signature"},
		{"C:\\Users\\a b\\file.exe: Win.Trojan.Agent FOUND", "Win.Trojan.Agent"},
		{"no marker here", "unknown"},
	}
	for _, tc := range tests {
		if got := parseClamscanSignature(tc.in); got != tc.want {
			t.Errorf("parseClamscanSignature(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestIsUnreachable(t *testing.T) {
	if isUnreachable(nil) {
		t.Error("nil error classified as unreachable")
	}
	if !isUnreachable(errText("clamd is not reachable: dial tcp 127.0.0.1:3310: connect: connection refused")) {
		t.Error("connection refused not classified as unreachable")
	}
	if isUnreachable(errText("stream: Eicar FOUND")) {
		t.Error("a detection was classified as an unreachable daemon")
	}
}

type errText string

func (e errText) Error() string { return string(e) }
