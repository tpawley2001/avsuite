package pescan

import (
	"encoding/binary"
	"math/rand"
	"testing"
)

const (
	testFileAlign = 0x200
	testSectAlign = 0x1000
)

type peSection struct {
	name    string
	vsize   uint32
	rawSize uint32
	chars   uint32
	data    []byte
}

type peOpts struct {
	timestamp uint32
	subsystem uint16
	tls       bool
	sections  []peSection
}

func alignUp(n, a int) int { return (n + a - 1) / a * a }

// buildPE emits a minimal but structurally valid PE32+ image. Hand-building it
// lets each test vary exactly one property (entropy, characteristics,
// timestamp, TLS directory) without needing a compiler or a checked-in
// binary fixture.
func buildPE(o peOpts) []byte {
	nsec := len(o.sections)
	headersSize := 0x40 + 4 + 20 + 240 + 40*nsec
	headersAligned := alignUp(headersSize, testFileAlign)

	rawOff := make([]uint32, nsec)
	virtOff := make([]uint32, nsec)
	cur, vcur := headersAligned, testSectAlign
	for i, s := range o.sections {
		rawOff[i], virtOff[i] = uint32(cur), uint32(vcur)
		cur += alignUp(int(s.rawSize), testFileAlign)
		vcur += alignUp(int(s.vsize), testSectAlign)
	}
	buf := make([]byte, cur)

	copy(buf[0:], "MZ")
	binary.LittleEndian.PutUint32(buf[0x3C:], 0x40)
	copy(buf[0x40:], "PE\x00\x00")

	// COFF file header.
	binary.LittleEndian.PutUint16(buf[0x44:], 0x8664) // AMD64
	binary.LittleEndian.PutUint16(buf[0x46:], uint16(nsec))
	binary.LittleEndian.PutUint32(buf[0x48:], o.timestamp)
	binary.LittleEndian.PutUint16(buf[0x54:], 240) // SizeOfOptionalHeader
	binary.LittleEndian.PutUint16(buf[0x56:], 0x0022)

	// Optional header (PE32+).
	sub := o.subsystem
	if sub == 0 {
		sub = 2 // GUI
	}
	binary.LittleEndian.PutUint16(buf[0x58:], 0x20B)
	binary.LittleEndian.PutUint32(buf[0x68:], uint32(testSectAlign)) // entry point
	binary.LittleEndian.PutUint64(buf[0x70:], 0x140000000)
	binary.LittleEndian.PutUint32(buf[0x78:], testSectAlign)
	binary.LittleEndian.PutUint32(buf[0x7C:], testFileAlign)
	binary.LittleEndian.PutUint32(buf[0x90:], uint32(vcur))
	binary.LittleEndian.PutUint32(buf[0x94:], uint32(headersAligned))
	binary.LittleEndian.PutUint16(buf[0x9C:], sub)
	binary.LittleEndian.PutUint64(buf[0xA0:], 0x100000)
	binary.LittleEndian.PutUint64(buf[0xA8:], 0x1000)
	binary.LittleEndian.PutUint64(buf[0xB0:], 0x100000)
	binary.LittleEndian.PutUint64(buf[0xB8:], 0x1000)
	binary.LittleEndian.PutUint32(buf[0xC4:], 16)

	// DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS] = index 9.
	if o.tls {
		off := 0xC8 + 9*8
		binary.LittleEndian.PutUint32(buf[off:], uint32(testSectAlign))
		binary.LittleEndian.PutUint32(buf[off+4:], 0x28)
	}

	// Section table.
	sh := 0x148
	for i, s := range o.sections {
		name := make([]byte, 8)
		copy(name, s.name)
		copy(buf[sh+i*40:], name)
		binary.LittleEndian.PutUint32(buf[sh+i*40+8:], s.vsize)
		binary.LittleEndian.PutUint32(buf[sh+i*40+12:], virtOff[i])
		binary.LittleEndian.PutUint32(buf[sh+i*40+16:], s.rawSize)
		binary.LittleEndian.PutUint32(buf[sh+i*40+20:], rawOff[i])
		binary.LittleEndian.PutUint32(buf[sh+i*40+36:], s.chars)
		if len(s.data) > 0 {
			copy(buf[rawOff[i]:], s.data)
		}
	}
	return buf
}

const (
	scnCode = 0x60000020 // CODE | EXECUTE | READ
	scnData = 0xC0000040 // INITIALIZED_DATA | READ | WRITE
	scnWX   = 0xE0000020 // CODE | EXECUTE | READ | WRITE
	scnHigh = 0x40000040
)

func randBytes(n int, seed int64) []byte {
	b := make([]byte, n)
	rand.New(rand.NewSource(seed)).Read(b)
	return b
}

func TestEntropy(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want float64
		tol  float64
	}{
		{"empty", nil, 0, 0.001},
		{"single byte repeated", make([]byte, 4096), 0, 0.001},
		{"two values", []byte{0, 1, 0, 1, 0, 1, 0, 1}, 1.0, 0.001},
		{"random is near 8", randBytes(65536, 1), 8.0, 0.05},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Entropy(tc.data)
			if diff := got - tc.want; diff > tc.tol || diff < -tc.tol {
				t.Errorf("Entropy = %.4f, want %.4f (+-%.4f)", got, tc.want, tc.tol)
			}
		})
	}
}

func TestNonPEFileIsNotFlagged(t *testing.T) {
	res, err := AnalyseBytes([]byte("this is just a text file, nothing to see here"), 40)
	if err != nil {
		t.Fatalf("AnalyseBytes: %v", err)
	}
	if res.IsPE {
		t.Fatal("plain text was reported as a PE")
	}
	if res.Score != 0 || len(res.Findings) != 0 {
		t.Fatalf("non-PE produced findings: score=%d findings=%v", res.Score, res.Findings)
	}
}

func TestCleanPEIsNotFlagged(t *testing.T) {
	// Ordinary section layout, low entropy, no packer markers, normal
	// timestamp. This is the shape of a legitimately compiled binary and it
	// must not score.
	code := make([]byte, 4096)
	for i := range code {
		code[i] = byte(i % 7)
	}
	pe := buildPE(peOpts{
		timestamp: 1700000000,
		subsystem: 3,
		sections: []peSection{
			{name: ".text", vsize: 0x1000, rawSize: 4096, chars: scnCode, data: code},
			{name: ".data", vsize: 0x1000, rawSize: 512, chars: scnData, data: make([]byte, 512)},
		},
	})
	res, err := AnalyseBytes(pe, int64(len(pe)))
	if err != nil {
		t.Fatalf("AnalyseBytes: %v", err)
	}
	if !res.IsPE {
		t.Fatal("synthetic PE was not recognised")
	}
	if res.Score >= 40 {
		t.Errorf("clean PE scored %d, expected below the 40 threshold: %v", res.Score, res.Findings)
	}
}

func TestHighEntropySectionIsFlagged(t *testing.T) {
	pe := buildPE(peOpts{
		timestamp: 1700000000,
		sections: []peSection{
			{name: ".text", vsize: 0x8000, rawSize: 32768, chars: scnCode, data: randBytes(32768, 7)},
		},
	})
	res, _ := AnalyseBytes(pe, int64(len(pe)))
	if res.Score < 20 {
		t.Errorf("high-entropy section scored only %d: %v", res.Score, res.Findings)
	}
	if !hasRule(res, "pe.high_entropy_section") {
		t.Errorf("missing high entropy finding: %v", res.Findings)
	}
}

func TestPackerSectionNameIsFlagged(t *testing.T) {
	pe := buildPE(peOpts{
		timestamp: 1700000000,
		sections: []peSection{
			{name: ".UPX0", vsize: 0x2000, rawSize: 8192, chars: scnCode, data: make([]byte, 8192)},
			{name: ".UPX1", vsize: 0x2000, rawSize: 8192, chars: scnHigh, data: randBytes(8192, 3)},
		},
	})
	res, _ := AnalyseBytes(pe, int64(len(pe)))
	if res.Packer != "UPX" {
		t.Errorf("Packer = %q, want UPX", res.Packer)
	}
	if !hasRule(res, "pe.packer_section") {
		t.Errorf("missing packer finding: %v", res.Findings)
	}
}

func TestWritableExecutableSectionIsFlagged(t *testing.T) {
	pe := buildPE(peOpts{
		timestamp: 1700000000,
		sections: []peSection{
			{name: ".text", vsize: 0x1000, rawSize: 4096, chars: scnWX, data: make([]byte, 4096)},
		},
	})
	res, _ := AnalyseBytes(pe, int64(len(pe)))
	if !hasRule(res, "pe.wx_section") {
		t.Errorf("missing W+X finding: %v", res.Findings)
	}
}

func TestZeroTimestampIsFlagged(t *testing.T) {
	pe := buildPE(peOpts{
		timestamp: 0,
		sections:  []peSection{{name: ".text", vsize: 0x1000, rawSize: 4096, chars: scnCode, data: make([]byte, 4096)}},
	})
	res, _ := AnalyseBytes(pe, int64(len(pe)))
	if !hasRule(res, "pe.zero_timestamp") {
		t.Errorf("missing zero timestamp finding: %v", res.Findings)
	}
}

func TestFutureTimestampIsFlagged(t *testing.T) {
	pe := buildPE(peOpts{
		// Year 2088.
		timestamp: 3720000000,
		sections:  []peSection{{name: ".text", vsize: 0x1000, rawSize: 4096, chars: scnCode, data: make([]byte, 4096)}},
	})
	res, _ := AnalyseBytes(pe, int64(len(pe)))
	if !hasRule(res, "pe.future_timestamp") {
		t.Errorf("missing future timestamp finding: %v", res.Findings)
	}
}

func TestTLSCallbacksAreFlagged(t *testing.T) {
	pe := buildPE(peOpts{
		timestamp: 1700000000,
		tls:       true,
		sections:  []peSection{{name: ".text", vsize: 0x1000, rawSize: 4096, chars: scnCode, data: make([]byte, 4096)}},
	})
	res, _ := AnalyseBytes(pe, int64(len(pe)))
	if !hasRule(res, "pe.tls_callbacks") {
		t.Errorf("missing TLS finding: %v", res.Findings)
	}
}

func TestOverlayIsMeasured(t *testing.T) {
	pe := buildPE(peOpts{
		timestamp: 1700000000,
		sections:  []peSection{{name: ".text", vsize: 0x1000, rawSize: 4096, chars: scnCode, data: make([]byte, 4096)}},
	})
	withOverlay := append(pe, randBytes(200<<10, 11)...)
	res, _ := AnalyseBytes(withOverlay, int64(len(withOverlay)))
	if res.OverlaySize < 200<<10 {
		t.Errorf("OverlaySize = %d, want >= %d", res.OverlaySize, 200<<10)
	}
	if !hasRule(res, "pe.overlay") {
		t.Errorf("missing overlay finding: %v", res.Findings)
	}
}

func TestMissingImportsIsFlagged(t *testing.T) {
	pe := buildPE(peOpts{
		timestamp: 1700000000,
		sections:  []peSection{{name: ".text", vsize: 0x1000, rawSize: 4096, chars: scnCode, data: make([]byte, 4096)}},
	})
	res, _ := AnalyseBytes(pe, int64(len(pe)))
	if !hasRule(res, "pe.no_imports") {
		t.Errorf("missing no-imports finding: %v", res.Findings)
	}
}

// TestImportScoring exercises the weighting table directly, which is the
// highest-value heuristic and the one most likely to drift.
func TestImportScoring(t *testing.T) {
	tests := []struct {
		name         string
		imports      []string
		wantMin      int
		wantRule     string
		wantSeverity string
	}{
		{
			name:     "process injection",
			imports:  []string{"kernel32.dll:VirtualAllocEx", "kernel32.dll:WriteProcessMemory", "kernel32.dll:CreateRemoteThread"},
			wantMin:  90,
			wantRule: "pe.suspicious_import",
		},
		{
			name:     "ransomware crypto",
			imports:  []string{"advapi32.dll:CryptEncrypt", "advapi32.dll:CryptGenKey"},
			wantMin:  40,
			wantRule: "pe.suspicious_import",
		},
		{
			name:         "dynamic loader pattern",
			imports:      []string{"kernel32.dll:LoadLibraryA", "kernel32.dll:GetProcAddress", "kernel32.dll:VirtualProtect"},
			wantMin:      30,
			wantRule:     "pe.dynamic_loader",
			wantSeverity: "high",
		},
		{
			name:    "benign imports score nothing",
			imports: []string{"kernel32.dll:GetLastError", "user32.dll:MessageBoxA", "kernel32.dll:CloseHandle"},
			wantMin: 0,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := &Result{Imports: tc.imports}
			r.analyseImports()
			if r.Score < tc.wantMin {
				t.Errorf("score = %d, want >= %d (findings %v)", r.Score, tc.wantMin, r.Findings)
			}
			if tc.wantRule != "" && !hasRule(r, tc.wantRule) {
				t.Errorf("missing rule %q: %v", tc.wantRule, r.Findings)
			}
			if tc.wantMin == 0 && r.Score != 0 {
				t.Errorf("benign imports scored %d: %v", r.Score, r.Findings)
			}
		})
	}
}

func TestSeverityThresholds(t *testing.T) {
	tests := []struct {
		score int
		want  string
	}{
		{0, ""}, {5, "info"}, {25, "low"}, {45, "medium"}, {80, "high"},
	}
	for _, tc := range tests {
		r := &Result{Score: tc.score}
		if got := r.Severity(); got != tc.want {
			t.Errorf("Score %d -> Severity %q, want %q", tc.score, got, tc.want)
		}
	}
}

func hasRule(r *Result, rule string) bool {
	for _, f := range r.Findings {
		if f.Rule == rule {
			return true
		}
	}
	return false
}
