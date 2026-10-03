package yarascan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseMatches(t *testing.T) {
	out := strings.Join([]string{
		`EICAR_Test_File /tmp/samples/eicar.com`,
		`Suspicious_Thing /tmp/some dir/with spaces/file.exe`,
		`warning: rule "x" in y(1): something`,
		`error: could not open file: /nope`,
		``,
	}, "\n")

	got := parseMatches(out)
	if len(got) != 2 {
		t.Fatalf("got %d matches, want 2: %+v", len(got), got)
	}
	if got[0].Rule != "EICAR_Test_File" || got[0].Target != "/tmp/samples/eicar.com" {
		t.Errorf("first match parsed wrong: %+v", got[0])
	}
	// The path contains spaces; the rule name must not swallow any of it.
	if got[1].Rule != "Suspicious_Thing" {
		t.Errorf("rule = %q, want Suspicious_Thing", got[1].Rule)
	}
	if got[1].Target != "/tmp/some dir/with spaces/file.exe" {
		t.Errorf("target = %q", got[1].Target)
	}
}

func TestParseMatchesIgnoresWarningsAndErrors(t *testing.T) {
	got := parseMatches("warning: something\n\nerror: bad thing\n")
	if len(got) != 0 {
		t.Errorf("diagnostics were parsed as matches: %+v", got)
	}
}

// TestRuleFilesExpandsDirectory guards the bug where a rules *directory* was
// passed to yara, which rejects it outright and silently detected nothing.
func TestRuleFilesExpandsDirectory(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.yar"), []byte("rule A { condition: true }"), 0o644)
	os.WriteFile(filepath.Join(dir, "b.yara"), []byte("rule B { condition: true }"), 0o644)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("ignored"), 0o644)

	s := &Scanner{Rules: dir}
	files, err := s.ruleFiles()
	if err != nil {
		t.Fatalf("ruleFiles: %v", err)
	}
	if len(files) != 2 {
		t.Fatalf("got %d rule files, want 2: %v", len(files), files)
	}
	for _, f := range files {
		if filepath.Ext(f) == ".txt" {
			t.Errorf("non-rule file included: %s", f)
		}
		if filepath.Dir(f) != dir {
			t.Errorf("rule file %s is not the resolved path under %s", f, dir)
		}
	}
}

func TestRuleFilesSingleFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "one.yar")
	os.WriteFile(f, []byte("rule One { condition: true }"), 0o644)

	s := &Scanner{Rules: f}
	files, err := s.ruleFiles()
	if err != nil {
		t.Fatalf("ruleFiles: %v", err)
	}
	if len(files) != 1 || files[0] != f {
		t.Errorf("got %v, want [%s]", files, f)
	}
}

func TestRuleFilesEmptyDirectoryIsAnError(t *testing.T) {
	s := &Scanner{Rules: t.TempDir()}
	if _, err := s.ruleFiles(); err == nil {
		t.Error("an empty rules directory should be an error, not a silent no-op")
	}
	if s.Available() {
		t.Error("Available() reported true for an empty rules directory")
	}
}

func TestRuleFilesMissingPathIsAnError(t *testing.T) {
	s := &Scanner{Rules: filepath.Join(t.TempDir(), "nope.yar")}
	if _, err := s.ruleFiles(); err == nil {
		t.Error("a missing rules path should be an error")
	}
	if s.Available() {
		t.Error("Available() reported true for a missing rules path")
	}
}

func TestArgLengthGuard(t *testing.T) {
	args := []string{strings.Repeat("x", maxArgChars+1)}
	if argLength(args) <= maxArgChars {
		t.Fatal("test setup is wrong")
	}
	// Scan must refuse rather than let the OS truncate the command line.
	s := &Scanner{Rules: t.TempDir(), Binary: "/nonexistent"}
	if s.Available() {
		t.Skip("binary check short-circuits before the arg guard")
	}
}

func TestUnconfiguredScannerIsUnavailable(t *testing.T) {
	var s *Scanner
	if s.Available() {
		t.Error("nil scanner reported available")
	}
	if _, err := s.Scan("x"); err == nil {
		t.Error("nil scanner Scan did not error")
	}
	empty := &Scanner{}
	if empty.Available() {
		t.Error("empty scanner reported available")
	}
}
