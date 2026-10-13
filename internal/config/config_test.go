package config

import (
	"path/filepath"
	"testing"
)

// TestIsExcludedWindowsCase exercises the exclusion matcher with the kind of
// mixed-case paths Windows actually produces. NTFS is case-insensitive, so
// "C:\Users\tom\downloads\eicar.com" and "C:\Users\Tom\Downloads\eicar.com"
// are the same file.
func TestIsExcludedWindowsCase(t *testing.T) {
	c := Default()
	c.Scan.ExcludePaths = []string{
		`C:\ProgramData\AVSuite`,
		`C:\Users\Tom\safe`,
	}

	cases := []struct {
		path string
		want bool
	}{
		// Same directory, different case: must match on Windows.
		{`C:\Users\Tom\safe\file.txt`, true},
		{`C:\users\tom\SAFE\file.txt`, true},
		{`c:\USERS\tom\safe\file.txt`, true},
		// Prefix attack: must NOT match (a directory named "safehouse" is not
		// inside "safe").
		{`C:\Users\Tom\safehouse\file.txt`, false},
		// Different directory entirely.
		{`C:\Users\Tom\Downloads\thing.exe`, false},
		{`C:\ProgramData\AVSuite\quarantine\x.qtn`, true},
	}
	for _, tc := range cases {
		if got := c.IsExcluded(tc.path); got != tc.want {
			t.Errorf("IsExcluded(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

// TestIsExcludedSeparatorPurity pins the traversal guard: an exclusion must
// never match a path merely because one is a string-prefix of the other.
func TestIsExcludedSeparatorPurity(t *testing.T) {
	c := Default()
	c.Scan.ExcludePaths = []string{`C:\data\secret`}

	if c.IsExcluded(`C:\data\secretariat\file.txt`) {
		t.Error("prefix-only match: 'secretariat' matched exclusion 'secret'")
	}
	if !c.IsExcluded(filepath.Clean(`C:\data\secret`) + string(filepath.Separator) + `f.txt`) {
		t.Error("a genuine child of the exclusion did not match")
	}
}

func TestOwnDetectionDataIsAlwaysExcluded(t *testing.T) {
	c := Default()
	c.Scan.ExcludePaths = nil // even with the user's list emptied
	c.YARA.RulesDir = `C:\Program Files\AVSuite\rules`
	c.YARA.CompiledRules = `C:\ProgramData\AVSuite\rules.yarc`
	c.ClamAV.DatabaseDir = `C:\ProgramData\AVSuite\database`
	c.Quarantine.Dir = `C:\ProgramData\AVSuite\quarantine`
	for _, p := range []string{
		`C:\Program Files\AVSuite\rules\avsuite_basic.yar`,
		`c:\programdata\avsuite\rules.yarc`,
		`C:\ProgramData\AVSuite\database\daily.cvd`,
		`C:\ProgramData\AVSuite\quarantine\123.qtn`,
	} {
		if !c.IsExcluded(p) {
			t.Errorf("%s is scanned", p)
		}
	}
	if c.IsExcluded(`C:\Program Files\AVSuite\rulesets\x.yar`) {
		t.Error("prefix match leaked past the rules directory")
	}
	if c.IsExcluded(`C:\Users\me\Downloads\setup.exe`) {
		t.Error("an ordinary file is excluded")
	}
}
