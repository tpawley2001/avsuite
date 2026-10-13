// Package yarascan wraps the YARA command-line scanner.
//
// YARA is invoked as a subprocess rather than linked via cgo. That keeps the
// build a pure Go cross-compile from Linux with no MinGW toolchain, and it
// means a YARA crash or a pathological rule cannot take the whole suite down
// with it.
//
// Two details of the YARA CLI drive this implementation:
//
//   - The rules argument must be an explicit file, or several of them. YARA
//     does not accept a directory there; it fails with "input in flex scanner
//     failed". Directories are therefore expanded into a file list.
//   - The exit code is 0 on success regardless of whether anything matched,
//     and 1 on any error. A non-zero exit is always a failure, never simply
//     "no matches", so it must be surfaced rather than swallowed.
package yarascan

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"avsuite/internal/procattr"
)

// ErrNotConfigured means the YARA binary or rules were not found.
var ErrNotConfigured = errors.New("yara is not configured")

// maxArgChars guards against blowing the OS command-line limit (32767 on
// Windows) when a large rule set is passed as individual files.
const maxArgChars = 24000

// Match is a single rule hit.
type Match struct {
	Rule   string `json:"rule"`
	Target string `json:"target"`
}

// Scanner runs the YARA binary against files and directories.
type Scanner struct {
	Binary   string // path to yara(.exe)
	Compiler string // path to yarac(.exe), used by Compile
	Rules    string // rules directory, a single .yar file, or a compiled file when Compiled is true
	Compiled bool
	Timeout  time.Duration

	mu    sync.Mutex
	files []string
	rerr  error
}

// Reload drops the cached rule file list so newly added rules are picked up.
func (s *Scanner) Reload() {
	s.mu.Lock()
	s.files, s.rerr = nil, nil
	s.mu.Unlock()
}

// ruleFiles resolves the configured Rules into the explicit list of files to
// hand to YARA, caching the result.
func (s *Scanner) ruleFiles() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.files != nil || s.rerr != nil {
		return s.files, s.rerr
	}
	if s.Rules == "" {
		s.rerr = ErrNotConfigured
		return nil, s.rerr
	}
	if s.Compiled {
		if _, err := os.Stat(s.Rules); err != nil {
			s.rerr = fmt.Errorf("compiled rules not found: %w", err)
			return nil, s.rerr
		}
		s.files = []string{s.Rules}
		return s.files, nil
	}
	st, err := os.Stat(s.Rules)
	if err != nil {
		s.rerr = fmt.Errorf("rules not found: %w", err)
		return nil, s.rerr
	}
	if !st.IsDir() {
		s.files = []string{s.Rules}
		return s.files, nil
	}
	files, err := collectRules(s.Rules)
	if err != nil {
		s.rerr = err
		return nil, s.rerr
	}
	if len(files) == 0 {
		s.rerr = fmt.Errorf("no .yar or .yara rules found under %s", s.Rules)
		return nil, s.rerr
	}
	sort.Strings(files)
	s.files = files
	return s.files, nil
}

// RuleCount reports how many rule files are in play, for diagnostics.
func (s *Scanner) RuleCount() int {
	files, err := s.ruleFiles()
	if err != nil {
		return 0
	}
	return len(files)
}

// Available reports whether the scanner is configured well enough to try.
func (s *Scanner) Available() bool {
	if s == nil || s.Binary == "" {
		return false
	}
	if _, err := os.Stat(s.Binary); err != nil {
		return false
	}
	files, err := s.ruleFiles()
	return err == nil && len(files) > 0
}

// Validate proves the rules actually load by running YARA once against a
// throwaway file. A rule set with a syntax error would otherwise be discovered
// only by noticing that nothing ever gets detected, which is exactly the
// failure mode this whole package exists to avoid.
func (s *Scanner) Validate() error {
	if s == nil || s.Binary == "" {
		return ErrNotConfigured
	}
	if _, err := os.Stat(s.Binary); err != nil {
		return fmt.Errorf("yara binary not found at %s: %w", s.Binary, err)
	}
	files, err := s.ruleFiles()
	if err != nil {
		return err
	}
	probe, err := os.CreateTemp("", "avsuite-yara-probe-*")
	if err != nil {
		return err
	}
	defer os.Remove(probe.Name())
	probe.WriteString("avsuite yara self test\n")
	probe.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	args := append(s.baseArgs(), files...)
	args = append(args, probe.Name())
	cmd := exec.CommandContext(ctx, s.Binary, args...)
	procattr.HideConsole(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("yara rejected the rule set: %s", firstLine(string(out), err))
	}
	return nil
}

// Scan runs YARA over target.
func (s *Scanner) Scan(target string) ([]Match, error) {
	// Media and disk images cannot match a code rule: skipping them is a
	// large, free speedup on real machines (a 4 GB movie scanned with
	// regex rules is pure waste). Checked first, before anything else,
	// because it is the cheapest possible decision.
	if skippableMedia(target) {
		return nil, nil
	}
	if !s.Available() {
		return nil, ErrNotConfigured
	}
	files, err := s.ruleFiles()
	if err != nil {
		return nil, err
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	args := append(s.baseArgs(), files...)
	// Recurse only when the target is a directory.
	if st, err := os.Stat(target); err == nil && st.IsDir() {
		args = append(args, "-r")
	}
	args = append(args, target)

	if n := argLength(args); n > maxArgChars {
		return nil, fmt.Errorf(
			"rule set is too large to pass on the command line (%d chars); run 'avscan compile-rules' to pre-compile it", n)
	}

	cmd := exec.CommandContext(ctx, s.Binary, args...)
	procattr.HideConsole(cmd)
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("yara timed out after %s", timeout)
	}
	if err != nil {
		// Any non-zero exit is a genuine failure, not "no matches".
		return nil, fmt.Errorf("yara failed: %s", firstLine(stderr.String(), err))
	}
	return parseMatches(stdout.String()), nil
}

// ScanFile is a convenience wrapper for a single file.
func (s *Scanner) ScanFile(path string) ([]Match, error) { return s.Scan(path) }

// baseArgs are the flags common to every invocation.
func (s *Scanner) baseArgs() []string {
	args := []string{"-w", "-N"}
	if s.Compiled {
		args = append(args, "-C")
	}
	return args
}

func argLength(args []string) int {
	n := 0
	for _, a := range args {
		n += len(a) + 1
	}
	return n
}

// firstLine condenses multi-line tool output into one reportable line.
func firstLine(out string, fallback error) string {
	for _, line := range strings.Split(out, "\n") {
		if s := strings.TrimSpace(line); s != "" {
			return s
		}
	}
	if fallback != nil {
		return fallback.Error()
	}
	return "unknown error"
}

// parseMatches reads YARA's "<rule> <path>" output. Paths may contain spaces,
// so only the first field is taken as the rule name.
func parseMatches(out string) []Match {
	var matches []Match
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "warning:") || strings.HasPrefix(line, "error:") {
			continue
		}
		sp := strings.IndexByte(line, ' ')
		if sp <= 0 {
			matches = append(matches, Match{Rule: line})
			continue
		}
		matches = append(matches, Match{Rule: line[:sp], Target: strings.TrimSpace(line[sp+1:])})
	}
	return matches
}

// Compile pre-compiles every rule into a single file. Scanning a compiled
// rule set avoids re-parsing sources on every invocation, which matters once
// the same rule set runs on every real-time event.
func (s *Scanner) Compile(rulesDir, outFile string) error {
	if s == nil || s.Compiler == "" {
		return ErrNotConfigured
	}
	if _, err := os.Stat(s.Compiler); err != nil {
		return fmt.Errorf("yarac not found: %w", err)
	}
	files, err := collectRules(rulesDir)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no .yar or .yara rules found under %s", rulesDir)
	}
	sort.Strings(files)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	if err := os.MkdirAll(filepath.Dir(outFile), 0o755); err != nil {
		return err
	}
	args := append(append([]string{}, files...), outFile)
	cmd := exec.CommandContext(ctx, s.Compiler, args...)
	procattr.HideConsole(cmd)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("yarac: %s", firstLine(string(out), err))
	}
	// The scanner now has a new rule set to load.
	s.Compiled, s.Rules = true, outFile
	s.Reload()
	return nil
}

// skippableMedia reports whether a file's extension marks it as media or a
// disk/archive image that code-oriented YARA rules cannot meaningfully match.
// Only the YARA layer skips these; ClamAV still scans archives for malware
// content, so this is a performance decision, not a coverage decision.
func skippableMedia(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".mp3", ".mp4", ".m4a", ".m4v", ".mkv", ".avi", ".mov", ".wmv",
		".flac", ".ogg", ".wav", ".wma", ".aac", ".webm",
		".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".heic", ".tif", ".tiff",
		".psd", ".raw", ".ico", ".cr2", ".cr3", ".nef", ".arw", ".orf", ".rw2",
		".iso", ".img", ".vhd", ".vhdx", ".mdf", ".dmg", ".toast", ".vcd",
		".pdf", ".epub",
		".zip", ".7z", ".rar", ".tar", ".gz", ".bz2", ".xz", ".cab":
		return true
	}
	return false
}

func collectRules(dir string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".yar", ".yara":
			files = append(files, path)
		}
		return nil
	})
	return files, err
}
