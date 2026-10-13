package procattr

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every process the desktop app can start must hide its console window, or
// the user sees terminals flash up. This guards the code the app links in;
// the console tools (avscan, avsetup, avupdate) are exempt because their
// children share their console or run in session 0.
func TestEveryHelperLaunchHidesItsConsole(t *testing.T) {
	root := filepath.Join("..", "..")
	exempt := map[string]bool{
		"cmd/avscan": true, "cmd/avsetup": true, "cmd/avupdate": true, "tools": true,
		"internal/desktop/desktop_other.go": true, // xdg-open, Linux only
	}
	filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if info.IsDir() {
			if exempt[rel] || strings.HasPrefix(rel, "build") || strings.HasPrefix(rel, "third_party") || strings.HasPrefix(rel, ".git") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || exempt[rel] {
			return nil
		}
		b, _ := os.ReadFile(p)
		src := string(b)
		if !strings.Contains(src, "exec.Command") {
			return nil
		}
		if !strings.Contains(src, "HideConsole(") && !strings.Contains(src, "Hide(cmd)") {
			t.Errorf("%s starts a process without procattr.HideConsole", rel)
		}
		return nil
	})
}
