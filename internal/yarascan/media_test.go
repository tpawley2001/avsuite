package yarascan

import (
	"testing"
)

func TestSkippableMedia(t *testing.T) {
	// Media, images and disk images: YARA is skipped, ClamAV still scans.
	skip := []string{
		"movie.mkv", "song.mp3", "photo.jpg", "C:\\Users\\a\\pics\\raw.CR2",
		"backup.ISO", "win11.vhdx", "archive.7z", "/home/x/notes.pdf",
	}
	for _, p := range skip {
		if !skippableMedia(p) {
			t.Errorf("skippableMedia(%q) = false, want true", p)
		}
	}
	// Things that must never be skipped.
	keep := []string{
		"payload.exe", "setup.msi", "script.ps1", "doc.docm", "eicar.com",
		"a.mp3.exe", // media extension does not make an executable safe
		"", ".bashrc",
	}
	for _, p := range keep {
		if skippableMedia(p) {
			t.Errorf("skippableMedia(%q) = true, want false", p)
		}
	}
}

// TestScanSkipsMediaWithoutTouchingRules proves the skip happens before any
// YARA invocation: an unconfigured scanner would normally error, so returning
// no matches without an error proves the early-out fired.
func TestScanSkipsMediaWithoutTouchingRules(t *testing.T) {
	s := &Scanner{} // deliberately unconfigured
	matches, err := s.Scan("/tmp/whatever.mp4")
	if err != nil {
		t.Fatalf("media skip returned an error: %v", err)
	}
	if len(matches) != 0 {
		t.Fatalf("media skip returned matches: %v", matches)
	}
}
