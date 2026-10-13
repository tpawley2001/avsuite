package events

import (
	"os"
	"testing"
)

func TestRecentIsNewestFirstAndSkipsGarbage(t *testing.T) {
	dir := t.TempDir()
	Append(dir, Event{Kind: KindScan, Title: "one"})
	// A torn line from a process that died mid-write.
	f, _ := os.OpenFile(Path(dir), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"kind":"sc` + "\n")
	f.Close()
	Append(dir, Event{Kind: KindDetection, Title: "two"})

	got := Recent(dir, 10)
	if len(got) != 2 || got[0].Title != "two" || got[1].Title != "one" {
		t.Fatalf("Recent = %+v", got)
	}
	if got[0].Level != LevelInfo || got[0].Time.IsZero() {
		t.Errorf("defaults not filled: %+v", got[0])
	}
	if ev, ok := Last(dir, KindScan); !ok || ev.Title != "one" {
		t.Errorf("Last(scan) = %+v, %v", ev, ok)
	}
	if _, ok := Last(dir, KindUpdate); ok {
		t.Error("Last found an event kind that was never written")
	}
}

func TestLogIsTrimmed(t *testing.T) {
	dir := t.TempDir()
	big := make([]byte, 2000)
	for i := range big {
		big[i] = 'x'
	}
	for i := 0; i < 700; i++ {
		Append(dir, Event{Kind: KindScan, Detail: string(big)})
	}
	st, err := os.Stat(Path(dir))
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() > maxBytes+4096 {
		t.Errorf("log grew to %d bytes, want it trimmed near %d", st.Size(), maxBytes)
	}
	if n := len(Recent(dir, 5000)); n == 0 || n > keepLines {
		t.Errorf("kept %d lines", n)
	}
}
