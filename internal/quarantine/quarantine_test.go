package quarantine

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func newTestVault(t *testing.T) *Vault {
	t.Helper()
	dir := t.TempDir()
	v, err := Open(filepath.Join(dir, "vault"), filepath.Join(dir, "key.bin"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return v
}

func writeSample(t *testing.T, content []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(p, content, 0o644); err != nil {
		t.Fatalf("writing sample: %v", err)
	}
	return p
}

func TestQuarantineThenRestoreRoundTripsExactly(t *testing.T) {
	v := newTestVault(t)
	original := []byte("malicious payload \x00\x01\x02 with binary bytes \xff\xfe")
	src := writeSample(t, original)

	entry, err := v.Quarantine(src, "Test.Signature", "clamav", "high")
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Errorf("original file still present after quarantine")
	}
	if entry.Size != int64(len(original)) {
		t.Errorf("entry size = %d, want %d", entry.Size, len(original))
	}
	if entry.SHA256 == "" || entry.MD5 == "" {
		t.Error("entry is missing hashes")
	}

	if err := v.Verify(entry.ID); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	dest := filepath.Join(t.TempDir(), "restored.bin")
	if err := v.Restore(entry.ID, dest); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("reading restored file: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Errorf("restored bytes differ from original")
	}
}

func TestQuarantineIsEncryptedAtRest(t *testing.T) {
	v := newTestVault(t)
	secret := []byte("THIS_MARKER_MUST_NOT_APPEAR_IN_THE_BLOB")
	src := writeSample(t, secret)

	entry, err := v.Quarantine(src, "Test.Signature", "yara", "high")
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	blob, err := os.ReadFile(filepath.Join(v.dir, entry.StoredAs))
	if err != nil {
		t.Fatalf("reading blob: %v", err)
	}
	if bytes.Contains(blob, secret) {
		t.Error("plaintext content is visible in the quarantine blob")
	}
	if !bytes.HasPrefix(blob, []byte(magic)) {
		t.Errorf("blob does not start with the expected magic %q", magic)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	v := newTestVault(t)
	src := writeSample(t, bytes.Repeat([]byte("payload"), 512))
	entry, err := v.Quarantine(src, "Test.Signature", "clamav", "high")
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	if err := v.Verify(entry.ID); err != nil {
		t.Fatalf("Verify on intact blob: %v", err)
	}

	blobPath := filepath.Join(v.dir, entry.StoredAs)
	blob, err := os.ReadFile(blobPath)
	if err != nil {
		t.Fatalf("reading blob: %v", err)
	}
	// Flip a byte well past the header, inside the first ciphertext chunk.
	blob[40] ^= 0xFF
	if err := os.WriteFile(blobPath, blob, 0o600); err != nil {
		t.Fatalf("rewriting blob: %v", err)
	}
	if err := v.Verify(entry.ID); err == nil {
		t.Error("Verify accepted a tampered blob")
	}
}

func TestRestoreRefusesCorruptBlob(t *testing.T) {
	v := newTestVault(t)
	src := writeSample(t, bytes.Repeat([]byte("abcdefgh"), 256))
	entry, err := v.Quarantine(src, "Test.Signature", "clamav", "high")
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	blobPath := filepath.Join(v.dir, entry.StoredAs)
	blob, _ := os.ReadFile(blobPath)
	blob[len(blob)-3] ^= 0xFF
	os.WriteFile(blobPath, blob, 0o600)

	if err := v.Restore(entry.ID, filepath.Join(t.TempDir(), "out.bin")); err == nil {
		t.Error("Restore succeeded on a corrupt blob")
	}
}

func TestRestoreToOriginalPathWhenDestEmpty(t *testing.T) {
	v := newTestVault(t)
	original := []byte("restore me to where I came from")
	src := writeSample(t, original)
	entry, err := v.Quarantine(src, "Test.Signature", "clamav", "high")
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	if err := v.Restore(entry.ID, ""); err != nil {
		t.Fatalf("Restore to original path: %v", err)
	}
	got, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("reading restored original: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Error("restored content differs")
	}
}

func TestDeleteRemovesEntryAndBlob(t *testing.T) {
	v := newTestVault(t)
	src := writeSample(t, []byte("delete me"))
	entry, err := v.Quarantine(src, "Test.Signature", "clamav", "high")
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	if err := v.Delete(entry.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := os.Stat(filepath.Join(v.dir, entry.StoredAs)); !os.IsNotExist(err) {
		t.Error("blob still exists after Delete")
	}
	if _, err := v.Get(entry.ID); err == nil {
		t.Error("entry still resolvable after Delete")
	}
	if len(v.List()) != 0 {
		t.Error("vault is not empty after Delete")
	}
}

func TestManifestSurvivesReopen(t *testing.T) {
	dir := t.TempDir()
	v, err := Open(filepath.Join(dir, "vault"), filepath.Join(dir, "key.bin"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	src := writeSample(t, []byte("persist me"))
	entry, err := v.Quarantine(src, "Test.Signature", "clamav", "high")
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}

	reopened, err := Open(filepath.Join(dir, "vault"), filepath.Join(dir, "key.bin"))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, err := reopened.Get(entry.ID)
	if err != nil {
		t.Fatalf("entry lost across reopen: %v", err)
	}
	if got.SHA256 != entry.SHA256 {
		t.Errorf("hash changed across reopen: %s vs %s", got.SHA256, entry.SHA256)
	}
	if err := reopened.Verify(entry.ID); err != nil {
		t.Errorf("Verify after reopen: %v", err)
	}
}

func TestUnknownEntryReturnsError(t *testing.T) {
	v := newTestVault(t)
	if _, err := v.Get("nope"); err == nil {
		t.Error("Get on unknown id did not error")
	}
	if err := v.Restore("nope", ""); err == nil {
		t.Error("Restore on unknown id did not error")
	}
	if err := v.Delete("nope"); err == nil {
		t.Error("Delete on unknown id did not error")
	}
}

func TestLargeFileStreamsAcrossChunks(t *testing.T) {
	v := newTestVault(t)
	// Larger than chunkSize so the multi-chunk framing is exercised.
	original := make([]byte, chunkSize*2+12345)
	for i := range original {
		original[i] = byte(i * 31)
	}
	src := writeSample(t, original)
	entry, err := v.Quarantine(src, "Test.Signature", "clamav", "high")
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	dest := filepath.Join(t.TempDir(), "out.bin")
	if err := v.Restore(entry.ID, dest); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("reading restored: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("multi-chunk round trip differs (got %d bytes, want %d)", len(got), len(original))
	}
}

func TestKeyIsCreatedOnceAndReused(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key.bin")
	v1, err := Open(filepath.Join(dir, "vault"), keyPath)
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	before, _ := os.ReadFile(keyPath)

	v2, err := Open(filepath.Join(dir, "vault"), keyPath)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	after, _ := os.ReadFile(keyPath)
	if !bytes.Equal(before, after) {
		t.Error("key file was rewritten on reopen")
	}
	if !bytes.Equal(v1.key, v2.key) {
		t.Error("reopened vault derived a different key")
	}
}

// Two processes share one manifest: the GUI holds a vault open for hours
// while the scheduled scan opens its own. A write from the long-lived one must
// not drop entries the other added after it opened.
func TestConcurrentVaultsDoNotDropEachOthersEntries(t *testing.T) {
	dir := t.TempDir()
	vaultDir, keyPath := filepath.Join(dir, "vault"), filepath.Join(dir, "key.bin")
	longLived, err := Open(vaultDir, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	other, err := Open(vaultDir, keyPath)
	if err != nil {
		t.Fatal(err)
	}

	a, err := other.Quarantine(writeSample(t, []byte("first")), "A", "yara", "high")
	if err != nil {
		t.Fatal(err)
	}
	b, err := longLived.Quarantine(writeSample(t, []byte("second")), "B", "yara", "high")
	if err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(vaultDir, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(reopened.List()); got != 2 {
		t.Fatalf("manifest holds %d entries, want 2", got)
	}
	if got := len(longLived.List()); got != 2 {
		t.Errorf("long-lived vault sees %d entries, want 2", got)
	}
	if err := longLived.Restore(a.ID, filepath.Join(dir, "restored")); err != nil {
		t.Errorf("restoring an entry added by another process: %v", err)
	}
	if err := other.Delete(b.ID); err != nil {
		t.Errorf("deleting an entry added by another process: %v", err)
	}
	if got := len(reopened.List()); got != 1 {
		t.Errorf("after delete the manifest holds %d entries, want 1", got)
	}
}
