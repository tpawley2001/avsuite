// Package quarantine implements an encrypted vault for detected files.
//
// The design goal is that nothing is ever destroyed. A quarantined file is
// copied into the vault, the copy is flushed to disk, and only then is the
// original removed. Every entry can be restored byte-for-byte, and the
// SHA-256 recorded at quarantine time is re-checked on restore.
package quarantine

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"avsuite/internal/fileio"
	"avsuite/internal/hashutil"
)

const (
	magic       = "AVSQ1"
	keySize     = 32
	noncePrefix = 8 // random per-file prefix; the remaining 4 bytes are a counter
	chunkSize   = 1 << 20
)

// ErrNotFound means no entry with that ID exists.
var ErrNotFound = errors.New("quarantine entry not found")

// Entry records everything needed to identify and restore a vaulted file.
type Entry struct {
	ID            string    `json:"id"`
	OriginalPath  string    `json:"original_path"`
	QuarantinedAt time.Time `json:"quarantined_at"`
	Detection     string    `json:"detection"`
	Engine        string    `json:"engine"`
	Severity      string    `json:"severity"`
	Size          int64     `json:"size"`
	MD5           string    `json:"md5"`
	SHA256        string    `json:"sha256"`
	StoredAs      string    `json:"stored_as"`
	Restored      bool      `json:"restored,omitempty"`
}

// Vault is an open quarantine store. It is safe for concurrent use within a
// process.
type Vault struct {
	dir     string
	keyPath string
	key     []byte
	mu      sync.Mutex
	entries map[string]Entry
}

// Open prepares the vault at dir, creating the key if this is first run.
func Open(dir, keyPath string) (*Vault, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	key, err := loadOrCreateKey(keyPath)
	if err != nil {
		return nil, err
	}
	v := &Vault{dir: dir, keyPath: keyPath, key: key, entries: map[string]Entry{}}
	if err := v.loadManifest(); err != nil {
		return nil, err
	}
	return v, nil
}

// Quarantine moves path into the vault. The encrypted copy is written and
// fsynced before the original is unlinked, so an interrupted run can leave a
// duplicate but never a loss.
func (v *Vault) Quarantine(path, detection, engine, severity string) (*Entry, error) {
	src, err := fileio.Open(path)
	if err != nil {
		return nil, err
	}

	id := newID()
	stored := id + ".qtn"
	destPath := filepath.Join(v.dir, stored)

	// Hash while encrypting so the file is read exactly once.
	sums, hashers := hashutil.Hashers()
	tee := io.TeeReader(src, io.MultiWriter(hashutil.Writers(hashers)...))

	out, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		src.Close()
		return nil, err
	}
	written, err := encryptStream(out, tee, v.key)
	if err != nil {
		out.Close()
		src.Close()
		os.Remove(destPath)
		return nil, fmt.Errorf("encrypting: %w", err)
	}
	if err := out.Sync(); err != nil {
		out.Close()
		src.Close()
		os.Remove(destPath)
		return nil, err
	}
	if err := out.Close(); err != nil {
		src.Close()
		os.Remove(destPath)
		return nil, err
	}

	// Close the source before unlinking it. Windows refuses to delete a file
	// that still has an open handle, so leaving this to a deferred Close
	// produces "sharing violation" and strands the original in place.
	src.Close()
	sums = hashutil.Finish(hashers)

	e := Entry{
		ID:            id,
		OriginalPath:  path,
		QuarantinedAt: time.Now().UTC(),
		Detection:     detection,
		Engine:        engine,
		Severity:      severity,
		Size:          written,
		MD5:           sums.MD5,
		SHA256:        sums.SHA256,
		StoredAs:      stored,
	}

	// Record the entry before deleting the original: a manifest that
	// references a missing file is recoverable, a deleted file with no
	// manifest entry is not.
	if err := v.put(e); err != nil {
		os.Remove(destPath)
		return nil, err
	}
	if err := os.Remove(path); err != nil {
		// The vault copy is intact; report the original as still present.
		return &e, fmt.Errorf("quarantined but could not remove original: %w", err)
	}
	return &e, nil
}

// Restore decrypts an entry to dest, or to its original path when dest is
// empty. The recorded digest must match or the restore is refused.
func (v *Vault) Restore(id, dest string) error {
	e, err := v.Get(id)
	if err != nil {
		return err
	}
	if dest == "" {
		dest = e.OriginalPath
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}

	srcPath := filepath.Join(v.dir, e.StoredAs)
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp := dest + ".restoring"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := decryptStream(out, in, v.key); err != nil {
		out.Close()
		os.Remove(tmp)
		return fmt.Errorf("decrypting: %w", err)
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}

	// Integrity check before the restored file is put in place.
	if e.SHA256 != "" {
		sums, _, err := hashutil.File(tmp, 0)
		if err != nil {
			os.Remove(tmp)
			return err
		}
		if sums.SHA256 != e.SHA256 {
			os.Remove(tmp)
			return fmt.Errorf("restore integrity check failed: expected %s got %s", e.SHA256, sums.SHA256)
		}
	}
	if err := os.Rename(tmp, dest); err != nil {
		os.Remove(tmp)
		return err
	}

	return v.mutate(func(m map[string]Entry) error {
		if cur, ok := m[id]; ok {
			cur.Restored = true
			m[id] = cur
		}
		return nil
	})
}

// Delete permanently removes an entry and its blob.
func (v *Vault) Delete(id string) error {
	var stored string
	err := v.mutate(func(m map[string]Entry) error {
		e, ok := m[id]
		if !ok {
			return ErrNotFound
		}
		stored = e.StoredAs
		delete(m, id)
		return nil
	})
	if err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(v.dir, stored)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// List returns every entry, newest first.
func (v *Vault) List() []Entry {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.reloadLocked()
	out := make([]Entry, 0, len(v.entries))
	for _, e := range v.entries {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].QuarantinedAt.After(out[j].QuarantinedAt) })
	return out
}

// Get returns a single entry.
func (v *Vault) Get(id string) (Entry, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.reloadLocked()
	e, ok := v.entries[id]
	if !ok {
		return Entry{}, ErrNotFound
	}
	return e, nil
}

// Verify re-reads a blob and confirms it still decrypts to the recorded hash.
// This is how you prove the vault has not silently rotted.
func (v *Vault) Verify(id string) error {
	e, err := v.Get(id)
	if err != nil {
		return err
	}
	f, err := os.Open(filepath.Join(v.dir, e.StoredAs))
	if err != nil {
		return err
	}
	defer f.Close()

	sums, hashers := hashutil.Hashers()
	if _, err := decryptStreamTo(io.MultiWriter(hashutil.Writers(hashers)...), f, v.key); err != nil {
		return err
	}
	sums = hashutil.Finish(hashers)
	if e.SHA256 != "" && sums.SHA256 != e.SHA256 {
		return fmt.Errorf("blob %s is corrupt: expected %s got %s", e.StoredAs, e.SHA256, sums.SHA256)
	}
	return nil
}

func (v *Vault) manifestPath() string { return filepath.Join(v.dir, "manifest.json") }

func (v *Vault) loadManifest() error {
	m, err := v.readManifest()
	if err != nil {
		return err
	}
	v.entries = m
	return nil
}

// readManifest parses the manifest on disk. A missing manifest is an empty
// vault, not an error.
func (v *Vault) readManifest() (map[string]Entry, error) {
	m := map[string]Entry{}
	b, err := os.ReadFile(v.manifestPath())
	if os.IsNotExist(err) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	var entries []Entry
	if err := json.Unmarshal(b, &entries); err != nil {
		return nil, fmt.Errorf("parsing quarantine manifest: %w", err)
	}
	for _, e := range entries {
		m[e.ID] = e
	}
	return m, nil
}

// reloadLocked refreshes the in-memory entries from disk. The manifest is
// shared by every AVSuite process (the GUI, the scheduled scan, the Explorer
// context menu), so a long-lived process must not trust what it read at Open.
// A read failure keeps the last good copy. v.mu must be held.
func (v *Vault) reloadLocked() {
	if m, err := v.readManifest(); err == nil {
		v.entries = m
	}
}

func (v *Vault) put(e Entry) error {
	return v.mutate(func(m map[string]Entry) error {
		m[e.ID] = e
		return nil
	})
}

// mutate applies fn to the manifest as it is on disk now and writes it back.
// Re-reading first means an entry another process added since this vault was
// opened is kept instead of being silently dropped from the manifest, which
// would strand its blob with no way to restore it.
func (v *Vault) mutate(fn func(map[string]Entry) error) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	m, err := v.readManifest()
	if err != nil {
		return err
	}
	if err := fn(m); err != nil {
		return err
	}
	v.entries = m
	return v.saveManifestLocked()
}

// saveManifestLocked writes v.entries atomically. v.mu must be held.
func (v *Vault) saveManifestLocked() error {
	list := make([]Entry, 0, len(v.entries))
	for _, e := range v.entries {
		list = append(list, e)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].QuarantinedAt.Before(list[j].QuarantinedAt) })

	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	// A unique temp name: two processes saving at once must not write
	// through the same file and rename a mix of both into place.
	f, err := os.CreateTemp(v.dir, "manifest-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, v.manifestPath()); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// encryptStream writes magic || noncePrefix || chunked AES-256-GCM output and
// returns the number of plaintext bytes consumed.
func encryptStream(w io.Writer, r io.Reader, key []byte) (int64, error) {
	aead, err := newAEAD(key)
	if err != nil {
		return 0, err
	}
	prefix := make([]byte, noncePrefix)
	if _, err := rand.Read(prefix); err != nil {
		return 0, err
	}
	if _, err := io.WriteString(w, magic); err != nil {
		return 0, err
	}
	if _, err := w.Write(prefix); err != nil {
		return 0, err
	}

	buf := make([]byte, chunkSize)
	sealed := make([]byte, 0, chunkSize+aead.Overhead())
	var hdr [4]byte
	var total int64
	for counter := uint32(0); ; counter++ {
		n, rerr := io.ReadFull(r, buf)
		if n > 0 {
			nonce := buildNonce(prefix, counter)
			sealed = aead.Seal(sealed[:0], nonce, buf[:n], nil)
			binary.BigEndian.PutUint32(hdr[:], uint32(len(sealed)))
			if _, err := w.Write(hdr[:]); err != nil {
				return total, err
			}
			if _, err := w.Write(sealed); err != nil {
				return total, err
			}
			total += int64(n)
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			// Terminator: a zero-length chunk.
			if _, err := w.Write([]byte{0, 0, 0, 0}); err != nil {
				return total, err
			}
			return total, nil
		}
		if rerr != nil {
			return total, rerr
		}
	}
}

func decryptStream(w io.Writer, r io.Reader, key []byte) (int64, error) {
	return decryptStreamTo(w, r, key)
}

func decryptStreamTo(w io.Writer, r io.Reader, key []byte) (int64, error) {
	aead, err := newAEAD(key)
	if err != nil {
		return 0, err
	}
	hdr := make([]byte, len(magic)+noncePrefix)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return 0, err
	}
	if string(hdr[:len(magic)]) != magic {
		return 0, errors.New("not an AVSuite quarantine blob")
	}
	prefix := hdr[len(magic):]

	var total int64
	var lenBuf [4]byte
	for counter := uint32(0); ; counter++ {
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return total, err
		}
		n := binary.BigEndian.Uint32(lenBuf[:])
		if n == 0 {
			return total, nil
		}
		if n > chunkSize+1024 {
			return total, fmt.Errorf("corrupt blob: chunk length %d out of range", n)
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return total, err
		}
		plain, err := aead.Open(buf[:0], buildNonce(prefix, counter), buf, nil)
		if err != nil {
			return total, fmt.Errorf("chunk %d failed authentication: %w", counter, err)
		}
		if _, err := w.Write(plain); err != nil {
			return total, err
		}
		total += int64(len(plain))
	}
}

func buildNonce(prefix []byte, counter uint32) []byte {
	n := make([]byte, noncePrefix+4)
	copy(n, prefix)
	binary.BigEndian.PutUint32(n[noncePrefix:], counter)
	return n
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != keySize {
		return nil, fmt.Errorf("quarantine key must be %d bytes, got %d", keySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func newID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return fmt.Sprintf("%d-%s", time.Now().Unix(), hex.EncodeToString(b))
}
