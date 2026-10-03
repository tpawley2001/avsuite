package quarantine

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
)

// loadOrCreateKey returns the 32-byte vault key, generating it on first use.
//
// The key never touches disk in the clear on Windows: protectKey wraps it with
// DPAPI first, so the blob is only usable by this machine (and, with the
// default scope, this user). Losing that key means losing the vault, which is
// the intended trade-off.
func loadOrCreateKey(path string) ([]byte, error) {
	blob, err := os.ReadFile(path)
	if err == nil {
		key, uerr := unprotectKey(blob)
		if uerr != nil {
			return nil, fmt.Errorf("unwrapping quarantine key: %w", uerr)
		}
		if len(key) != keySize {
			return nil, fmt.Errorf("quarantine key is %d bytes, want %d", len(key), keySize)
		}
		return key, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}

	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	wrapped, err := protectKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, wrapped, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}
