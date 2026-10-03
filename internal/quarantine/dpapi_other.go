//go:build !windows

package quarantine

// Off Windows there is no DPAPI, so the key is stored as-is with 0600
// permissions. This path exists so the engine can be tested on Linux; the
// shipped product always uses the DPAPI-backed version.

func protectKey(plain []byte) ([]byte, error) { return plain, nil }

func unprotectKey(blob []byte) ([]byte, error) { return blob, nil }
