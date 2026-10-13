// Package update finds, verifies and downloads new AVSuite releases.
//
// A release channel is a directory served over HTTP(S) holding:
//
//	manifest.json      what the latest release is
//	manifest.json.sig  base64 ed25519 signature over manifest.json's exact bytes
//	AVSuite-X.Y.Z-setup.exe
//
// The updater service installs releases as SYSTEM, so the signature is the
// whole security story: whoever controls the server, the DNS or the network
// in between can serve anything, and only a manifest signed with the release
// key (which never leaves the build host) is acted on. The manifest pins the
// installer's size and SHA-256, and a release is only installed if its
// version is newer than the running one, so an old signed manifest cannot be
// replayed to force a downgrade.
package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// PublicKey is the release-signing key, base64. Its private half lives on the
// build host only (see tools/avsign).
const PublicKey = "WuVLtkkgrGcfuJpqGWhsBGTPsj2lem2FNs2LziwTSkE="

// Manifest describes one release.
type Manifest struct {
	Version   string    `json:"version"`
	Installer string    `json:"installer"` // file name, relative to the channel
	Size      int64     `json:"size"`
	SHA256    string    `json:"sha256"`
	Notes     string    `json:"notes,omitempty"`
	Published time.Time `json:"published"`
}

// Errors a caller may want to tell apart.
var (
	ErrBadSignature = errors.New("release manifest signature is not valid")
	ErrNoChannel    = errors.New("no update channel answered")
)

// Verify checks sig (base64) over body with the release key and parses the
// manifest. Nothing in an unverified manifest is trusted.
func Verify(body, sig []byte, pubKey string) (*Manifest, error) {
	pub, err := base64.StdEncoding.DecodeString(pubKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("updater built without a valid release key")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), body, raw) {
		return nil, ErrBadSignature
	}
	var m Manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("parsing manifest: %w", err)
	}
	if _, err := parseVersion(m.Version); err != nil {
		return nil, err
	}
	// The installer must be a bare file name in the channel directory: a
	// signed manifest still should not be able to point anywhere else.
	if m.Installer == "" || m.Installer != path.Base(m.Installer) || strings.ContainsAny(m.Installer, `\/:`) {
		return nil, fmt.Errorf("manifest names an unsafe installer path %q", m.Installer)
	}
	if len(m.SHA256) != 64 || m.Size <= 0 {
		return nil, errors.New("manifest is missing the installer size or hash")
	}
	return &m, nil
}

// Sign produces the detached signature for a manifest body.
func Sign(body []byte, priv ed25519.PrivateKey) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body)))
}

// Newer reports whether version a is newer than b. Versions are dotted
// integers (0.3.1); anything else is an error.
func Newer(a, b string) (bool, error) {
	va, err := parseVersion(a)
	if err != nil {
		return false, err
	}
	vb, err := parseVersion(b)
	if err != nil {
		return false, err
	}
	for i := 0; i < len(va) || i < len(vb); i++ {
		var x, y int
		if i < len(va) {
			x = va[i]
		}
		if i < len(vb) {
			y = vb[i]
		}
		if x != y {
			return x > y, nil
		}
	}
	return false, nil
}

func parseVersion(v string) ([]int, error) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	parts := strings.Split(v, ".")
	if v == "" || len(parts) > 4 {
		return nil, fmt.Errorf("bad version %q", v)
	}
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("bad version %q", v)
		}
		out[i] = n
	}
	return out, nil
}

// Client fetches from a list of channel base URLs, first answer wins. The
// list is ordered fastest-first: LAN, then tailnet, then the public address.
type Client struct {
	Bases     []string
	PublicKey string
	HTTP      *http.Client
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 20 * time.Second}
}

func join(base, name string) (string, error) {
	u, err := url.Parse(strings.TrimRight(base, "/") + "/")
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("update channel %q is not http(s)", base)
	}
	return u.ResolveReference(&url.URL{Path: name}).String(), nil
}

func (c *Client) get(ctx context.Context, u string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: %s", u, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, max))
}

// Check returns the newest verified manifest and the base it came from. A
// channel that answers with a bad signature is skipped, not trusted, but the
// error is reported if no other channel answers properly.
func (c *Client) Check(ctx context.Context) (*Manifest, string, error) {
	var errs []string
	for _, base := range c.Bases {
		base = strings.TrimSpace(base)
		if base == "" {
			continue
		}
		m, err := c.checkOne(ctx, base)
		if err == nil {
			return m, base, nil
		}
		errs = append(errs, err.Error())
		if ctx.Err() != nil {
			break
		}
	}
	if len(errs) == 0 {
		return nil, "", ErrNoChannel
	}
	return nil, "", fmt.Errorf("%w: %s", ErrNoChannel, strings.Join(errs, "; "))
}

func (c *Client) checkOne(ctx context.Context, base string) (*Manifest, error) {
	// A short per-channel timeout: an unreachable LAN address must not hold
	// up the fallback to the public one for the full client timeout.
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	mu, err := join(base, "manifest.json")
	if err != nil {
		return nil, err
	}
	body, err := c.get(cctx, mu, 64<<10)
	if err != nil {
		return nil, err
	}
	sig, err := c.get(cctx, mu+".sig", 4<<10)
	if err != nil {
		return nil, err
	}
	m, err := Verify(body, sig, c.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", base, err)
	}
	return m, nil
}

// Download fetches the installer into dir and verifies its size and hash. The
// returned path is only safe to execute if dir is not writable by ordinary
// users; otherwise the file could be swapped between check and use.
func (c *Client) Download(ctx context.Context, base string, m *Manifest, dir string) (string, error) {
	u, err := join(base, m.Installer)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	dest := filepath.Join(dir, m.Installer)
	tmp := dest + ".part"
	os.Remove(tmp)

	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return "", err
	}
	// No overall timeout: the installer is ~30 MB and the public route may be
	// slow. The context bounds it instead.
	hc := *c.http()
	hc.Timeout = 0
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("%s: %s", u, resp.Status)
	}
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, m.Size+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	if n != m.Size {
		os.Remove(tmp)
		return "", fmt.Errorf("installer is %d bytes, manifest says %d", n, m.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, m.SHA256) {
		os.Remove(tmp)
		return "", fmt.Errorf("installer hash mismatch: got %s, manifest says %s", got, m.SHA256)
	}
	os.Remove(dest)
	if err := os.Rename(tmp, dest); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return dest, nil
}

// VerifyFile re-hashes a downloaded installer immediately before it is run.
func VerifyFile(p string, m *Manifest) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	if n != m.Size || !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), m.SHA256) {
		return errors.New("installer changed after download")
	}
	return nil
}
