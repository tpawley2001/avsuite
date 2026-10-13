package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type channel struct {
	pub       string
	priv      ed25519.PrivateKey
	files     map[string][]byte
	srv       *httptest.Server
	installer []byte
}

func newChannel(t *testing.T, version string) *channel {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	c := &channel{pub: base64.StdEncoding.EncodeToString(pub), priv: priv, files: map[string][]byte{}}
	c.installer = []byte("MZ pretend installer " + version)
	c.publish(t, version, c.installer)
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := c.files[strings.TrimPrefix(r.URL.Path, "/chan/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(c.srv.Close)
	return c
}

func (c *channel) publish(t *testing.T, version string, inst []byte) {
	sum := sha256.Sum256(inst)
	name := "AVSuite-" + version + "-setup.exe"
	m := Manifest{Version: version, Installer: name, Size: int64(len(inst)), SHA256: hex.EncodeToString(sum[:])}
	body, _ := json.Marshal(m)
	c.files[name] = inst
	c.files["manifest.json"] = body
	c.files["manifest.json.sig"] = Sign(body, c.priv)
}

func (c *channel) client(extra ...string) *Client {
	return &Client{Bases: append(extra, c.srv.URL+"/chan"), PublicKey: c.pub}
}

func TestCheckAndDownload(t *testing.T) {
	c := newChannel(t, "0.3.1")
	// A dead first channel must fall through to the working one.
	cl := c.client("http://127.0.0.1:1/avsuite")
	m, base, err := cl.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != "0.3.1" || !strings.HasSuffix(base, "/chan") {
		t.Fatalf("got %s from %s", m.Version, base)
	}
	p, err := cl.Download(context.Background(), base, m, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != string(c.installer) {
		t.Error("downloaded bytes differ")
	}
	if err := VerifyFile(p, m); err != nil {
		t.Error(err)
	}
	os.WriteFile(p, []byte("swapped"), 0o644)
	if err := VerifyFile(p, m); err == nil {
		t.Error("a swapped installer passed VerifyFile")
	}
}

func TestTamperedManifestIsRejected(t *testing.T) {
	c := newChannel(t, "0.3.1")
	var m map[string]any
	json.Unmarshal(c.files["manifest.json"], &m)
	m["version"] = "9.9.9"
	c.files["manifest.json"], _ = json.Marshal(m)
	if _, _, err := c.client().Check(context.Background()); !errors.Is(err, ErrNoChannel) || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("tampered manifest: %v", err)
	}
}

func TestWrongKeyIsRejected(t *testing.T) {
	c := newChannel(t, "0.3.1")
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	cl := c.client()
	cl.PublicKey = base64.StdEncoding.EncodeToString(other)
	if _, _, err := cl.Check(context.Background()); err == nil {
		t.Fatal("manifest signed by another key was accepted")
	}
}

func TestSwappedInstallerIsRejected(t *testing.T) {
	c := newChannel(t, "0.3.1")
	cl := c.client()
	m, base, err := cl.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c.files[m.Installer] = []byte("MZ evil installer same len!!!")[:len(c.installer)]
	if _, err := cl.Download(context.Background(), base, m, t.TempDir()); err == nil || !strings.Contains(err.Error(), "hash") {
		t.Fatalf("swapped installer: %v", err)
	}
	dir := t.TempDir()
	c.files[m.Installer] = append(append([]byte{}, c.installer...), 'x')
	if _, err := cl.Download(context.Background(), base, m, dir); err == nil {
		t.Fatal("oversized installer accepted")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 0 {
		t.Errorf("failed download left files: %v", left)
	}
}

func TestUnsafeInstallerNameIsRejected(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	for _, name := range []string{"../evil.exe", `..\evil.exe`, "sub/evil.exe", "http://x/evil.exe", ""} {
		body, _ := json.Marshal(Manifest{Version: "1.0.0", Installer: name, Size: 1, SHA256: strings.Repeat("a", 64)})
		if _, err := Verify(body, Sign(body, priv), base64.StdEncoding.EncodeToString(pub)); err == nil {
			t.Errorf("installer name %q accepted", name)
		}
	}
}

func TestNewer(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"0.3.1", "0.3.0", true}, {"0.3.0", "0.3.0", false}, {"0.2.9", "0.3.0", false},
		{"0.10.0", "0.9.9", true}, {"1.0", "0.9.9", true}, {"0.3.0.1", "0.3.0", true}, {"v0.3.1", "0.3.0", true},
	} {
		if got, err := Newer(tc.a, tc.b); err != nil || got != tc.want {
			t.Errorf("Newer(%s, %s) = %v, %v", tc.a, tc.b, got, err)
		}
	}
	if _, err := Newer("0.3.x", "0.3.0"); err == nil {
		t.Error("bad version accepted")
	}
}

func TestRequestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if _, ok := TakeRequest(dir); ok {
		t.Fatal("request from nowhere")
	}
	WriteRequest(dir, "install")
	r, ok := TakeRequest(dir)
	if !ok || r.Action != "install" {
		t.Fatalf("got %+v %v", r, ok)
	}
	if _, ok := TakeRequest(dir); ok {
		t.Error("request was not consumed")
	}
	WriteRequest(dir, "format-c")
	if _, ok := TakeRequest(dir); ok {
		t.Error("unknown action accepted")
	}
}
