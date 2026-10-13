// Command avsign makes the release-signing key and signs release manifests.
//
//	go run ./tools/avsign keygen <keyfile>          new key; prints the public half
//	go run ./tools/avsign pubkey <keyfile>          print the public half
//	go run ./tools/avsign release -key <keyfile> -version 0.3.0 -notes "..." \
//	    -out <channel dir> <installer.exe>
//
// release copies the installer into the channel directory, then writes
// manifest.json and manifest.json.sig, manifest last so a client never sees a
// manifest for an installer that is not there yet.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"avsuite/internal/update"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "keygen":
		if len(os.Args) != 3 {
			usage()
		}
		keygen(os.Args[2])
	case "pubkey":
		if len(os.Args) != 3 {
			usage()
		}
		fmt.Println(base64.StdEncoding.EncodeToString(loadKey(os.Args[2]).Public().(ed25519.PublicKey)))
	case "release":
		release(os.Args[2:])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: avsign keygen <keyfile> | pubkey <keyfile> | release -key K -version V [-notes N] -out DIR <installer>")
	os.Exit(2)
}

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "avsign: "+format+"\n", a...)
	os.Exit(1)
}

func keygen(p string) {
	if _, err := os.Stat(p); err == nil {
		die("%s already exists; refusing to overwrite a release key", p)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		die("%v", err)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		die("%v", err)
	}
	if err := os.WriteFile(p, []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		die("%v", err)
	}
	fmt.Println(base64.StdEncoding.EncodeToString(pub))
}

func loadKey(p string) ed25519.PrivateKey {
	b, err := os.ReadFile(p)
	if err != nil {
		die("%v", err)
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		die("%s is not an avsign key", p)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func release(args []string) {
	fs := flag.NewFlagSet("release", flag.ExitOnError)
	keyPath := fs.String("key", "", "signing key file")
	version := fs.String("version", "", "release version")
	notes := fs.String("notes", "", "release notes shown in the dashboard")
	out := fs.String("out", "", "channel directory")
	fs.Parse(args)
	if *keyPath == "" || *version == "" || *out == "" || fs.NArg() != 1 {
		usage()
	}
	key := loadKey(*keyPath)
	pub := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	if pub != update.PublicKey {
		die("this key does not match the public key built into AVSuite (internal/update)")
	}
	src := fs.Arg(0)

	if err := os.MkdirAll(*out, 0o755); err != nil {
		die("%v", err)
	}
	name := filepath.Base(src)
	dst := filepath.Join(*out, name)
	size, sum := copyHash(src, dst)

	m := update.Manifest{Version: *version, Installer: name, Size: size, SHA256: sum,
		Notes: *notes, Published: time.Now().UTC().Truncate(time.Second)}
	body, _ := json.MarshalIndent(m, "", "  ")
	// Self-check against the built-in key before publishing anything.
	sig := update.Sign(body, key)
	if _, err := update.Verify(body, sig, update.PublicKey); err != nil {
		die("self-check failed: %v", err)
	}
	writeAtomic(filepath.Join(*out, "manifest.json.sig"), sig)
	writeAtomic(filepath.Join(*out, "manifest.json"), body)
	fmt.Printf("published %s: %s (%d bytes, sha256 %s)\n", *version, name, size, sum)
}

func copyHash(src, dst string) (int64, string) {
	in, err := os.Open(src)
	if err != nil {
		die("%v", err)
	}
	defer in.Close()
	tmp := dst + ".part"
	out, err := os.Create(tmp)
	if err != nil {
		die("%v", err)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		die("%v", err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		die("%v", err)
	}
	return n, hex.EncodeToString(h.Sum(nil))
}

func writeAtomic(p string, b []byte) {
	tmp := p + ".part"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		die("%v", err)
	}
	if err := os.Rename(tmp, p); err != nil {
		die("%v", err)
	}
}
