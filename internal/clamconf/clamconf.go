// Package clamconf generates the ClamAV configuration files for a Windows
// install.
//
// The files are written next to clamd.exe rather than into the AVSuite data
// directory, because that is where the ClamAV Windows build looks by default
// and where its own MSI places them. Service registration is sensitive to
// this, so deviating from the vendor layout buys nothing.
package clamconf

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Port is the loopback port clamd listens on. It is bound to 127.0.0.1 only;
// exposing a scanner socket on a LAN interface would let any host on the
// network submit files for scanning.
const Port = 3310

// Options describes the paths the generated configs must reference.
type Options struct {
	ClamAVDir   string // directory holding clamd.exe
	DatabaseDir string // where the signature database lives
	LogDir      string
	TempDir     string
}

// writeFile writes atomically, so a half-written config can never be picked up
// by a service that starts concurrently with the installer.
func writeFile(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// q quotes a Windows path for the ClamAV config parser, which treats
// backslashes as literal inside double quotes.
func q(p string) string { return `"` + p + `"` }

// Clamd writes clamd.conf and returns its path.
func Clamd(o Options) (string, error) {
	if o.ClamAVDir == "" {
		return "", fmt.Errorf("clamconf: ClamAVDir is required")
	}
	var b strings.Builder
	b.WriteString("# AVSuite - ClamAV daemon configuration.\n")
	b.WriteString("# Generated automatically; edits are overwritten on upgrade.\n\n")

	b.WriteString("# Signatures.\n")
	fmt.Fprintf(&b, "DatabaseDirectory %s\n", q(o.DatabaseDir))
	b.WriteString("SelfCheck 3600\n\n")

	b.WriteString("# Listen on loopback only. Do not change TCPAddr to a LAN\n")
	b.WriteString("# address: clamd has no authentication of any kind.\n")
	fmt.Fprintf(&b, "TCPSocket %d\n", Port)
	b.WriteString("TCPAddr 127.0.0.1\n")
	b.WriteString("MaxConnectionQueueLength 30\n")
	b.WriteString("StreamMaxLength 256M\n\n")

	b.WriteString("# Logging.\n")
	fmt.Fprintf(&b, "LogFile %s\n", q(filepath.Join(o.LogDir, "clamd.log")))
	b.WriteString("LogTime yes\n")
	b.WriteString("LogFileMaxSize 20M\n")
	b.WriteString("LogRotate yes\n")
	b.WriteString("LogClean no\n")
	b.WriteString("LogVerbose no\n")
	fmt.Fprintf(&b, "PidFile %s\n", q(filepath.Join(o.LogDir, "clamd.pid")))
	fmt.Fprintf(&b, "TemporaryDirectory %s\n", q(o.TempDir))
	b.WriteString("Foreground no\n\n")

	b.WriteString("# Resource limits.\n")
	b.WriteString("MaxThreads 10\n")
	b.WriteString("MaxFileSize 100M\n")
	b.WriteString("MaxScanSize 400M\n")
	b.WriteString("MaxRecursion 10\n")
	b.WriteString("MaxFiles 10000\n")
	b.WriteString("MaxEmbeddedPE 40M\n")
	b.WriteString("MaxHTMLNormalize 10M\n")
	b.WriteString("MaxZipTypeRcg 1M\n\n")

	b.WriteString("# Keep the scanner out of its own data. Re-scanning the vault\n")
	b.WriteString("# would be wasted work and could quarantine its own blobs.\n")
	fmt.Fprintf(&b, "ExcludePath %s\n", q(filepath.Dir(o.DatabaseDir)))

	path := filepath.Join(o.ClamAVDir, "clamd.conf")
	return path, writeFile(path, b.String())
}

// Freshclam writes freshclam.conf and returns its path.
func Freshclam(o Options) (string, error) {
	if o.ClamAVDir == "" {
		return "", fmt.Errorf("clamconf: ClamAVDir is required")
	}
	var b strings.Builder
	b.WriteString("# AVSuite - ClamAV database updater configuration.\n")
	b.WriteString("# Generated automatically; edits are overwritten on upgrade.\n\n")

	fmt.Fprintf(&b, "DatabaseDirectory %s\n", q(o.DatabaseDir))
	fmt.Fprintf(&b, "UpdateLogFile %s\n", q(filepath.Join(o.LogDir, "freshclam.log")))
	b.WriteString("LogTime yes\n")
	b.WriteString("LogFileMaxSize 10M\n")
	b.WriteString("LogRotate yes\n\n")

	b.WriteString("# Check every two hours. The database moves slowly enough that\n")
	b.WriteString("# polling harder mostly wastes bandwidth.\n")
	b.WriteString("Checks 12\n")
	b.WriteString("DatabaseMirror database.clamav.net\n")
	b.WriteString("MaxAttempts 3\n")
	b.WriteString("ConnectTimeout 30\n")
	b.WriteString("ReceiveTimeout 60\n\n")

	b.WriteString("# Tell the running daemon to reload after an update, so a new\n")
	b.WriteString("# signature takes effect without dropping protection.\n")
	// NotifyClamd takes the daemon's config file (freshclam reads the
	// address from it), not an address.
	fmt.Fprintf(&b, "NotifyClamd %s\n", q(filepath.Join(o.ClamAVDir, "clamd.conf")))

	path := filepath.Join(o.ClamAVDir, "freshclam.conf")
	return path, writeFile(path, b.String())
}
