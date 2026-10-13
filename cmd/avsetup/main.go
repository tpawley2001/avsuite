// Command avsetup prepares and tears down an AVSuite installation.
//
// It is the piece the installer calls: it lays out the data directories,
// writes the ClamAV configuration, registers the ClamAV daemon and updater as
// Windows services, and then verifies that the daemon is actually answering
// before the installer claims success.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"avsuite/internal/clamconf"
	"avsuite/internal/config"
	"avsuite/internal/engine"
	"avsuite/internal/logx"
	"avsuite/internal/paths"
)

// version is stamped at build time via -ldflags "-X main.version=...".
var version = "0.3.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "init":
		os.Exit(initCmd())
	case "install-service":
		os.Exit(serviceCmd(true))
	case "uninstall-service":
		os.Exit(serviceCmd(false))
	case "verify":
		os.Exit(verifyCmd())
	case "paths":
		printPaths()
	case "version":
		fmt.Printf("avsetup %s\n", version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `avsetup - AVSuite installer helper

Usage:
  avsetup init               create directories, write configs, compile YARA rules
  avsetup install-service    register and start the ClamAV services
  avsetup uninstall-service  stop and remove the ClamAV services
  avsetup verify             check that clamd is answering
  avsetup paths              print the resolved install paths
  avsetup version
`)
}

func printPaths() {
	for _, kv := range [][2]string{
		{"install dir", paths.InstallDir()},
		{"data dir", paths.DataDir()},
		{"config", paths.ConfigFile()},
		{"quarantine", paths.QuarantineDir()},
		{"database", paths.DatabaseDir()},
		{"logs", paths.LogDir()},
		{"clamav dir", paths.ClamAVDir()},
		{"yara dir", paths.YaraDir()},
		{"rules dir", paths.RulesDir()},
	} {
		fmt.Printf("%-12s %s\n", kv[0], kv[1])
	}
}

func initCmd() int {
	if err := paths.EnsureDirs(); err != nil {
		fmt.Fprintf(os.Stderr, "avsetup: creating data directories: %v\n", err)
		return 2
	}
	fmt.Printf("data directory: %s\n", paths.DataDir())

	// config.yaml
	cfg, err := config.Load(paths.ConfigFile())
	if err != nil {
		fmt.Fprintf(os.Stderr, "avsetup: writing config: %v\n", err)
		return 2
	}
	fmt.Printf("config:         %s\n", paths.ConfigFile())

	// ClamAV configuration, written next to the daemon.
	tmpDir := filepath.Join(paths.DataDir(), "temp")
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "avsetup: creating temp dir: %v\n", err)
		return 2
	}
	opts := clamconf.Options{
		ClamAVDir:   paths.ClamAVDir(),
		DatabaseDir: cfg.ClamAV.DatabaseDir,
		LogDir:      cfg.Logging.Dir,
		TempDir:     tmpDir,
	}
	clamdConf, err := clamconf.Clamd(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "avsetup: writing clamd.conf: %v\n", err)
		return 2
	}
	fmt.Printf("clamd.conf:     %s\n", clamdConf)
	freshConf, err := clamconf.Freshclam(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "avsetup: writing freshclam.conf: %v\n", err)
		return 2
	}
	fmt.Printf("freshclam.conf: %s\n", freshConf)

	// Pre-compile the YARA rules. Scanning a compiled rule set avoids
	// re-parsing sources on every invocation, which matters most for the
	// real-time monitor.
	logx.Setup(cfg.Logging.Dir, false)
	eng := engine.New(cfg)
	if err := eng.CompileYARA(); err != nil {
		// Not fatal: the scanner falls back to the source rules.
		fmt.Fprintf(os.Stderr, "avsetup: warning: could not pre-compile YARA rules: %v\n", err)
	} else {
		fmt.Printf("yara rules:     compiled to %s\n", cfg.YARA.CompiledRules)
	}
	return 0
}

// serviceCmd installs or removes the ClamAV services.
func serviceCmd(install bool) int {
	if runtime.GOOS != "windows" {
		fmt.Fprintln(os.Stderr, "avsetup: service management is only supported on Windows")
		return 2
	}
	cfg, err := config.Load(paths.ConfigFile())
	if err != nil {
		fmt.Fprintf(os.Stderr, "avsetup: %v\n", err)
		return 2
	}

	type svc struct {
		name string
		exe  string
	}
	services := []svc{
		{"clamd", cfg.ClamAV.ClamdPath},
		{"freshclam", cfg.ClamAV.Freshclam},
	}

	rc := 0
	for _, s := range services {
		if install {
			if err := installService(s.name, s.exe); err != nil {
				fmt.Fprintf(os.Stderr, "avsetup: installing %s: %v\n", s.name, err)
				rc = 1
			} else {
				fmt.Printf("service %-10s installed and started\n", s.name)
			}
		} else {
			if err := removeService(s.name, s.exe); err != nil {
				fmt.Fprintf(os.Stderr, "avsetup: removing %s: %v\n", s.name, err)
				rc = 1
			} else {
				fmt.Printf("service %-10s removed\n", s.name)
			}
		}
	}
	return rc
}

func installService(name, exe string) error {
	if _, err := os.Stat(exe); err != nil {
		return fmt.Errorf("binary not found at %s", exe)
	}
	// On an upgrade the service already exists. ClamAV's --install-service
	// must not be run then: it deletes the existing service before
	// re-creating it, the delete only *marks* a running service for removal,
	// the re-create fails, and the service then vanishes at the next reboot.
	// Leave an existing service in place, and repair one already left marked
	// for deletion by an earlier upgrade.
	switch st, err := serviceState(name); {
	case err != nil:
		return err
	case st == svcHealthy:
		return ensureAutoStart(name)
	case st == svcMarkedForDeletion:
		if err := waitDeleted(name, 60*time.Second); err != nil {
			return err
		}
	}
	// ClamAV's Windows build registers itself with the SCM. Running from the
	// binary's own directory matters: that is where it looks for its .conf.
	cmd := exec.Command(exe, "--install-service")
	cmd.Dir = filepath.Dir(exe)
	if out, err := cmd.CombinedOutput(); err != nil {
		// An already-installed service is not a failure worth aborting on.
		if !strings.Contains(strings.ToLower(string(out)), "already") {
			return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
		}
	}
	// --install-service registers an on-demand service, which would leave
	// protection off after every reboot.
	if out, err := exec.Command("sc", "config", name, "start=", "auto").CombinedOutput(); err != nil {
		return fmt.Errorf("sc config %s start= auto: %v: %s", name, err, strings.TrimSpace(string(out)))
	}
	start := exec.Command("net", "start", name)
	if out, err := start.CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		// "already started" is benign.
		if !strings.Contains(strings.ToLower(msg), "already been started") {
			return fmt.Errorf("net start %s: %v: %s", name, err, msg)
		}
	}
	return nil
}

func removeService(name, exe string) error {
	// Stop first; an uninstall of a running service leaves the process behind.
	stop := exec.Command("net", "stop", name)
	stop.Run() // best effort
	if _, err := os.Stat(exe); err == nil {
		cmd := exec.Command(exe, "--uninstall-service")
		cmd.Dir = filepath.Dir(exe)
		cmd.Run() // best effort; fall through to sc delete
	}
	del := exec.Command("sc", "delete", name)
	del.Run() // best effort
	return nil
}

// verifyCmd confirms clamd is genuinely answering, which is the only claim
// worth making to the user at the end of an install.
func verifyCmd() int {
	cfg, err := config.Load(paths.ConfigFile())
	if err != nil {
		fmt.Fprintf(os.Stderr, "avsetup: %v\n", err)
		return 2
	}
	logx.Setup(cfg.Logging.Dir, false)

	deadline := time.Now().Add(60 * time.Second)
	addr := cfg.ClamAV.ClamdAddress
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err == nil {
			conn.Close()
			eng := engine.New(cfg)
			st := eng.Status(context.Background())
			fmt.Printf("clamd reachable at %s\n", addr)
			if st.ClamdVersion != "" {
				fmt.Printf("version: %s\n", st.ClamdVersion)
			}
			if st.YaraError != "" {
				fmt.Fprintf(os.Stderr, "yara: %s\n", st.YaraError)
				return 1
			}
			fmt.Printf("yara: %d rule file(s)\n", st.YaraRuleCount)
			return 0
		}
		time.Sleep(2 * time.Second)
	}
	fmt.Fprintf(os.Stderr, "avsetup: clamd did not answer on %s within 60s\n", addr)
	fmt.Fprintln(os.Stderr, "check the service state with: sc query clamd")
	return 1
}
