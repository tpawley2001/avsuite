// Command avupdate keeps AVSuite up to date.
//
// On Windows it runs as the "AVSuite Update" service (LocalSystem), so a
// release can be installed with nobody at the keyboard and without a UAC
// prompt: it checks the release channels every few hours, verifies the
// signed manifest and the installer's hash, closes the AVSuite app in every
// session, runs the installer silently, and the new copy of the service
// starts the app again where it was running.
//
//	avupdate check             check the channels and print what is there
//	avupdate trigger [check|install]
//	                           ask the running service to act now
//	avupdate status            print the service's last status
//	avupdate install           register and start the service (installer)
//	avupdate uninstall         stop and remove the service (uninstaller)
//	avupdate service           run as the service (the SCM does this)
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"avsuite/internal/config"
	"avsuite/internal/paths"
	"avsuite/internal/update"
)

// Stamped at build time via -ldflags "-X main.version=... -X main.channels=...".
// channels is a |-separated list of release channel URLs, fastest first; the
// default is this project's GitHub Releases, where every release carries
// manifest.json, manifest.json.sig and the installer as assets.
var (
	version  = "0.3.0"
	channels = "https://github.com/tpawley2001/avsuite/releases/latest/download/"
)

const serviceName = "AVSuiteUpdate"

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var rc int
	switch os.Args[1] {
	case "check":
		rc = cmdCheck()
	case "trigger":
		action := "check"
		if len(os.Args) > 2 {
			action = os.Args[2]
		}
		rc = cmdTrigger(action)
	case "status":
		rc = cmdStatus()
	case "install":
		rc = cmdInstall()
	case "uninstall":
		rc = cmdUninstall()
	case "service":
		rc = runService()
	case "version", "--version":
		fmt.Println("avupdate", version)
	default:
		usage()
	}
	os.Exit(rc)
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: avupdate check | trigger [check|install] | status | install | uninstall | service | version")
	os.Exit(2)
}

func loadConfig() *config.Config {
	cfg, err := config.Load(paths.ConfigFile())
	if err != nil {
		// Updating must keep working with a broken config, or a bad config
		// could never be fixed by an update.
		return config.Default()
	}
	return cfg
}

// channelList is the configured override, else the built-in channels.
func channelList(cfg *config.Config) []string {
	if len(cfg.Update.Channels) > 0 {
		return cfg.Update.Channels
	}
	var out []string
	for _, c := range strings.Split(channels, "|") {
		if c = strings.TrimSpace(c); c != "" {
			out = append(out, c)
		}
	}
	return out
}

func newClient(cfg *config.Config) *update.Client {
	return &update.Client{Bases: channelList(cfg), PublicKey: update.PublicKey}
}

func cmdCheck() int {
	cfg := loadConfig()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	m, base, err := newClient(cfg).Check(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "avupdate:", err)
		return 2
	}
	newer, _ := update.Newer(m.Version, version)
	fmt.Printf("installed  %s\nlatest     %s (from %s)\n", version, m.Version, base)
	if newer {
		fmt.Println("an update is available")
		return 1
	}
	fmt.Println("up to date")
	return 0
}

func cmdTrigger(action string) int {
	if action != "check" && action != "install" {
		usage()
	}
	if err := update.WriteRequest(paths.DataDir(), action); err != nil {
		fmt.Fprintln(os.Stderr, "avupdate:", err)
		return 2
	}
	fmt.Println("requested:", action)
	return 0
}

func cmdStatus() int {
	s, ok := update.ReadStatus(paths.DataDir())
	if !ok {
		fmt.Println("the update service has not reported yet")
		return 1
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	fmt.Println(string(b))
	return 0
}
