//go:build !windows

package main

import (
	"fmt"
	"os"
)

func runService() int   { return unsupported() }
func cmdInstall() int   { return unsupported() }
func cmdUninstall() int { return unsupported() }

func unsupported() int {
	fmt.Fprintln(os.Stderr, "avupdate: the update service only runs on Windows")
	return 2
}
