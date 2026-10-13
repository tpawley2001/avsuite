//go:build windows

package procattr

import (
	"os/exec"
	"syscall"
)

const createNoWindow = 0x08000000

// HideConsole stops cmd from opening a console window.
func HideConsole(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
	cmd.SysProcAttr.CreationFlags |= createNoWindow
}
