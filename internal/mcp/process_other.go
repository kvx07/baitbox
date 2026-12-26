//go:build !unix

package mcp

import (
	"os/exec"
	"runtime"
	"strconv"
)

// Windows has no negative-PID signals. Use the system tree terminator.
func prepareGroup(cmd *exec.Cmd) {
	if runtime.GOOS == "windows" {
		cmd.Cancel = func() error {
			if exec.Command("taskkill.exe", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run() == nil {
				return nil
			}
			return cmd.Process.Kill()
		}
	}
}
