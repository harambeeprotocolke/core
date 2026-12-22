//go:build windows

package network

import (
	"os/exec"
	"time"
)

// stopProcess kills cmd (Windows has no SIGINT for child processes) and waits
// up to 5s for doneCh. It reports true when the process exited in time.
func stopProcess(cmd *exec.Cmd, doneCh <-chan struct{}) bool {
	if cmd == nil || cmd.Process == nil {
		return false
	}
	_ = cmd.Process.Kill()
	select {
	case <-doneCh:
		return true
	case <-time.After(5 * time.Second):
		return false
	}
}
