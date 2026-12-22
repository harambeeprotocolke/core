//go:build !windows

package network

import (
	"os"
	"os/exec"
	"time"
)

// stopProcess asks cmd to stop with SIGINT and waits up to 5s for doneCh,
// then kills it. It reports true when the process exited before the timeout.
func stopProcess(cmd *exec.Cmd, doneCh <-chan struct{}) bool {
	if cmd == nil || cmd.Process == nil {
		return false
	}
	_ = cmd.Process.Signal(os.Interrupt)
	select {
	case <-doneCh:
		return true
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		return false
	}
}
