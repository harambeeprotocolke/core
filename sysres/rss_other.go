//go:build !linux && !windows

package sysres

// processRSS returns 0 when the OS has no process RSS probe.
func processRSS(pid int) uint64 { return 0 }
