//go:build !linux && !windows && !darwin

package sysres

// hostMem returns 0 when the OS has no host memory probe.
func hostMem() int64 { return 0 }
