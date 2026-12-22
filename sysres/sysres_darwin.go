//go:build darwin

package sysres

import "golang.org/x/sys/unix"

// hostMem reads hw.memsize; 0 when unavailable.
func hostMem() int64 {
	v, err := unix.SysctlUint64("hw.memsize")
	if err != nil {
		return 0
	}
	return int64(v)
}
