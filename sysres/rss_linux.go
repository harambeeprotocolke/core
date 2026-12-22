//go:build linux

package sysres

import (
	"strconv"
	"strings"
)

// processRSS reads VmRSS from /proc/<pid>/status; 0 when unavailable.
func processRSS(pid int) uint64 {
	for _, line := range strings.Split(readFile("/proc/"+strconv.Itoa(pid)+"/status"), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				if kb, err := strconv.ParseUint(f[1], 10, 64); err == nil {
					return kb * 1024
				}
			}
		}
	}
	return 0
}
