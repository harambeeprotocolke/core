//go:build linux

package sysres

import (
	"strconv"
	"strings"
)

// hostMem reads MemTotal from /proc/meminfo; 0 when unavailable.
func hostMem() int64 {
	for _, line := range strings.Split(readFile("/proc/meminfo"), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
					return kb << 10
				}
			}
			break
		}
	}
	return 0
}
