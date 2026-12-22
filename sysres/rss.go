package sysres

import "os"

// ProcessRSS returns the resident set size of pid in bytes — the memory the
// process actually holds in RAM. It returns 0 when the value is unknown
// (process gone, or the OS has no probe).
//
// Platform probes: /proc/<pid>/status on Linux, GetProcessMemoryInfo
// (WorkingSetSize) on Windows, 0 elsewhere.
func ProcessRSS(pid int) uint64 {
	if pid <= 0 {
		return 0
	}
	return processRSS(pid)
}

// SelfRSS returns this process's resident set size in bytes; 0 when unknown.
func SelfRSS() uint64 { return ProcessRSS(os.Getpid()) }
