//go:build windows

package sysres

import (
	"syscall"
	"unsafe"
)

// processMemoryCountersEx mirrors the Win32 PROCESS_MEMORY_COUNTERS_EX.
type processMemoryCountersEx struct {
	CB                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
	PrivateUsage               uintptr
}

const (
	// Access rights OpenProcess needs to read another process's counters.
	processQueryLimitedInformation = 0x1000
	processQueryInformation        = 0x0400
	processVMRead                  = 0x0010
)

var (
	psapi                    = syscall.NewLazyDLL("psapi.dll")
	procGetProcessMemoryInfo = psapi.NewProc("GetProcessMemoryInfo")
	procOpenProcess          = kernel32.NewProc("OpenProcess")
	procCloseHandle          = kernel32.NewProc("CloseHandle")
)

// processRSS reads WorkingSetSize via GetProcessMemoryInfo — on Windows the
// resident set is the process working set, the closest match to Linux VmRSS.
// OpenProcess starts with QUERY_LIMITED_INFORMATION (works without SeDebug
// for same-user processes) and falls back to QUERY_INFORMATION.
func processRSS(pid int) uint64 {
	if pid <= 0 {
		return 0
	}
	h, _, _ := procOpenProcess.Call(processQueryLimitedInformation|processVMRead, 0, uintptr(pid))
	if h == 0 || h == uintptr(syscall.InvalidHandle) {
		h, _, _ = procOpenProcess.Call(processQueryInformation|processVMRead, 0, uintptr(pid))
	}
	if h == 0 || h == uintptr(syscall.InvalidHandle) {
		return 0
	}
	defer procCloseHandle.Call(h)

	var c processMemoryCountersEx
	c.CB = uint32(unsafe.Sizeof(c))
	ok, _, _ := procGetProcessMemoryInfo.Call(h, uintptr(unsafe.Pointer(&c)), uintptr(c.CB))
	if ok == 0 {
		return 0
	}
	return uint64(c.WorkingSetSize)
}
