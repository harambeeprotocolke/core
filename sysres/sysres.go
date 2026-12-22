// Package sysres detects the machine resources this process may actually
// use — cgroup limits when containerized, host resources otherwise — so
// every component sizes itself to its REAL budget instead of a hardcoded
// constant. A node on a 128 GB server gets large caches; a node in a 1 GB
// container gets small ones. Nothing is capped unless the environment says
// so: operators packing several nodes onto one box signal each node's share
// with cgroup limits or HB_MEM_BUDGET / HB_CPU_BUDGET, and the node adapts.
package sysres

import (
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
)

// Budget is the resource allowance for this process.
type Budget struct {
	// MemBytes is the memory the process may use (cgroup limit when
	// containerized, MemTotal otherwise).
	MemBytes int64
	// CPUs is the CPU allowance: cgroup quota when set, NumCPU otherwise.
	CPUs float64
	// Source records where the numbers came from: "env", "cgroup", "host".
	Source string
}

// Floors keep a misconfigured budget from producing a non-functional node.
const (
	MinMemBytes int64   = 256 << 20 // 256 MB
	MinCPUs     float64 = 0.5
)

// Detect returns the process's resource budget. Priority: explicit env
// overrides > cgroup v2 > cgroup v1 > host.
func Detect() Budget {
	var b Budget
	// cgroup v2 (the container standard).
	if v, ok := parseSize(readFile("/sys/fs/cgroup/memory.max")); ok && v > 0 {
		b.MemBytes = v
		b.Source = "cgroup"
	}
	if v, ok := parseCPUMax(readFile("/sys/fs/cgroup/cpu.max")); ok && v > 0 {
		b.CPUs = v
		b.Source = "cgroup"
	}
	// cgroup v1 fallbacks.
	if b.MemBytes == 0 {
		if v, ok := parseSize(readFile("/sys/fs/cgroup/memory/memory.limit_in_bytes")); ok && v > 0 {
			b.MemBytes = v
			b.Source = "cgroup"
		}
	}
	if b.CPUs == 0 {
		quota, okQ := parseInt(readFile("/sys/fs/cgroup/cpu/cpu.cfs_quota_us"))
		period, okP := parseInt(readFile("/sys/fs/cgroup/cpu/cpu.cfs_period_us"))
		if okQ && okP && quota > 0 && period > 0 {
			b.CPUs = float64(quota) / float64(period)
			b.Source = "cgroup"
		}
	}
	// Host fallback.
	if b.MemBytes == 0 {
		b.MemBytes = hostMem()
		if b.Source == "" {
			b.Source = "host"
		}
	}
	if b.CPUs == 0 {
		b.CPUs = float64(runtime.NumCPU())
		if b.Source == "" {
			b.Source = "host"
		}
	}
	// Env overrides win outright.
	if v, ok := ParseSize(os.Getenv("HB_MEM_BUDGET")); ok && v > 0 {
		b.MemBytes = v
		b.Source = "env"
	}
	if v, ok := parseFloat(os.Getenv("HB_CPU_BUDGET")); ok && v > 0 {
		b.CPUs = v
		b.Source = "env"
	}
	if b.MemBytes < MinMemBytes {
		b.MemBytes = MinMemBytes
	}
	if b.CPUs < MinCPUs {
		b.CPUs = MinCPUs
	}
	return b
}

// Apply configures the Go runtime from the budget — the step that turns the
// budget from a sizing hint into an ENFORCED bound:
//
//   - GOMAXPROCS follows the CPU allowance (cgroup quota, not the host's
//     core count — Go 1.24 does not read cgroups; a 1-CPU container on a
//     16-core host would otherwise run 16-way parallel GC/schedulers).
//   - The Go memory limit follows 80% of the memory budget, so the runtime
//     GCs to the budget instead of growing a heap to ~2x live. Without it,
//     a 1 GiB-budgeted node ballooned to ~1.4 GiB under flood (observed).
//
// Soft by design: the runtime degrades GC frequency, never kills the node.
// Unbounded hosts keep their defaults (budget == host resources).
func (b Budget) Apply() {
	if b.CPUs >= 1 {
		runtime.GOMAXPROCS(int(b.CPUs))
	}
	limit := b.MemBytes - b.MemBytes/5 // 80% of the budget
	if limit < 128<<20 {
		limit = 128 << 20
	}
	debug.SetMemoryLimit(limit)
}

// Share returns fraction of the memory budget, clamped to [floor, ceil]
// (ceil<=0 means no ceiling). The sizing primitive for caches and buffers.
func (b Budget) Share(fraction float64, floor, ceil int64) int64 {
	v := int64(float64(b.MemBytes) * fraction)
	if v < floor {
		v = floor
	}
	if ceil > 0 && v > ceil {
		v = ceil
	}
	return v
}

// ParseSize parses a byte size with optional K/M/G suffix (case-insensitive,
// binary units): "512m", "1G", "1073741824". Returns ok=false for "" or
// unparseable input.
func ParseSize(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	mult := int64(1)
	switch {
	case strings.HasSuffix(s, "k"), strings.HasSuffix(s, "K"):
		mult = 1 << 10
		s = s[:len(s)-1]
	case strings.HasSuffix(s, "m"), strings.HasSuffix(s, "M"):
		mult = 1 << 20
		s = s[:len(s)-1]
	case strings.HasSuffix(s, "g"), strings.HasSuffix(s, "G"):
		mult = 1 << 30
		s = s[:len(s)-1]
	}
	v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	return v * mult, true
}

// parseCPUMax parses cgroup v2 cpu.max: "max 100000" (unlimited) or
// "<quota> <period>".
func parseCPUMax(s string) (float64, bool) {
	fields := strings.Fields(strings.TrimSpace(s))
	if len(fields) != 2 || fields[0] == "max" {
		return 0, false
	}
	quota, err1 := strconv.ParseFloat(fields[0], 64)
	period, err2 := strconv.ParseFloat(fields[1], 64)
	if err1 != nil || err2 != nil || quota <= 0 || period <= 0 {
		return 0, false
	}
	return quota / period, true
}

// parseSize accepts plain numbers and the "max" sentinel (cgroup v2 memory).
// Huge v1 "unlimited" values (near 2^63) are treated as unlimited.
func parseSize(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" || s == "max" {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	if v > 1<<62 { // cgroup v1 unlimited sentinel
		return 0, false
	}
	return v, true
}

func parseInt(s string) (int64, bool) {
	v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return v, err == nil
}

func parseFloat(s string) (float64, bool) {
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	return v, err == nil
}

func readFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}
