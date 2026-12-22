// Package gpu provides GPU acceleration for Harambee nodes. It detects
// available GPU hardware at startup and provides a unified interface for
// CUDA, OpenCL, and Metal acceleration.
package gpu

import (
	"fmt"
	"sync"
	"sync/atomic"
)

// GPUType identifies the GPU backend.
type GPUType string

const (
	GPUTypeCUDA   GPUType = "cuda"
	GPUTypeOpenCL GPUType = "opencl"
	GPUTypeMetal  GPUType = "metal"
	GPUTypeNone   GPUType = "none"
)

// Capabilities describes a node's GPU capabilities.
type Capabilities struct {
	HasGPU     bool
	GPUType    GPUType
	GPUMemory  int64 // bytes
	CUDACores  int
	DeviceName string
}

// Detector detects GPU hardware at node startup.
type Detector struct {
	mu   sync.Mutex
	caps Capabilities
}

var (
	detector     *Detector
	detectorOnce sync.Once
	detecting    atomic.Bool
)

// GetDetector returns the singleton GPU detector.
func GetDetector() *Detector {
	detectorOnce.Do(func() {
		detector = &Detector{}
	})
	return detector
}

// Detect probes the system for GPU hardware. Safe to call multiple times;
// subsequent calls return the cached result.
func (d *Detector) Detect() Capabilities {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.caps.HasGPU || d.caps.GPUType != "" {
		return d.caps
	}
	d.caps = d.detect()
	return d.caps
}

func (d *Detector) detect() Capabilities {
	// Try CUDA first (most common on servers)
	if caps := d.detectCUDA(); caps.HasGPU {
		return caps
	}
	// Try OpenCL (cross-platform)
	if caps := d.detectOpenCL(); caps.HasGPU {
		return caps
	}
	// Try Metal (Apple Silicon)
	if caps := d.detectMetal(); caps.HasGPU {
		return caps
	}
	return Capabilities{HasGPU: false, GPUType: GPUTypeNone}
}

func (d *Detector) detectCUDA() Capabilities {
	// CUDA detection via cgo would go here
	// For now, return no GPU — actual CUDA bindings added in Phase 2
	return Capabilities{HasGPU: false, GPUType: GPUTypeNone}
}

func (d *Detector) detectOpenCL() Capabilities {
	// OpenCL detection via cgo would go here
	return Capabilities{HasGPU: false, GPUType: GPUTypeNone}
}

func (d *Detector) detectMetal() Capabilities {
	// Metal detection via cgo would go here
	return Capabilities{HasGPU: false, GPUType: GPUTypeNone}
}

// SigningAccelerator provides GPU-accelerated secp256k1 ECDSA signing.
type SigningAccelerator struct {
	caps    Capabilities
	enabled atomic.Bool
}

var (
	accelerator     *SigningAccelerator
	acceleratorOnce sync.Once
)

// GetSigningAccelerator returns the singleton signing accelerator.
func GetSigningAccelerator() *SigningAccelerator {
	acceleratorOnce.Do(func() {
		accelerator = &SigningAccelerator{
			caps: GetDetector().Detect(),
		}
		accelerator.enabled.Store(accelerator.caps.HasGPU)
	})
	return accelerator
}

// Enabled reports whether GPU signing is available.
func (sa *SigningAccelerator) Enabled() bool {
	return sa.enabled.Load()
}

// Sign signs a message using GPU acceleration if available, otherwise
// falls back to CPU signing.
func (sa *SigningAccelerator) Sign(keyPair Signer, message []byte) ([]byte, error) {
	if keyPair == nil {
		return nil, fmt.Errorf("gpu: nil signer")
	}
	if !sa.Enabled() {
		return keyPair.SignCPU(message)
	}
	// GPU signing path — CUDA/OpenCL implementation goes here
	// For now, fall back to CPU
	return keyPair.SignCPU(message)
}

// Signer is the interface for a keypair that can sign messages.
type Signer interface {
	SignCPU(message []byte) ([]byte, error)
}

// Allocator manages GPU memory allocation for processes.
type Allocator struct {
	mu     sync.Mutex
	total  int64
	used   int64
	allocs map[string]int64
}

// NewAllocator creates a GPU memory allocator.
func NewAllocator(totalMemory int64) *Allocator {
	return &Allocator{
		total:  totalMemory,
		allocs: make(map[string]int64),
	}
}

// Allocate reserves GPU memory for a process.
func (a *Allocator) Allocate(processID string, bytes int64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.used+bytes > a.total {
		return fmt.Errorf("gpu: out of memory (need %d, have %d)", bytes, a.total-a.used)
	}
	a.allocs[processID] = bytes
	a.used += bytes
	return nil
}

// Release frees GPU memory for a process.
func (a *Allocator) Release(processID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if bytes, ok := a.allocs[processID]; ok {
		a.used -= bytes
		delete(a.allocs, processID)
	}
}

// Usage returns current GPU memory usage.
func (a *Allocator) Usage() (used, total int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.used, a.total
}

// VM is the interface for GPU-accelerated process execution.
// (Defined in vm.go to avoid duplication.)
