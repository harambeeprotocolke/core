package gpu

import (
	"context"
	"fmt"
	"sync"

	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/types"
)

// CPUVM is the CPU execution interface that GPUVM wraps.
type CPUVM interface {
	Exec(ctx context.Context, msg types.Message, view *state.Working) (
		outputs []byte, diff map[string][]byte, readKeys, writeKeys []string, err error)
}

// GPUVM wraps a CPU VM and adds GPU acceleration for processes that declare
// Compute: "gpu". When a GPU is available, the VM delegates execution to
// the GPU; otherwise it falls back to CPU execution.
type GPUVM struct {
	cpuVM   CPUVM
	gpuType GPUType
	alloc   *Allocator
	mu      sync.Mutex
}

// NewGPUVM creates a GPU-accelerated VM wrapper.
func NewGPUVM(cpuVM CPUVM, caps Capabilities, alloc *Allocator) *GPUVM {
	return &GPUVM{
		cpuVM:   cpuVM,
		gpuType: caps.GPUType,
		alloc:   alloc,
	}
}

// Exec executes a message, using GPU if available and the process declares
// a GPU requirement.
func (g *GPUVM) Exec(ctx context.Context, msg types.Message, view *state.Working) (
	[]byte, map[string][]byte, []string, []string, error) {
	// Check if this process requires GPU.
	proc := getProcess(msg.ProcessID)
	if proc != nil && proc.Compute == "gpu" {
		if g.GPUAvailable() {
			outputs, err := g.ExecGPU(msg.Data, view)
			if err != nil {
				return nil, nil, nil, nil, fmt.Errorf("gpu: exec: %w", err)
			}
			return outputs, nil, nil, nil, nil
		}
		return nil, nil, nil, nil, fmt.Errorf("gpu: process %s requires GPU but none available", msg.ProcessID)
	}
	// CPU execution (default).
	return g.cpuVM.Exec(ctx, msg, view)
}

// ExecGPU executes on GPU. This is a stub — actual CUDA/OpenCL implementation
// will be added when GPU hardware is available.
func (g *GPUVM) ExecGPU(message []byte, view *state.Working) ([]byte, error) {
	// TODO: Implement CUDA/OpenCL execution path.
	return nil, fmt.Errorf("gpu: CUDA/OpenCL execution not yet implemented")
}

// GPUAvailable reports whether GPU execution is available.
func (g *GPUVM) GPUAvailable() bool {
	return g.gpuType != GPUTypeNone
}

// GPUMemoryUsage returns GPU memory usage in bytes.
func (g *GPUVM) GPUMemoryUsage() int64 {
	if g.alloc == nil {
		return 0
	}
	used, _ := g.alloc.Usage()
	return used
}

// getProcess is a placeholder — the actual process lookup is set by the
// SCP engine when the GPUVM is registered.
var getProcess func(string) *types.Process

// SetProcessLookup sets the process lookup function.
func SetProcessLookup(fn func(string) *types.Process) {
	getProcess = fn
}
