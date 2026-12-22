package wasmvm

// Fuel metering (W6-M1): every wasm call — reset/alloc/exec, hb_validate,
// the instantiate probes, and a module's start function — runs under a
// wall-clock fuel budget (context deadline + wazero's CloseOnContextDone,
// which injects periodic termination checks and closes the module when the
// deadline passes). An untrusted artifact that spins can therefore never
// hang the node: the call returns "wasmvm: fuel exhausted", the closed
// instance is evicted from the cache, and the next call recompiles.
//
// Determinism: the budget is a SAFETY NET sized far above honest execution
// (microseconds-to-milliseconds against a default of 5s), so every node
// reaches the same outcome for every honest module; a trip on an honest
// module is a divergence-class event and is counted + logged loudly. The
// budget value itself stays OUT of error text (node-local config must not
// leak into shared failure text) — it is reported in the log line instead.
//
// Config: HB_WASM_FUEL_MS env var pins the default at process start
// (operator knob); fuelOverrideMS is the in-process override used by tests.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"sync/atomic"
	"time"
)

const (
	// envFuelMS is the operator knob: per-call fuel budget in milliseconds.
	envFuelMS = "HB_WASM_FUEL_MS"
	// defaultFuelMS bounds one wasm call when neither the env var nor a
	// test override is set. Honest exec is µs–ms; 5s is ~1000× headroom
	// and still bounds a malicious module's hold on a goroutine.
	defaultFuelMS = 5000
)

var (
	// fuelDefault resolves once at process start from HB_WASM_FUEL_MS.
	fuelDefault = resolveFuelDefault()
	// fuelOverrideMS, when > 0, pins the budget in milliseconds (tests).
	fuelOverrideMS atomic.Int64
	// fuelTrips counts budget interruptions (telemetry — the log line per
	// trip carries instance/budget/stage).
	fuelTrips atomic.Uint64
)

// resolveFuelDefault parses HB_WASM_FUEL_MS: a positive integer → that many
// milliseconds; anything else → the 5s default.
func resolveFuelDefault() time.Duration {
	if s := os.Getenv(envFuelMS); s != "" {
		if v, err := strconv.Atoi(s); err == nil && v > 0 {
			return time.Duration(v) * time.Millisecond
		}
	}
	return defaultFuelMS * time.Millisecond
}

// FuelBudget is the wall-clock bound for ONE wasm call.
func FuelBudget() time.Duration {
	if v := fuelOverrideMS.Load(); v > 0 {
		return time.Duration(v) * time.Millisecond
	}
	return fuelDefault
}

// FuelTrips is the number of budget interruptions since process start.
func FuelTrips() uint64 { return fuelTrips.Load() }

// fuelContext derives the bounded context for one wasm call. The parent
// stays authoritative: a shorter upstream deadline (or cancel) wins.
func fuelContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, FuelBudget())
}

// fuelError post-processes an error from a wasm call under a fuelContext:
//
//   - THIS call's budget fired (deadline exceeded, parent still alive) →
//     the instance's module was closed by wazero: mark it dead, count a
//     trip, log it, and return the fuel-exhausted error.
//   - The parent was canceled/timed out (shutdown, upstream deadline) →
//     the module is closed too (mark dead) but this is not a fuel trip:
//     return nil so the caller wraps the error normally.
//   - Anything else (module-declared failure, trap, framing error) → nil.
//
// Call sites: `if ferr := i.fuelError(parent, err); ferr != nil { return
// ferr }` before their own namespace wrapping.
func (i *wasmInstance) fuelError(parent context.Context, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) && parent.Err() == nil {
		i.dead.Store(true)
		fuelTrips.Add(1)
		log.Printf("wasmvm: fuel exhausted: instance=%s budget=%s", i.key, FuelBudget())
		return fmt.Errorf("wasmvm: fuel exhausted: %w", err)
	}
	if errors.Is(err, context.Canceled) {
		i.dead.Store(true) // wazero closed the module on cancel as well
	}
	return nil
}
