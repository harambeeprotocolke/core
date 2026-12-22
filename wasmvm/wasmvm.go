// Package wasmvm implements a WebAssembly process runtime behind the SCP VM
// interface (Phase 8's gate): processes are compiled WASM modules executed by
// wazero, the zero-dependency Go runtime. Determinism is structural: the
// module has no clock, entropy, or I/O beyond the state reads the host
// provides, so identical state + message always yields identical outputs,
// diff, and keys.
//
// Two ABI levels share this runtime (the HyperBEAM wasm64 + &module= story):
//
//   - ABI v0 — the embedded KV module (kv_module.wasm): exec input is the raw
//     message data ("set a=1"), the result buffer ends after the writes
//     section, and admission validation is the native-KV-identical static
//     format check. Behavior is byte-for-byte the pre-multi-module runtime —
//     an artifact without an hb_abi export also stays on v0.
//
//   - ABI v1 — content-addressed module artifacts (SDD §20, I-PKG-2): the
//     process's ModuleID names a published artifact the node resolves via the
//     Resolver (pid → artifact bytes), and the host compiles one instance
//     PER ARTIFACT (keyed by content hash), so many processes share code
//     while keeping isolated linear memory. The input is a binary ENVELOPE
//     carrying the whole message context — data, sender wallet, FromProcess
//     attestation, process id, parent tx, emit index, timestamp, nonce, tags
//     — so a module can gate on "who sent it" and derive ids from the parent
//     log exactly like a native process. The result buffer gains an optional
//     EMISSIONS section: the module's outbox, routed by the node as the
//     process's own messages (stamped From = the process wallet, replayed
//     identically by any child re-executing the caller — I-IPC-6). A module
//     reports its ABI via exports:
//
//     hb_abi()              -> u32      ABI version this module implements (1)
//     alloc(size)           -> ptr      input/result buffer allocation
//     reset()                          reset the allocator between calls
//     exec(in, len)         -> ptr      result header [u32 outPtr][u32 outLen]
//     (legacy v0 modules return (ptr,len))
//     hb_validate(in, len)  -> i32      optional static admission check: 0 = ok
//
// Sandbox (HyperBEAM's device model): the module imports ONLY env.hb_get
// (state reads) — no WASI, no clock, no entropy, no network — linear memory
// is capped per instance (memoryLimitPages, the Memory-Limit tag's MVP), and
// every message pays its banded fee through the normal SCP path. Fuel
// metering bounds every wasm call (fuel.go): a spinning exec/start/
// hb_validate trips a wall-clock budget, is classified "wasmvm: fuel
// exhausted", and its closed instance is evicted — untrusted artifacts
// (HB_WASM_FUEL_MS tunes the budget; default 5s) can never hang the node.
package wasmvm

import (
	"context"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/state/smt"
	"github.com/harambeeprotocolke/core/types"
	"github.com/harambeeprotocolke/core/vm"
)

// ModuleFormatWasm is the module format for compiled WASM processes (the
// embedded KV module and published v1 artifacts alike).
const ModuleFormatWasm = "harambee.core.wasm.kv.0.0.0"

// ABIVersion is the envelope/emissions ABI this runtime speaks for modules
// that report one via hb_abi. An artifact without hb_abi stays on the
// pre-envelope v0 ABI (raw data in, no emissions).
const ABIVersion = 1

const (
	// memoryLimitPages caps linear memory per instance (64 × 64 KiB = 4 MiB).
	// The embedded KV module uses 3 pages; v1 modules ship small state
	// machines. Mirrors HyperBEAM's Memory-Limit module tag — W6 maps the cap
	// to the artifact's declared tag instead of a fixed constant.
	memoryLimitPages = 64
	// maxInstances bounds the artifact instance cache (LRU). Beyond it the
	// least-recently-used instance is closed (its runtime and linear memory
	// freed) and recompiled on next use.
	maxInstances = 32
)

// Compile-time assertions that the WASM process satisfies the SCP VM
// contract plus the Validator (static admission check, SDD §9.2 dead-grant
// prevention) and MessageEmitter (SDD §17 outbox) capabilities.
var (
	_ vm.VM             = (*WasmProcess)(nil)
	_ vm.Validator      = (*WasmProcess)(nil)
	_ vm.MessageEmitter = (*WasmProcess)(nil)
)

//go:embed kv_module.wasm
var kvModuleWasm []byte

//go:embed hns_module.wasm
var hnsModuleWasm []byte

//go:embed gateway_module.wasm
var gatewayModuleWasm []byte

//go:embed db_module.wasm
var dbModuleWasm []byte

// kvDefaultKey is the instance-cache key of the embedded KV artifact — its
// content hash, so an artifact-published copy of the SAME bytes shares the
// same instance (I-PKG-2: identical id, identical module).
var kvDefaultKey = func() string {
	h := hash.Sum256(kvModuleWasm)
	return fmt.Sprintf("%x", h[:])
}()

// KVModuleBytes returns the compiled KV module artifact — the exact bytes a
// deploy content-addresses into the Package Registry (SDD §20). A node's
// WASM VM runs these same bytes, so the published artifact IS the running
// module (identical module id, I-PKG-2).
func KVModuleBytes() []byte {
	return append([]byte(nil), kvModuleWasm...)
}

// HNSModuleBytes returns the compiled HNS module artifact — the name registry
// as code-as-data. The core process's ModuleID at genesis is the hash of
// THESE bytes, so the published artifact IS the running module (I-PKG-2):
// a node that agrees on the id agrees on the registry's behavior.
func HNSModuleBytes() []byte {
	return append([]byte(nil), hnsModuleWasm...)
}

// GatewayModuleBytes returns the compiled gateway registry artifact — phone
// read gateways, uptime, usage and pro-rata rewards as code-as-data. Like the
// HNS module, the core process's genesis ModuleID is the hash of THESE
// bytes, so the published artifact IS the running module (I-PKG-2).
func GatewayModuleBytes() []byte {
	return append([]byte(nil), gatewayModuleWasm...)
}

// DBModuleBytes returns the compiled db module artifact — the deterministic
// key-value database published to the Package Registry as `harambee-db` and
// loaded at runtime by modhost processes (SDD §20). Unlike the core
// artifacts it is NOT bound at genesis: it is a USER module, so the bytes
// exist here for tooling, tests, and the deploy flow, and the chain binds
// them only when a process names their hash (I-PKG-2).
func DBModuleBytes() []byte {
	return append([]byte(nil), dbModuleWasm...)
}

const (
	// getBufSize is the default hb_get value buffer capacity a module is
	// assumed to provide ([0..2048)) — the embedded KV module's fixed host
	// buffer. An ABI v1 module may export hb_getbuf() to declare a larger
	// buffer (per-instance; see newInstance).
	getBufSize = 2048
	// maxGetBuf is the cap on a declared hb_getbuf: the host itself only
	// compares lengths, but a absurd declaration would only corrupt the
	// declaring module's own memory, so bound it anyway.
	maxGetBuf = 64 << 10
	// missingMarker means "key not in state" from hb_get.
	missingMarker = 0xFFFFFFFF
	// tooLargeMarker means "value exceeds the module's get buffer" from
	// hb_get. The module surfaces it as an error rather than conflating an
	// oversized value with a missing one (which would let incr reset it).
	tooLargeMarker = 0xFFFFFFFE
)

// Resolver maps a process id to its module artifact bytes (SDD §20 I-PKG-2:
// pid → ModuleID → the content-addressed store). Returning (nil, nil)
// selects the embedded KV default — the pre-artifact semantics every wasm
// process had before per-process modules. An error means the artifact is
// unavailable on this node: admission lets the message through (a missing
// artifact can be pulled later and must not permanently reject a message),
// while Exec fails loudly with "module unavailable" rather than running the
// wrong code.
type Resolver func(processID string) ([]byte, error)

// WasmProcess is the shared WASM runtime registered per module format
// (vm.VM): one entry per process format serves every wasm process, routing
// each message to its process's artifact instance. Instances are keyed by
// artifact content hash and guarded per-instance (linear memory is not safe
// for concurrent calls); the instance map and LRU are guarded by mu.
type WasmProcess struct {
	// resolver may be installed once at construction (node.New) before any
	// message flows; it is called WITHOUT wasmvm locks held (it takes engine
	// locks — lock order: engine → wasmvm).
	resolver Resolver

	mu        sync.Mutex
	instances map[string]*wasmInstance
	lru       []string // least-recently-used first
}

// wasmInstance is one compiled artifact: its own runtime (own memory cap),
// its own module instance, and its mutex. The mutex is ALWAYS acquired while
// WasmProcess.mu is held (lockInstance), so the LRU — which runs under the
// same mu — can never close an instance that has an in-flight call.
type wasmInstance struct {
	mu    sync.Mutex
	key   string
	r     wazero.Runtime
	mod   api.Module
	exec  api.Function
	alloc api.Function
	reset api.Function
	// abi is the resolved ABI version: 0 = raw-data input, no emissions.
	abi uint32
	// getBuf is the value-buffer capacity the module declared for hb_get
	// (hb_getbuf export; getBufSize when absent — the KV module's fixed
	// host-buffer contract).
	getBuf uint32
	// validate is the module's optional hb_validate export (v1 static
	// admission checks run against the envelope with an empty state).
	validate api.Function
	// state is the per-call snapshot the hb_get host function reads
	// (guarded by mu; nil between calls — hb_get then reports "missing").
	// It is the engine's overlay: hb_get is a point read through the tree, so
	// a call never materializes the process's whole state (progress §18.59).
	state *state.Working
	// dead marks an instance whose module wazero CLOSED during a call
	// (fuel trip or context cancel — sys.ExitError): its exports are
	// unusable, so lockInstance replaces it with a fresh compile instead
	// of handing the closed module out forever. Atomic: set under inst.mu
	// by the in-flight caller, read under w.mu by lockInstance.
	dead atomic.Bool
}

// NewKV constructs the WASM process runtime with the embedded KV module as
// the default artifact (no Resolver): every process resolves to v0 KV
// semantics exactly as before multi-module support. The embedded artifact is
// compiled eagerly so a broken embed fails at construction, and callers get
// a warmed default instance.
func NewKV() (*WasmProcess, error) {
	w := &WasmProcess{instances: map[string]*wasmInstance{}}
	inst, err := w.lockInstance(context.Background(), kvDefaultKey, kvModuleWasm)
	if err != nil {
		return nil, err
	}
	inst.mu.Unlock()
	return w, nil
}

// SetResolver installs the process→artifact resolver. Call it once at node
// construction, before any message flows through the runtime.
func (w *WasmProcess) SetResolver(r Resolver) {
	w.resolver = r
}

// resolveArtifact maps a process to its artifact bytes WITHOUT holding w.mu
// (the resolver takes engine locks; lock order: engine → wasmvm). On success
// the returned bytes are never nil: the embedded default yields the KV bytes
// under kvDefaultKey.
func (w *WasmProcess) resolveArtifact(processID string) (string, []byte, error) {
	if w.resolver == nil {
		return kvDefaultKey, kvModuleWasm, nil
	}
	artifact, err := w.resolver(processID)
	if err != nil {
		return "", nil, fmt.Errorf("wasm: module unavailable for %q: %w", processID, err)
	}
	if artifact == nil {
		return kvDefaultKey, kvModuleWasm, nil
	}
	return artifactKey(artifact), artifact, nil
}

// artifactKey is the instance-cache key of artifact bytes: their content
// hash. resolveArtifact and every explicit-artifact entry agree because the
// key IS the artifact's identity (I-PKG-2) — there is no second naming
// scheme, so an artifact that a wasm process runs and a copy the modhost
// loads from the store share one compiled instance.
func artifactKey(artifact []byte) string {
	h := hash.Sum256(artifact)
	return fmt.Sprintf("%x", h[:])
}

// lockInstance returns the instance for the artifact with its per-instance
// mutex HELD — the caller must unlock. Both the map access and the mutex
// acquisition happen under w.mu, which is what makes eviction safe: an
// instance with an in-flight call always has its mutex held, so the LRU's
// TryLock sees it as busy and skips it.
//
// The resolver must already have run — this takes (key, artifact) directly
// and must NOT be called with w.mu held by the caller.
func (w *WasmProcess) lockInstance(ctx context.Context, key string, artifact []byte) (*wasmInstance, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	inst, ok := w.instances[key]
	if ok && inst.dead.Load() {
		// The module was closed mid-call (fuel trip / cancel — fuel.go):
		// drop it so the process isn't bricked until an LRU rotation.
		// TryLock mirrors evictLocked — if the trip-er is still unwinding
		// on it, the orphan's runtime is already module-closed and gets
		// GC'd; we never block here waiting for a wedged call.
		delete(w.instances, key)
		w.dropLRULocked(key)
		if inst.mu.TryLock() {
			_ = inst.r.Close(ctx)
			inst.mu.Unlock()
		}
		ok = false
	}
	if !ok {
		var err error
		if inst, err = newInstance(ctx, key, artifact); err != nil {
			return nil, err
		}
		w.instances[key] = inst
	}
	// Touch before evicting: the instance we are about to hand out sits at
	// the recently-used end, so eviction from the head can never take it.
	w.touchLocked(key)
	w.evictLocked(ctx)
	inst.mu.Lock()
	return inst, nil
}

// dropLRULocked removes key from the LRU without re-adding it. Caller holds
// w.mu.
func (w *WasmProcess) dropLRULocked(key string) {
	for i, k := range w.lru {
		if k == key {
			w.lru = append(w.lru[:i], w.lru[i+1:]...)
			return
		}
	}
}

// touchLocked moves key to the recently-used end of the LRU. Caller holds
// w.mu.
func (w *WasmProcess) touchLocked(key string) {
	for i, k := range w.lru {
		if k == key {
			w.lru = append(w.lru[:i], w.lru[i+1:]...)
			break
		}
	}
	w.lru = append(w.lru, key)
}

// evictLocked closes least-recently-used instances beyond maxInstances,
// freeing their runtimes. An instance whose mutex is held (a call in flight)
// is skipped and treated as recently used; if every candidate is busy the
// cache simply exceeds the cap until a call completes — memory stays bounded
// by in-flight calls, and no running instance is ever closed. Caller holds
// w.mu.
func (w *WasmProcess) evictLocked(ctx context.Context) {
	for len(w.lru) > maxInstances {
		candidates, evicted := len(w.lru), false
		for i := 0; i < candidates && len(w.lru) > maxInstances; i++ {
			oldest := w.lru[0]
			inst := w.instances[oldest]
			if inst == nil {
				w.lru = w.lru[1:]
				continue
			}
			if !inst.mu.TryLock() {
				// A call is in flight: rotate to the recently-used end and
				// consider the next candidate.
				w.lru = append(w.lru[1:], oldest)
				continue
			}
			w.lru = w.lru[1:]
			delete(w.instances, oldest)
			inst.mu.Unlock()
			_ = inst.r.Close(ctx)
			evicted = true
		}
		if !evicted {
			return // everything busy — bounded by in-flight calls
		}
	}
}

// newInstance compiles and instantiates one artifact under its own capped
// runtime: the env.hb_get host import reads the instance's per-call state
// snapshot, and the exports are bound for exec/alloc/reset plus the optional
// v1 hb_abi / hb_validate.
func newInstance(ctx context.Context, key string, artifact []byte) (*wasmInstance, error) {
	inst := &wasmInstance{key: key, state: state.NewWorkingAt(smt.New())}
	// CloseOnContextDone (fuel): wazero inserts periodic termination checks
	// and closes the module when a call's context deadline passes — without
	// it, one spinning start/exec would pin this goroutine forever.
	inst.r = wazero.NewRuntimeWithConfig(ctx,
		wazero.NewRuntimeConfig().
			WithMemoryLimitPages(memoryLimitPages).
			WithCloseOnContextDone(true))
	if _, err := inst.r.NewHostModuleBuilder("env").
		NewFunctionBuilder().
		WithFunc(func(ctx context.Context, mod api.Module, keyPtr, keyLen, outPtr uint32) uint32 {
			return hbGet(mod, inst.state, inst.getBuf, keyPtr, keyLen, outPtr)
		}).
		Export("hb_get").
		Instantiate(ctx); err != nil {
		_ = inst.r.Close(ctx)
		return nil, fmt.Errorf("wasmvm: host module: %w", err)
	}
	compiled, err := inst.r.CompileModule(ctx, artifact)
	if err != nil {
		_ = inst.r.Close(ctx)
		return nil, fmt.Errorf("wasmvm: compile module: %w", err)
	}
	// Start functions: `_start` is the wazero default (WASI-style modules,
	// skipped when absent); TinyGo artifacts export `_initialize` instead —
	// no wasm start section, so the runtime/heap setup that export carries
	// must run once here (reactor protocol), or the module's first
	// allocation traps. Bounded by the fuel budget: a spinning NATIVE start
	// section is interrupted here rather than pinning w.mu (lockInstance
	// instantiates under it) forever. CompileModule itself runs in Go code
	// and is bounded by artifact size, not by ctx.
	ictx, icancel := fuelContext(ctx)
	mod, err := inst.r.InstantiateModule(ictx, compiled,
		wazero.NewModuleConfig().WithName(key).WithStartFunctions("_start", "_initialize"))
	icancel()
	if err != nil {
		_ = inst.r.Close(ctx)
		if ferr := inst.fuelError(ctx, err); ferr != nil {
			return nil, ferr
		}
		return nil, fmt.Errorf("wasmvm: instantiate: %w", err)
	}
	inst.mod = mod
	inst.exec = mod.ExportedFunction("exec")
	inst.alloc = mod.ExportedFunction("alloc")
	inst.reset = mod.ExportedFunction("reset")
	if inst.exec == nil || inst.alloc == nil || inst.reset == nil {
		_ = inst.r.Close(ctx)
		return nil, fmt.Errorf("wasmvm: module missing required exports")
	}
	// hb_get value buffer capacity: declared per module (ABI v1), the fixed
	// KV contract otherwise. The host allocates nothing from this — a lie
	// only corrupts the declaring module's own memory — but bound it anyway.
	inst.getBuf = getBufSize
	if fn := mod.ExportedFunction("hb_getbuf"); fn != nil {
		pctx, pcancel := fuelContext(ctx)
		res, err := fn.Call(pctx)
		pcancel()
		if err != nil {
			_ = inst.r.Close(ctx)
			if ferr := inst.fuelError(ctx, err); ferr != nil {
				return nil, ferr
			}
			return nil, fmt.Errorf("wasmvm: hb_getbuf: %w", err)
		}
		if v := res[0]; v > 0 && v <= maxGetBuf {
			inst.getBuf = uint32(v)
		}
	}
	if abiFn := mod.ExportedFunction("hb_abi"); abiFn != nil {
		pctx, pcancel := fuelContext(ctx)
		res, err := abiFn.Call(pctx)
		pcancel()
		if err != nil {
			_ = inst.r.Close(ctx)
			if ferr := inst.fuelError(ctx, err); ferr != nil {
				return nil, ferr
			}
			return nil, fmt.Errorf("wasmvm: hb_abi: %w", err)
		}
		inst.abi = uint32(res[0])
		if inst.abi != ABIVersion {
			_ = inst.r.Close(ctx)
			return nil, fmt.Errorf("wasmvm: module %s: unsupported abi %d (runtime speaks %d)",
				key, inst.abi, ABIVersion)
		}
		inst.validate = mod.ExportedFunction("hb_validate")
	}
	return inst, nil
}

// hbGet implements the module's state-read import: it looks up keyPtr/keyLen
// in the current call's state snapshot and writes the value into module
// memory at outPtr, returning the value length (missingMarker when absent,
// tooLargeMarker when the value exceeds the module's declared buffer).
func hbGet(mod api.Module, view *state.Working, getBuf, keyPtr, keyLen, outPtr uint32) uint32 {
	if getBuf == 0 {
		getBuf = getBufSize
	}
	key, ok := mod.Memory().Read(keyPtr, keyLen)
	if !ok {
		return missingMarker
	}
	val, ok := view.Lookup(string(key))
	if !ok {
		return missingMarker
	}
	if uint32(len(val)) > getBuf {
		return tooLargeMarker
	}
	if !mod.Memory().Write(outPtr, val) {
		return missingMarker
	}
	return uint32(len(val))
}

// SetResolver safety note: hb_get values are capped at getBufSize — a v1
// module must keep individual state values under 2 KiB (documented at the
// module ABI; the vault keeps orders as compact one-line records).

// validateKV is the v0 static admission check: the exact rules the
// pre-multi-module runtime applied, agreeing byte-for-byte with the native
// KV process's messages (the module's own error strings mirror the native
// runtime's). A message that could NEVER execute is refused at the admission
// door BEFORE it can hold a slot (dead-grant prevention, SDD §9.2) — never
// reject what exec could accept; state-dependent failures stay in exec.
func validateKV(msg types.Message) error {
	parts := strings.SplitN(string(msg.Data), " ", 2)
	switch parts[0] {
	case "set":
		if len(parts) != 2 {
			return fmt.Errorf("kv: set requires key=value")
		}
		if kv := strings.SplitN(parts[1], "=", 2); len(kv) != 2 {
			return fmt.Errorf("kv: set requires key=value")
		}
		return nil
	case "get":
		if len(parts) != 2 {
			return fmt.Errorf("kv: get requires a key")
		}
		return nil
	case "incr":
		if len(parts) != 2 {
			return fmt.Errorf("kv: incr requires a key")
		}
		return nil
	default:
		return fmt.Errorf("kv: unknown action %q", parts[0])
	}
}

// ValidateMessage implements vm.Validator: static admission checks derived
// from the message's own content, agreeing with what Exec would reject.
//
//   - Embedded default (no resolver, or the process resolved to the KV
//     bytes): the native-KV-identical format checks — byte-for-byte the
//     pre-multi-module behavior.
//   - A published artifact that does not report an ABI: its grammar is its
//     own, unknowable here, so it passes (the runtime cannot statically
//     validate what it does not parse — exec enforces, as before).
//   - ABI v1 with hb_validate: the module's own static checks run against
//     the envelope with an EMPTY state snapshot (admission is state-free by
//     contract; state-dependent gates belong to exec). Without hb_validate,
//     only non-empty payload is required.
//   - Artifact unavailable (resolver error): admitted — a transient missing
//     artifact must not permanently reject messages; exec fails loudly
//     instead. A present-but-uncompilable artifact is rejected: it can never
//     execute on any node (content-addressed bytes are deterministic).
func (w *WasmProcess) ValidateMessage(msg types.Message) error {
	if w.resolver == nil {
		return validateKV(msg)
	}
	key, artifact, err := w.resolveArtifact(msg.ProcessID)
	if err != nil {
		return nil // artifact unavailable: admit; exec reports it loudly
	}
	if key == kvDefaultKey {
		return validateKV(msg)
	}
	ctx := context.Background()
	inst, err := w.lockInstance(ctx, key, artifact)
	if err != nil {
		return fmt.Errorf("wasm: module unusable: %w", err) // broken artifact: never executes
	}
	defer inst.mu.Unlock()
	if inst.abi == 0 {
		return nil // raw-data artifact: unknown grammar — exec enforces
	}
	if inst.validate == nil {
		if len(msg.Data) == 0 {
			return fmt.Errorf("wasm: empty message data")
		}
		return nil
	}
	inst.state = state.NewWorkingAt(smt.New())
	defer func() { inst.state = nil }()
	env := encodeEnvelope(msg)
	// Fuel: hb_validate is module code too — a spinning validator must be
	// interrupted, not allowed to hold the admission path hostage.
	vctx, vcancel := fuelContext(ctx)
	defer vcancel()
	inPtr, err := inst.writeInput(vctx, env)
	if err != nil {
		if ferr := inst.fuelError(ctx, err); ferr != nil {
			return fmt.Errorf("wasm: hb_validate: %w", ferr)
		}
		return fmt.Errorf("wasm: module unusable: %w", err)
	}
	res, err := inst.validate.Call(vctx, uint64(inPtr), uint64(len(env)))
	if err != nil {
		if ferr := inst.fuelError(ctx, err); ferr != nil {
			return fmt.Errorf("wasm: hb_validate: %w", ferr)
		}
		return fmt.Errorf("wasm: hb_validate: %w", err)
	}
	if rc := int32(res[0]); rc != 0 {
		return fmt.Errorf("wasm: message rejected by module (hb_validate=%d)", rc)
	}
	return nil
}

// Exec implements vm.VM. The message's target process resolves to its
// artifact; v0 modules receive the raw message data, v1 modules the message
// envelope (encodeEnvelope). The module computes outputs, the state diff, the
// read/write key sets, and — on v1 — its emissions, which the host parses
// from the result buffer.
func (w *WasmProcess) Exec(ctx context.Context, msg types.Message, view *state.Working) ([]byte, map[string][]byte, []string, []string, error) {
	key, artifact, err := w.resolveArtifact(msg.ProcessID)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return w.execKeyed(ctx, key, artifact, msg, view)
}

// ExecArtifact runs msg against EXPLICIT artifact bytes, bypassing the
// process→artifact resolver: runtime module loading (the modhost VM) holds
// the binding (module id) in chain state and the bytes in the content-
// addressed store, and needs the wasm execution contract for a process that
// never named the artifact as its own ModuleID. Everything downstream is the
// ordinary execution path — same envelope, same instance cache (keyed by the
// artifact's content hash), same result parsing.
func (w *WasmProcess) ExecArtifact(ctx context.Context, artifact []byte, msg types.Message, view *state.Working) ([]byte, map[string][]byte, []string, []string, error) {
	if len(artifact) == 0 {
		return nil, nil, nil, nil, fmt.Errorf("wasm: empty artifact")
	}
	return w.execKeyed(ctx, artifactKey(artifact), artifact, msg, view)
}

// execKeyed is the shared execution tail of Exec/ExecArtifact: locate (or
// compile) the instance for the keyed artifact, run one call against the
// snapshot, unwrap the result.
func (w *WasmProcess) execKeyed(ctx context.Context, key string, artifact []byte, msg types.Message, view *state.Working) ([]byte, map[string][]byte, []string, []string, error) {
	inst, err := w.lockInstance(ctx, key, artifact)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	defer inst.mu.Unlock()
	res, err := inst.call(ctx, msg, view)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return res.outputs, res.diff, res.reads, res.writes, nil
}

// readPrefix marks a read handler. A read runs through the SAME exec path as
// an action — one envelope, one artifact instance, one fuel budget — so the
// module executes exactly the code it ships and the host never has to
// understand handler semantics. The prefix keeps the two disjoint: a message
// the engine would commit can never start with it, and a module can reject
// an unrecognized read without mistaking it for an action.
//
// Fields are joined with 0x1F (ASCII unit separator), NOT a space. The
// pipeline hands the handler path segments, and re-splitting on whitespace
// would silently collapse an empty or all-blank segment — the native Reader
// takes its []string directly and never round-trips, so this path has to
// carry arguments byte-for-byte to stay equivalent to it.
const (
	readPrefix = "read\x1f"
	readSep    = "\x1f"
)

// The host-injected read context (tag keys on a read-only envelope). These
// mirror the module's own TAG_STATE_KEYS / TAG_NOW in wasm/hns.
const (
	stateKeysTag = "hb-state-keys"
	nowTag       = "hb-now"
)

// ReadForProcess implements vm.ProcessReader (SDD §17.4): wasm artifacts are
// resolved by process id, so a computed read needs the identity Reader does
// not carry. The handler runs against the committed snapshot and reports the
// keys it read, so the node can return a self-consistent
// {result, root, inputs} triple (I-DR-3).
//
// The diff is DISCARDED and a module that returns one is refused outright
// rather than silently ignored: I-DR-1 says a computed read never mutates, so
// a write-shaped result means the module does not honour the contract and the
// caller must not be handed a proof for it.
func (w *WasmProcess) ReadForProcess(ctx context.Context, processID, fn string, args []string, view *state.Working) ([]byte, []string, error) {
	_, artifact, err := w.resolveArtifact(processID)
	if err != nil {
		return nil, nil, err
	}
	return w.ReadArtifact(ctx, artifact, processID, fn, args, view)
}

// ReadArtifact is the explicit-artifact counterpart of ReadForProcess (the
// modhost delegation path): the caller resolved the artifact from its own
// binding, and the read semantics are byte-for-byte the wasm ones — the same
// `read\x1f` message, the same injected tags, the same diff refusal.
func (w *WasmProcess) ReadArtifact(ctx context.Context, artifact []byte, processID, fn string, args []string, view *state.Working) ([]byte, []string, error) {
	if fn == "" {
		return nil, nil, fmt.Errorf("wasm: read requires a handler name")
	}
	// Preserve the pipeline's split exactly: handler args are path segments
	// and may be empty or blank, which a space round-trip would lose.
	var b strings.Builder
	b.WriteString(readPrefix)
	b.WriteString(fn)
	for _, a := range args {
		b.WriteString(readSep)
		b.WriteString(a)
	}
	msg := types.Message{ProcessID: processID, Data: []byte(b.String())}
	// Inject the read context the ABI cannot express without a second
	// import: env.hb_get is the sandbox's ONLY host function and cannot
	// enumerate, so a handler that walks the registry (hns `all`,
	// `gateways`) is handed the snapshot's key list and fetches values
	// through the normal point lookup. `hb-now` is this node's clock,
	// matching the native read's own expiry filter.
	//
	// Both tags are safe precisely because a computed read is unsigned,
	// unlogged and node-local by contract (I-DR-1..3): they influence what
	// is SERVED, never what is COMMITTED — no diff escapes a read at all.
	if view != nil && view.Len() > 0 {
		keys := view.Keys()
		msg.Tags = map[string]string{
			stateKeysTag: strings.Join(keys, "\n"),
			nowTag:       strconv.FormatInt(time.Now().Unix(), 10),
		}
	}
	outputs, diff, reads, _, err := w.ExecArtifact(ctx, artifact, msg, view)
	if err != nil {
		return nil, nil, err
	}
	if len(diff) > 0 {
		return nil, nil, fmt.Errorf("wasm: read handler %q returned a state diff (reads never mutate)", fn)
	}
	return outputs, reads, nil
}

// EmitMessages implements vm.MessageEmitter (SDD §17): a v1 module's
// outbox is part of its result buffer, so the emitted set is re-derived from
// the SAME (message, view) the engine executed — a chain fact that any
// child re-executing the caller reproduces identically (I-IPC-6 tree
// replay). The module is pure (no clock, no entropy), so the re-run yields
// the same emissions; its diff is discarded (Exec already applied the real
// one). v0 modules (the embedded KV) cannot emit: their executions emit
// nothing, and the re-run is skipped entirely.
func (w *WasmProcess) EmitMessages(ctx context.Context, msg types.Message, view *state.Working) ([]types.OutgoingMessage, error) {
	_, artifact, err := w.resolveArtifact(msg.ProcessID)
	if err != nil {
		return nil, err
	}
	return w.EmitArtifact(ctx, artifact, msg, view)
}

// EmitArtifact re-derives emissions from EXPLICIT artifact bytes (the
// modhost delegation path); the semantics mirror EmitMessages exactly —
// same (message, view) inputs, same re-run, same v0 short-circuit.
func (w *WasmProcess) EmitArtifact(ctx context.Context, artifact []byte, msg types.Message, view *state.Working) ([]types.OutgoingMessage, error) {
	key := artifactKey(artifact)
	if key == kvDefaultKey {
		return nil, nil // embedded KV: nothing to emit, nothing to re-run
	}
	inst, err := w.lockInstance(ctx, key, artifact)
	if err != nil {
		return nil, fmt.Errorf("wasmvm: emit: %w", err)
	}
	defer inst.mu.Unlock()
	if inst.abi == 0 {
		return nil, nil
	}
	res, err := inst.call(ctx, msg, view)
	if err != nil {
		return nil, fmt.Errorf("wasmvm: emit: %w", err)
	}
	return res.emissions, nil
}

// call runs exec for msg against state and parses the result buffer. Caller
// holds inst.mu. The returned emissions are non-nil only for ABI v1 modules.
func (i *wasmInstance) call(ctx context.Context, msg types.Message, view *state.Working) (*execResult, error) {
	input := msg.Data
	if i.abi > 0 {
		input = encodeEnvelope(msg)
	}
	i.state = view
	defer func() { i.state = nil }()

	// Fuel: ONE bounded context covers reset + alloc + exec — a spin in any
	// of them (module code, not host code) trips the budget instead of
	// pinning this instance's mutex and, through lockInstance, w.mu.
	cctx, cancel := fuelContext(ctx)
	defer cancel()

	inPtr, err := i.writeInput(cctx, input)
	if err != nil {
		if ferr := i.fuelError(ctx, err); ferr != nil {
			return nil, ferr
		}
		return nil, err
	}
	res, err := i.exec.Call(cctx, uint64(inPtr), uint64(len(input)))
	if err != nil {
		if ferr := i.fuelError(ctx, err); ferr != nil {
			return nil, ferr
		}
		return nil, fmt.Errorf("wasmvm: exec: %w", err)
	}
	outPtr, outLen, err := execReturn(i.mod, res)
	if err != nil {
		return nil, err
	}
	buf, ok := i.mod.Memory().Read(outPtr, outLen)
	if !ok {
		return nil, fmt.Errorf("wasmvm: read result")
	}
	// Copy OUT of linear memory before parsing: `buf` aliases the module's
	// memory, and the caller keeps the parsed slices (outputs, diff, reads,
	// writes) after inst.mu is released. The next call on this instance
	// resets the allocator and rewrites that memory, so a result still being
	// encoded/broadcast would race with (and be corrupted by) the next run.
	owned := make([]byte, len(buf))
	copy(owned, buf)
	return parseResult(owned, i.abi)
}

// execReturn decodes exec's wasm return values into the result-buffer bounds.
//
// Two shapes exist, both deterministic per artifact bytes (every node decodes
// a given module the same way):
//
//   - TWO values (outPtr, outLen): the legacy v0 embedded KV module.
//   - ONE value: a pointer to an 8-byte header [u32 outPtr][u32 outLen]
//     (little-endian) in module memory. ABI v1 artifacts all use this: Rust's
//     C ABI lowers a multi-word return through a hidden sret parameter (so a
//     naive (ptr,len) return would take 3 params and return nothing), and
//     AssemblyScript/TinyGo cannot express a multi-value return at all.
func execReturn(mod api.Module, res []uint64) (uint32, uint32, error) {
	switch len(res) {
	case 2:
		return uint32(res[0]), uint32(res[1]), nil
	case 1:
		hdr, ok := mod.Memory().Read(uint32(res[0]), 8)
		if !ok {
			return 0, 0, fmt.Errorf("wasmvm: read result header")
		}
		return binary.LittleEndian.Uint32(hdr[:4]), binary.LittleEndian.Uint32(hdr[4:8]), nil
	default:
		return 0, 0, fmt.Errorf("wasmvm: exec returned %d values", len(res))
	}
}

// writeInput resets the module's allocator, allocates len(input), and writes
// the input into module memory, returning the input pointer. Caller holds
// inst.mu with inst.state already set (hb_get is reachable from alloc/reset
// in unusual modules).
func (i *wasmInstance) writeInput(ctx context.Context, input []byte) (uint32, error) {
	if _, err := i.reset.Call(ctx); err != nil {
		return 0, fmt.Errorf("wasmvm: reset: %w", err)
	}
	res, err := i.alloc.Call(ctx, uint64(len(input)))
	if err != nil {
		return 0, fmt.Errorf("wasmvm: alloc: %w", err)
	}
	inPtr := uint32(res[0])
	if !i.mod.Memory().Write(inPtr, input) {
		return 0, fmt.Errorf("wasmvm: write input")
	}
	return inPtr, nil
}

// encodeEnvelope serializes the ABI v1 input envelope, little-endian:
//
//	u32 len, data           message payload
//	u32 len, from           sender wallet (hash.H256, 32 bytes)
//	u32 len, from_process   attesting process ("" for user messages)
//	u32 len, process_id     target process
//	u32 len, parent_tx      parent log id (zeros for user messages)
//	u64 emit_index          index within the parent log's emitted set
//	i64 timestamp           message creation time (unix seconds)
//	u64 nonce               scheduler order
//	u32 tag_count, {u32 len key, u32 len value}*
//
// Tags are emitted in sorted key order so the envelope is deterministic
// across map-iteration orders — the envelope feeds admission, exec, and the
// emit re-run, and all three must see identical bytes.
func encodeEnvelope(msg types.Message) []byte {
	from := msg.From
	parent := msg.ParentTxID
	keys := make([]string, 0, len(msg.Tags))
	for k := range msg.Tags {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	w := &bufWriter{buf: make([]byte, 0, 128+len(msg.Data))}
	w.bytes(msg.Data)
	w.bytes(from[:])
	w.bytes([]byte(msg.FromProcess))
	w.bytes([]byte(msg.ProcessID))
	w.bytes(parent[:])
	w.u64(msg.EmitIndex)
	w.i64(msg.Timestamp)
	w.u64(msg.Nonce)
	w.u32(uint32(len(keys)))
	for _, k := range keys {
		w.bytes([]byte(k))
		w.bytes([]byte(msg.Tags[k]))
	}
	return w.buf
}

// bufWriter is a little-endian envelope/result writer.
type bufWriter struct{ buf []byte }

func (w *bufWriter) u32(v uint32) { w.buf = binary.LittleEndian.AppendUint32(w.buf, v) }
func (w *bufWriter) u64(v uint64) { w.buf = binary.LittleEndian.AppendUint64(w.buf, v) }
func (w *bufWriter) i64(v int64)  { w.buf = binary.LittleEndian.AppendUint64(w.buf, uint64(v)) }

func (w *bufWriter) bytes(b []byte) {
	w.u32(uint32(len(b)))
	w.buf = append(w.buf, b...)
}

// execResult is one parsed result buffer: the module's outputs, state diff,
// read/write key sets, and (ABI v1) outbox.
type execResult struct {
	outputs   []byte
	diff      map[string][]byte
	reads     []string
	writes    []string
	emissions []types.OutgoingMessage
}

// errMalformed marks a result buffer that violates the ABI framing.
var errMalformed = errors.New("malformed result buffer")

// parseResult decodes the module's result buffer:
//
//	u32 err_len, err_bytes (0 = success)
//	u32 outputs_len, outputs
//	u32 diff_count, per entry: u32 key_len key u32 val_len val
//	u32 reads_count, per entry: u32 len bytes
//	u32 writes_count, per entry: u32 len bytes
//	[ABI v1 only] u32 emissions_count, per entry:
//	  u32 len target, u32 len action, u32 len data, u32 sync,
//	  u32 tag_count, {u32 len k, u32 len v}*
//
// Framing is bounds-checked: a module returning a truncated or
// count-inflated buffer yields an error, never a host panic (the module is
// untrusted input to the host). v0 buffers end after writes; any tail they
// carry is ignored exactly as before.
func parseResult(buf []byte, abi uint32) (*execResult, error) {
	rd := &bufReader{buf: buf}
	if errLen := rd.u32(); errLen > 0 {
		msg := string(rd.bytes(errLen))
		if rd.err != nil {
			return nil, fmt.Errorf("wasmvm: %w", rd.err)
		}
		if abi == 0 {
			// Preserve v0 error text byte-for-byte (native-KV parity).
			return nil, fmt.Errorf("kv: %s", msg)
		}
		return nil, errors.New(msg)
	}
	res := &execResult{outputs: rd.bytes(rd.u32())}
	if rd.err != nil {
		return nil, fmt.Errorf("wasmvm: %w", rd.err)
	}

	diff := map[string][]byte{}
	for i, n := uint32(0), rd.claim(rd.u32(), 8); i < n; i++ {
		k := string(rd.bytes(rd.u32()))
		v := append([]byte(nil), rd.bytes(rd.u32())...)
		if rd.err != nil {
			return nil, fmt.Errorf("wasmvm: %w", rd.err)
		}
		diff[k] = v
	}
	if rd.err != nil {
		return nil, fmt.Errorf("wasmvm: %w", rd.err)
	}

	readCount := rd.claim(rd.u32(), 4)
	reads := make([]string, 0, readCount)
	for i := uint32(0); i < readCount; i++ {
		reads = append(reads, string(rd.bytes(rd.u32())))
		if rd.err != nil {
			return nil, fmt.Errorf("wasmvm: %w", rd.err)
		}
	}

	writeCount := rd.claim(rd.u32(), 4)
	writes := make([]string, 0, writeCount)
	for i := uint32(0); i < writeCount; i++ {
		writes = append(writes, string(rd.bytes(rd.u32())))
		if rd.err != nil {
			return nil, fmt.Errorf("wasmvm: %w", rd.err)
		}
	}
	res.diff, res.reads, res.writes = diff, reads, writes

	// ABI v1 tail: the module's outbox. v0 buffers end here — anything past
	// the writes section is ignored (the pre-multi-module behavior).
	if abi > 0 && rd.pos < len(rd.buf) {
		emCount := rd.claim(rd.u32(), 20)
		for i := uint32(0); i < emCount; i++ {
			em := types.OutgoingMessage{
				Target: string(rd.bytes(rd.u32())),
				Action: string(rd.bytes(rd.u32())),
				Data:   append([]byte(nil), rd.bytes(rd.u32())...),
				Sync:   rd.u32() != 0,
			}
			tagCount := rd.claim(rd.u32(), 8)
			if tagCount > 0 {
				em.Tags = make(map[string]string, tagCount)
				for t := uint32(0); t < tagCount; t++ {
					k := string(rd.bytes(rd.u32()))
					v := string(rd.bytes(rd.u32()))
					em.Tags[k] = v
				}
			}
			if rd.err != nil {
				return nil, fmt.Errorf("wasmvm: %w", rd.err)
			}
			res.emissions = append(res.emissions, em)
		}
	}
	if rd.err != nil {
		return nil, fmt.Errorf("wasmvm: %w", rd.err)
	}
	return res, nil
}

// bufReader is a bounds-checked little-endian u32 + byte-slice reader over
// the result buffer: any framing violation sets err (surfaced as an error
// rather than a host panic) and turns subsequent reads into no-ops.
type bufReader struct {
	buf []byte
	pos int
	err error
}

func (r *bufReader) fail() {
	if r.err == nil {
		r.err = errMalformed
	}
}

func (r *bufReader) u32() uint32 {
	if r.err != nil {
		return 0
	}
	if r.pos+4 > len(r.buf) {
		r.fail()
		return 0
	}
	v := binary.LittleEndian.Uint32(r.buf[r.pos:])
	r.pos += 4
	return v
}

func (r *bufReader) bytes(n uint32) []byte {
	if r.err != nil {
		return nil
	}
	if uint64(r.pos)+uint64(n) > uint64(len(r.buf)) {
		r.fail()
		return nil
	}
	b := r.buf[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return b
}

// claim bounds a declared element count before it is used as a slice
// capacity: no element can be shorter than min bytes, so a count claiming
// more than the remaining buffer could hold is a framing violation. This
// keeps a hostile module from forcing huge allocations.
func (r *bufReader) claim(n, min uint32) uint32 {
	if r.err != nil {
		return 0
	}
	if min == 0 || n > uint32(len(r.buf)-r.pos)/min {
		r.fail()
		return 0
	}
	return n
}
