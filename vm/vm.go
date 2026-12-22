// Package vm defines the execution contracts a module runtime implements.
// It is a leaf package: core process modules and optional runtimes (WASM, SSR,
// native) depend on these interfaces, while the SCP engine re-exports them as
// scp.VM, scp.Validator, etc. for compatibility.
package vm

import (
	"context"

	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/types"
)

// Declarer is an optional VM capability: a runtime that can statically
// derive the write footprint of a message BEFORE execution, from the message
// alone. The mother's key-aware scheduler declares the footprint to slot on;
// a runtime that cannot (e.g. WASM) simply does not implement it, and its
// messages are scheduled with no declaration (never falsely blocked, never
// falsely checked — the slot gate still prevents apply collisions).
type Declarer interface {
	// Declare returns the state keys the message will write, derived
	// deterministically from the message content (never from state).
	Declare(msg types.Message) []string
}

// Validator is an optional VM capability: a runtime that can statically
// reject a message at the admission door because it could NEVER execute — the
// message's own data is malformed, independent of any state. This is the
// dead-grant prevention of slot-first ordering (SDD §9.2): a granted slot
// whose log never commits stalls the process, so a message that cannot
// execute must be refused BEFORE it can hold a slot. The node's mempool gate
// runs it; the engine itself still surfaces execution errors for callers that
// bypass admission (trusted tests and gateways). A runtime with no static
// grammar of its own (e.g. a published raw-data artifact the host does not
// parse) simply does not implement it, and its messages pass (any rejection
// happens at execution, on the executor's side, as before).
type Validator interface {
	// ValidateMessage returns an error when the message could never execute
	// on this module, purely from its own content. It must agree exactly
	// with what Exec would reject — never reject what Exec would accept.
	ValidateMessage(msg types.Message) error
}

// ComputeValidator is the STATE-AWARE admission gate (SDD §11): a VM that
// implements it can validate a message against the process's CURRENT
// committed state before the message enters the mempool — state-dependent
// dev errors (e.g. a token transfer exceeding the sender's balance) are
// caught at the door and returned to the sender immediately, instead of
// sitting in the mempool. It complements Validator (state-free, engine
// gate): ValidateCompute runs on the primary mother's mempool admission,
// where the state is visible via an O(1) lookup. It must agree with what
// Exec would reject AT THE SAME STATE — never reject what Exec would accept.
type ComputeValidator interface {
	// ValidateCompute returns an error when the message cannot execute on
	// this module against the given committed state. The state is the same
	// overlay Exec receives: admission reads the keys it needs, it does not
	// materialize the process's whole state.
	ValidateCompute(msg types.Message, view *state.Working) error
}

// VM is the execution runtime for a module format. Implementations must be
// deterministic: the same state + message must yield the same outputs, diff,
// and keys (SDD §3.2).
type VM interface {
	// Exec runs a message against a state snapshot and reports the outputs,
	// the exact state changes (key → new value), the keys read, and the keys
	// written. The state snapshot must not be mutated.
	Exec(ctx context.Context, msg types.Message, view *state.Working) (
		outputs []byte, diff map[string][]byte, readKeys, writeKeys []string, err error)
}

// MessageEmitter is an optional VM capability (SDD §17 inter-process
// messaging): a module that can emit outgoing messages reports them
// deterministically from the SAME (message, state) inputs as Exec, so the
// emitted set is a chain fact — bound into the signed log body (log.Messages)
// and re-derived identically by any child that re-executes the caller
// (I-IPC-6 tree replay). Modules that cannot emit messages (e.g. the WASM KV
// module) simply do not implement it, and their executions emit nothing.
type MessageEmitter interface {
	// EmitMessages returns the outgoing inter-process messages the given
	// message emits when executed against the given state snapshot. The
	// snapshot must not be mutated.
	EmitMessages(ctx context.Context, msg types.Message, view *state.Working) ([]types.OutgoingMessage, error)
}

// Reader is an optional VM capability (SDD §17.4 Tier-2 computed reads): a
// module that can serve read-only handler functions over the URL pipeline
// (`/call/<fn>/<args>` and `/compute/<fn>`). A read handler runs against a
// committed state snapshot, NEVER mutates it (I-DR-1), and reports the keys
// it read so the node can return a self-consistent {result, root, inputs
// proof} triple (I-DR-3: the client re-runs the public module against the
// proven inputs and reproduces the result). Modules without read handlers
// (e.g. the WASM KV module) simply do not implement it, and their processes
// are not computed-readable until the runtime slots in.
type Reader interface {
	// Read runs the named handler with the given arguments against the state
	// snapshot and returns the outputs plus the keys it read. The snapshot
	// must not be mutated.
	Read(ctx context.Context, fn string, args []string, view *state.Working) (outputs []byte, readKeys []string, err error)
}

// ProcessReader is the optional VM capability for runtimes that resolve their
// CODE per process — the wasm loader keys artifacts by process id, so it
// cannot execute a read without knowing which process's snapshot it holds.
// Reader does not carry that identity, and widening it would touch every
// stateless native module, so a runtime that needs it implements this instead;
// ReadProcess prefers it and falls back to Reader.
type ProcessReader interface {
	// ReadForProcess is Reader plus the process whose state is snapshotted.
	// The snapshot must not be mutated (I-DR-1), and the keys read are what
	// the node proves against (I-DR-3).
	ReadForProcess(ctx context.Context, processID, fn string, args []string, view *state.Working) (outputs []byte, readKeys []string, err error)
}
