package wasmvm

// Pack-time artifact admission (SDD §20): the checks a node's runtime enforces
// on every execution, exposed as functions so `hb build` can run them at the
// developer's machine — a non-conforming artifact is rejected BEFORE it is
// content-addressed, not at a mother's mempool.
//
// GateArtifact: static + instantiation contract — compiles under the host's
// memory cap, imports ⊆ {env.hb_get} (no WASI, no clock, no entropy), the
// full ABI v1 export surface, and hb_abi() == 1.
//
// ABISmoke: the protocol-independent behavioral vectors — a fully-populated
// envelope and an empty payload both execute through the exact host path a
// node uses (declared module failures are legitimate answers; traps, framing
// violations, and harness errors are not), repeated executions are byte-exact
// (nondeterminism here means the chain forks at exec), and hb_validate runs
// returning 0/1. Protocol-specific golden vectors stay with each protocol's
// conformance suite (hello ×3, vault).

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/tetratelabs/wazero"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/state/smt"
	"github.com/harambeeprotocolke/core/types"
)

// gateExports is the full ABI v1 export surface a published artifact must
// present. hb_getbuf stays optional — modules without it run on the fixed
// 2 KiB hb_get buffer default.
var gateExports = []string{"hb_abi", "alloc", "reset", "exec", "hb_validate"}

// GateArtifact runs the pack-time admission checks and returns nil when the
// artifact may be content-addressed and published. Every rejection is
// namespaced "wasmvm: gate:" so a developer sees which stage refused.
func GateArtifact(ctx context.Context, artifact []byte) error {
	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().WithMemoryLimitPages(memoryLimitPages))
	defer func() { _ = rt.Close(ctx) }()
	cm, err := rt.CompileModule(ctx, artifact)
	if err != nil {
		return fmt.Errorf("wasmvm: gate: compile: %w", err)
	}
	// Import allowlist, checked on the compiled module: the module section is
	// untrusted input, and nothing outside env.hb_get may ever be linked.
	for _, fn := range cm.ImportedFunctions() {
		mod, name, isImport := fn.Import()
		if !isImport {
			continue
		}
		if mod != "env" || name != "hb_get" {
			return fmt.Errorf("wasmvm: gate: disallowed import %s.%s (only env.hb_get allowed)", mod, name)
		}
	}
	exports := cm.ExportedFunctions()
	for _, want := range gateExports {
		if exports[want] == nil {
			return fmt.Errorf("wasmvm: gate: missing export %q", want)
		}
	}
	// Instantiate under the host's exact contract (64-page cap, start
	// functions _start/_initialize — the TinyGo reactor's heap setup) and
	// call hb_abi(): a module that cannot start or does not report the ABI
	// version this runtime speaks can never execute on any node.
	inst, err := newInstance(ctx, "gate", artifact)
	if err != nil {
		return fmt.Errorf("wasmvm: gate: %w", err)
	}
	defer func() { _ = inst.r.Close(ctx) }()
	if inst.abi != ABIVersion {
		return fmt.Errorf("wasmvm: gate: hb_abi() = %d, want %d", inst.abi, ABIVersion)
	}
	return nil
}

// ABISmoke runs the protocol-independent ABI conformance vectors against an
// artifact through the same host path a node uses. The gate runs first: the
// behavioral vectors are only meaningful for a gated v1 module.
func ABISmoke(ctx context.Context, artifact []byte) error {
	if err := GateArtifact(ctx, artifact); err != nil {
		return err
	}
	w, err := NewKV()
	if err != nil {
		return fmt.Errorf("wasmvm: smoke: new runtime: %w", err)
	}
	w.SetResolver(func(string) ([]byte, error) { return artifact, nil })
	smoke := state.NewWorkingAt(smt.New())
	smoke.Set("smoke-key", []byte("smoke-value"))
	smoke.Set("counter", []byte("0"))
	for _, data := range []string{"hb-abi-smoke", ""} {
		first, err := smokeExec(w, ctx, smokeMsg(data), smoke)
		if err != nil {
			return err
		}
		second, err := smokeExec(w, ctx, smokeMsg(data), smoke)
		if err != nil {
			return err
		}
		if !first.equal(second) {
			return fmt.Errorf("wasmvm: smoke: nondeterministic exec for %q:\n  run1: %s\n  run2: %s",
				data, first, second)
		}
	}
	// Admission: hb_validate must run and answer 0/1 — rejection is a
	// legitimate outcome, a trap or a broken artifact is not.
	for _, data := range []string{"hb-abi-smoke", ""} {
		if err := w.ValidateMessage(smokeMsg(data)); err != nil && !smokeRejected(err) {
			return fmt.Errorf("wasmvm: smoke: hb_validate: %v", err)
		}
	}
	return nil
}

// ─── outcome classification ─────────────────────────────────────────────────

// smokeHarness reports whether an Exec-path error originates in the HOST
// harness — a trap, a framing violation, a broken export — rather than a
// DECLARED module failure. Declared failures are the plain err_len payload
// of the result buffer (e.g. `vault: unknown action "x"`); the host
// namespaces its own failures "wasmvm: "/"wasm: ", and errMalformed is the
// one bare sentinel. Both namespaces are host-owned: a module must not start
// declared errors with them.
func smokeHarness(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errMalformed) {
		return true
	}
	return smokeHarnessText(err.Error())
}

// smokeHarnessEmit strips EmitMessages' "wasmvm: emit: " wrapper — applied
// to declared failures AND traps alike — before classifying.
func smokeHarnessEmit(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errMalformed) {
		return true
	}
	return smokeHarnessText(strings.TrimPrefix(err.Error(), "wasmvm: emit: "))
}

func smokeHarnessText(msg string) bool {
	return strings.HasPrefix(msg, "wasmvm: ") || strings.HasPrefix(msg, "wasm: ")
}

// smokeRejected reports a legitimate hb_validate outcome: the module's own
// static check answered nonzero (the 0/1 contract — rejection is an answer).
func smokeRejected(err error) bool {
	return err != nil && strings.HasPrefix(err.Error(), "wasm: message rejected by module")
}

// ─── one smoke execution ────────────────────────────────────────────────────

// smokeRun is one envelope execution plus its emission re-derivation, kept
// whole so two runs can be compared byte-exact.
type smokeRun struct {
	execErr error
	emitErr error
	out     []byte
	diff    map[string][]byte
	reads   []string
	writes  []string
	ems     []types.OutgoingMessage
}

// smokeExec runs exec + EmitMessages for msg over state. A harness failure
// (trap, framing violation) is returned as the smoke's own error; success and
// declared module failures are recorded for the determinism comparison.
func smokeExec(w *WasmProcess, ctx context.Context, msg types.Message, view *state.Working) (*smokeRun, error) {
	r := &smokeRun{}
	out, diff, reads, writes, execErr := w.Exec(ctx, msg, view)
	r.out, r.diff, r.reads, r.writes, r.execErr = out, diff, reads, writes, execErr
	// The outbox is re-derived from the SAME (msg, state) a child would see
	// (I-IPC-6) — it must classify and compare exactly like exec does.
	r.ems, r.emitErr = w.EmitMessages(ctx, msg, view)
	if smokeHarness(execErr) {
		return nil, fmt.Errorf("wasmvm: smoke: exec harness failure: %v", execErr)
	}
	if smokeHarnessEmit(r.emitErr) {
		return nil, fmt.Errorf("wasmvm: smoke: emit harness failure: %v", r.emitErr)
	}
	return r, nil
}

// equal compares two runs byte-exact, declared failure texts included.
func (r *smokeRun) equal(o *smokeRun) bool {
	text := func(e error) string {
		if e == nil {
			return ""
		}
		return e.Error()
	}
	return text(r.execErr) == text(o.execErr) &&
		text(r.emitErr) == text(o.emitErr) &&
		reflect.DeepEqual(r.out, o.out) &&
		reflect.DeepEqual(r.diff, o.diff) &&
		reflect.DeepEqual(r.reads, o.reads) &&
		reflect.DeepEqual(r.writes, o.writes) &&
		reflect.DeepEqual(r.ems, o.ems)
}

func (r *smokeRun) String() string {
	text := func(e error) string {
		if e == nil {
			return "<nil>"
		}
		return e.Error()
	}
	return fmt.Sprintf("exec=%s out=%q diff=%v reads=%v writes=%v emit=%v",
		text(r.execErr), r.out, r.diff, r.reads, r.writes, r.ems)
}

// smokeMsg builds a fully-populated envelope: every ABI v1 field (data, from,
// from_process, parent, emit_index, timestamp, nonce, host-sorted tags) is
// exercised on every run.
func smokeMsg(data string) types.Message {
	return types.Message{
		ProcessID:   "hb:smoke",
		From:        smokeFill(0x33),
		FromProcess: "hb",
		ParentTxID:  smokeFill(0x44),
		EmitIndex:   5,
		Timestamp:   1700000000,
		Nonce:       7,
		Tags:        map[string]string{"b": "2", "a": "1"},
		Data:        []byte(data),
	}
}

func smokeFill(b byte) (h hash.H256) {
	for i := range h {
		h[i] = b
	}
	return
}
