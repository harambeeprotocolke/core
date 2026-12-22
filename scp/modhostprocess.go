package scp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/types"
)

// ModuleFormatModHost is the module format of the native runtime module host
// (SDD §20): a live process that binds published artifacts at RUNTIME and
// delegates messages and reads to them — the `load` experience AO processes
// have. It carries no artifact of its own; the bindings are chain facts and
// the artifacts are content-addressed.
const ModuleFormatModHost = "harambee.core.modhost.0.0.0"

// ModHostProcess is the runtime module host (scp.VM + Validator +
// ComputeValidator + Declarer + ProcessReader + MessageEmitter). Every
// binding it holds is a signed, replicated state change; every delegated
// execution runs the exact bytes the binding names, so any child
// re-executing the message reproduces the same result (I-CKP).
//
// State schema (all keys are chain facts):
//
//	owner                  → wallet hex (set at spawn; gates load)
//	mods:<name>            → active version (last loaded version wins)
//	mods:<name>@<version>  → moduleID hex (the binding; written by load)
//
// Exec ops (signed messages; failures are deterministic FAILED logs):
//
//	load <name>@<version> <moduleID-hex>  — owner-only; writes the binding
//	                                        and the active pointer
//	exec <name> <op…>                     — byte-exact delegation to the
//	                                        bound artifact
//
// Read handlers (unsigned node-local computes, SDD §17.4):
//
//	modules                  — the binding list (JSON array)
//	<name> <handler> [args…] — delegate a read to the bound artifact with
//	                           the same `read\x1f` dispatch wasm processes
//	                           get (tags injected, diff refused)
//
// The host shares its state namespace with the modules it runs (the db
// module's `db:` keys are one convention among many); only the reserved
// `mods:`/`owner` keys are host-owned.
type ModHostProcess struct {
	resolve ModuleResolver
	exec    ArtifactExecutor
	read    ArtifactReader
	emit    ArtifactEmitter
}

// ModuleResolver maps a module id to its artifact bytes. The node installs
// it for this VM (embedded core artifacts first, then the content-addressed
// store — the same order the wasm resolver uses). An error means the
// artifact is unavailable on this node: an availability concern (pull/heal),
// never a reason to substitute bytes.
type ModuleResolver func(moduleID hash.H256) ([]byte, error)

// ArtifactExecutor runs one message against explicit artifact bytes; the
// node installs the wasm runtime's explicit-artifact entry so a delegated
// execution is byte-for-byte the execution a wasm process would get.
type ArtifactExecutor func(ctx context.Context, artifact []byte, msg types.Message, view *state.Working) (outputs []byte, diff map[string][]byte, readKeys, writeKeys []string, err error)

// ArtifactReader runs one read handler against explicit artifact bytes (the
// wasm runtime's ReadArtifact): `read\x1f` dispatch, injected tags, and the
// diff refusal of I-DR-1.
type ArtifactReader func(ctx context.Context, artifact []byte, processID, fn string, args []string, view *state.Working) (outputs []byte, readKeys []string, err error)

// ArtifactEmitter re-derives the outgoing messages of one message from
// explicit artifact bytes (the wasm runtime's EmitArtifact), so a delegated
// module's emissions are bound into the caller's log exactly as a wasm
// process's would be (I-IPC-6).
type ArtifactEmitter func(ctx context.Context, artifact []byte, msg types.Message, view *state.Working) ([]types.OutgoingMessage, error)

// NewModHostProcess returns an unwired ModHostProcess; the node installs the
// resolver and the artifact entries once, before any message flows.
func NewModHostProcess() *ModHostProcess { return &ModHostProcess{} }

// SetModuleResolver installs the module-id→bytes resolver.
func (h *ModHostProcess) SetModuleResolver(r ModuleResolver) { h.resolve = r }

// SetExecutor installs the artifact execution entry.
func (h *ModHostProcess) SetExecutor(f ArtifactExecutor) { h.exec = f }

// SetReader installs the artifact read entry.
func (h *ModHostProcess) SetReader(f ArtifactReader) { h.read = f }

// SetEmitter installs the artifact emission entry.
func (h *ModHostProcess) SetEmitter(f ArtifactEmitter) { h.emit = f }

// bindKey is the state key of a name@version binding.
func bindKey(name, version string) string { return "mods:" + name + "@" + version }

// activeKey is the state key of a module's active version pointer.
func activeKey(name string) string { return "mods:" + name }

// splitOp splits a message head token from its remainder. The remainder is
// trimmed of leading whitespace only — the bytes after the head are
// preserved for the caller (an `exec` op is forwarded verbatim).
func splitOp(data string) (string, string) {
	i := strings.IndexFunc(data, unicode.IsSpace)
	if i < 0 {
		return data, ""
	}
	return data[:i], strings.TrimLeftFunc(data[i:], unicode.IsSpace)
}

// checkModName validates a module name: a single URL path segment (reads
// address it as `/<name>/…`), no whitespace, and never the reserved listing
// name.
func checkModName(name string) error {
	if name == "" {
		return fmt.Errorf("modhost: module name must not be empty")
	}
	if name == "modules" {
		return fmt.Errorf("modhost: module name %q is reserved (the binding listing)", name)
	}
	if len(name) > 64 {
		return fmt.Errorf("modhost: module name too long (%d bytes, max 64)", len(name))
	}
	for i := 0; i < len(name); i++ {
		if !isModNameByte(name[i]) {
			return fmt.Errorf("modhost: module name may only contain [A-Za-z0-9._~-]")
		}
	}
	return nil
}

func isModNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		c == '.' || c == '_' || c == '~' || c == '-'
}

// checkModVersion validates a version token. Versions are opaque strings
// compared byte-for-byte; the grammar only keeps them safe in keys and URLs.
func checkModVersion(v string) error {
	if v == "" {
		return fmt.Errorf("modhost: version must not be empty")
	}
	if len(v) > 64 {
		return fmt.Errorf("modhost: version too long (%d bytes, max 64)", len(v))
	}
	for i := 0; i < len(v); i++ {
		if !isModNameByte(v[i]) && v[i] != '+' {
			return fmt.Errorf("modhost: version may only contain [A-Za-z0-9._~-+]")
		}
	}
	return nil
}

// parseBinding validates a `<name>@<version> <moduleID-hex>` pair — the
// state-free gates shared by ValidateMessage, Declare and Exec, so admission
// can never reject what Exec would accept (or admit what Exec would
// refuse).
func parseBinding(spec, idHex string) (name, version string, id hash.H256, err error) {
	name, version, ok := strings.Cut(spec, "@")
	if !ok || name == "" || version == "" {
		return "", "", hash.H256{}, fmt.Errorf("modhost: load requires <name>@<version> <moduleID-hex>")
	}
	if err := checkModName(name); err != nil {
		return "", "", hash.H256{}, err
	}
	if err := checkModVersion(version); err != nil {
		return "", "", hash.H256{}, err
	}
	raw, err := hex.DecodeString(idHex)
	if err != nil || len(raw) != 32 {
		return "", "", hash.H256{}, fmt.Errorf("modhost: module id must be a 32-byte hex hash")
	}
	copy(id[:], raw)
	if id == (hash.H256{}) {
		return "", "", hash.H256{}, fmt.Errorf("modhost: module id must be a content hash (non-zero)")
	}
	return name, version, id, nil
}

// checkOwner is the state-aware load gate (owner-only binding): only the
// wallet declared at spawn may bind code into the process. A missing owner
// key refuses every load — an ownerless host is read-only.
func checkOwner(msg types.Message, view *state.Working) error {
	raw, ok := view.Lookup("owner")
	if !ok || len(raw) == 0 {
		return fmt.Errorf("modhost: no owner declared (spawn state must set owner)")
	}
	if !strings.EqualFold(string(raw), hex.EncodeToString(msg.From[:])) {
		return fmt.Errorf("modhost: load is owner-only")
	}
	return nil
}

// artifactFor resolves a loaded module name to its artifact bytes through
// the committed state: name → active version → binding → module id →
// resolver. Every error is a pure function of (name, view) plus local
// availability — the same text every node derives, never a substitute.
func (h *ModHostProcess) artifactFor(name string, view *state.Working) ([]byte, error) {
	versionRaw, ok := view.Lookup(activeKey(name))
	if !ok || len(versionRaw) == 0 {
		return nil, fmt.Errorf("modhost: module %q is not loaded", name)
	}
	version := string(versionRaw)
	idRaw, ok := view.Lookup(bindKey(name, version))
	if !ok || len(idRaw) == 0 {
		return nil, fmt.Errorf("modhost: module %q@%s is not bound", name, version)
	}
	raw, err := hex.DecodeString(string(idRaw))
	if err != nil || len(raw) != 32 {
		return nil, fmt.Errorf("modhost: module %q@%s has a malformed binding", name, version)
	}
	var id hash.H256
	copy(id[:], raw)
	if h.resolve == nil {
		return nil, fmt.Errorf("modhost: module resolution is not wired")
	}
	artifact, err := h.resolve(id)
	if err != nil {
		return nil, fmt.Errorf("modhost: module %q@%s unavailable: %w", name, version, err)
	}
	return artifact, nil
}

// checkReserved refuses a delegated diff that writes a host-owned key: the
// bindings and the owner gate live under `mods:`/`owner`, and `load` (the
// owner-only op) is their single writer, so a loaded module can never
// re-point its own process at other bytes.
func checkReserved(k string) error {
	if k == "owner" || strings.HasPrefix(k, "mods:") {
		return fmt.Errorf("modhost: a loaded module may not write reserved key %q", k)
	}
	return nil
}

// Declare implements scp.Declarer: a load writes exactly the binding and the
// active pointer, derived from the message itself — the declared-footprint
// gate then holds at commit (declared == written). An exec leaves its
// footprint to the loaded module: unknown statically here, exactly like any
// wasm process, so undeclared.
func (h *ModHostProcess) Declare(msg types.Message) []string {
	head, arg := splitOp(strings.TrimSpace(string(msg.Data)))
	if head != "load" {
		return nil
	}
	fields := strings.Fields(arg)
	if len(fields) != 2 {
		return nil
	}
	name, version, _, err := parseBinding(fields[0], fields[1])
	if err != nil {
		return nil
	}
	return []string{bindKey(name, version), activeKey(name)}
}

// ValidateMessage implements scp.Validator: the state-free structural gates
// (SDD §9.2 dead-grant prevention), mirroring Exec's own parse byte-for-byte
// in its refusals. The owner gate and artifact availability are
// state-dependent and live in ValidateCompute/Exec.
func (h *ModHostProcess) ValidateMessage(msg types.Message) error {
	data := strings.TrimSpace(string(msg.Data))
	if data == "" {
		return fmt.Errorf("modhost: empty message")
	}
	head, arg := splitOp(data)
	switch head {
	case "load":
		fields := strings.Fields(arg)
		if len(fields) != 2 {
			return fmt.Errorf("modhost: load requires <name>@<version> <moduleID-hex>")
		}
		_, _, _, err := parseBinding(fields[0], fields[1])
		return err
	case "exec":
		name, op := splitOp(arg)
		if name == "" || op == "" {
			return fmt.Errorf("modhost: exec requires <name> <op...>")
		}
		return checkModName(name)
	case "modules":
		return fmt.Errorf("modhost: modules is a read handler (GET /<process>/call/modules)")
	default:
		return fmt.Errorf("modhost: unknown action %q", head)
	}
}

// ValidateCompute implements scp.ComputeValidator: the state-aware admission
// gate, run on the primary mother's mempool admission where the committed
// state (and usually the artifact bytes) are visible. It mirrors Exec's
// state-dependent refusals exactly — the owner gate for load, binding
// existence and artifact availability for exec — so a transaction that can
// never execute here is returned to the sender immediately instead of
// burning a slot. Exec remains the deterministic backstop either way.
func (h *ModHostProcess) ValidateCompute(msg types.Message, view *state.Working) error {
	data := strings.TrimSpace(string(msg.Data))
	head, arg := splitOp(data)
	switch head {
	case "load":
		if err := h.ValidateMessage(msg); err != nil {
			return err
		}
		return checkOwner(msg, view)
	case "exec":
		if err := h.ValidateMessage(msg); err != nil {
			return err
		}
		name, _ := splitOp(arg)
		_, err := h.artifactFor(name, view)
		return err
	}
	return nil // structural admission already ran in validateMessage
}

// Exec implements scp.VM. `load` binds a published artifact (owner-only);
// `exec` delegates to the bound artifact byte-for-byte: the delegated
// message keeps the caller's identity fields (From, FromProcess, ParentTxID,
// nonce, tags) and carries the raw op as its data, so the module observes
// the real sender and the same snapshot — all consensus inputs are
// identical on every node.
func (h *ModHostProcess) Exec(ctx context.Context, msg types.Message, view *state.Working) (
	outputs []byte, diff map[string][]byte, readKeys, writeKeys []string, err error,
) {
	data := strings.TrimSpace(string(msg.Data))
	if data == "" {
		return nil, nil, nil, nil, fmt.Errorf("modhost: empty message")
	}
	head, arg := splitOp(data)
	switch head {
	case "load":
		fields := strings.Fields(arg)
		if len(fields) != 2 {
			return nil, nil, nil, nil, fmt.Errorf("modhost: load requires <name>@<version> <moduleID-hex>")
		}
		name, version, id, err := parseBinding(fields[0], fields[1])
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if err := checkOwner(msg, view); err != nil {
			return nil, nil, nil, nil, err
		}
		idHex := hex.EncodeToString(id[:])
		diff = map[string][]byte{
			bindKey(name, version): []byte(idHex),
			activeKey(name):        []byte(version),
		}
		keys := []string{bindKey(name, version), activeKey(name)}
		return []byte("ok " + name + "@" + version + " " + idHex), diff, nil, keys, nil

	case "exec":
		name, op := splitOp(arg)
		if name == "" || op == "" {
			return nil, nil, nil, nil, fmt.Errorf("modhost: exec requires <name> <op...>")
		}
		if err := checkModName(name); err != nil {
			return nil, nil, nil, nil, err
		}
		if h.exec == nil {
			return nil, nil, nil, nil, fmt.Errorf("modhost: runtime not wired")
		}
		artifact, err := h.artifactFor(name, view)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		delegated := msg
		delegated.Data = []byte(op)
		outputs, diff, readKeys, writeKeys, err = h.exec(ctx, artifact, delegated, view)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		// Host-owned keys are guarded on BOTH sides (reported writes and the
		// actual diff) so neither a misreported footprint nor a stray diff
		// entry can rewrite the bindings or the owner gate.
		for _, k := range writeKeys {
			if err := checkReserved(k); err != nil {
				return nil, nil, nil, nil, err
			}
		}
		for k := range diff {
			if err := checkReserved(k); err != nil {
				return nil, nil, nil, nil, err
			}
		}
		return outputs, diff, readKeys, writeKeys, nil

	case "modules":
		return nil, nil, nil, nil, fmt.Errorf("modhost: modules is a read handler (GET /<process>/call/modules)")

	default:
		return nil, nil, nil, nil, fmt.Errorf("modhost: unknown action %q", head)
	}
}

// EmitMessages implements scp.MessageEmitter: the delegated module's
// emissions are re-derived from the same (message, view) Exec ran against —
// the caller's log then binds exactly what the module emitted, and any child
// replaying the caller reproduces the same set (I-IPC-6). Non-exec messages
// emit nothing.
func (h *ModHostProcess) EmitMessages(ctx context.Context, msg types.Message, view *state.Working) ([]types.OutgoingMessage, error) {
	if h.emit == nil {
		return nil, nil
	}
	head, arg := splitOp(strings.TrimSpace(string(msg.Data)))
	if head != "exec" {
		return nil, nil
	}
	name, op := splitOp(arg)
	if name == "" || op == "" {
		return nil, nil
	}
	artifact, err := h.artifactFor(name, view)
	if err != nil {
		return nil, err
	}
	delegated := msg
	delegated.Data = []byte(op)
	return h.emit(ctx, artifact, delegated, view)
}

// modBinding is one entry of the `modules` listing: the JSON shape of
// GET /<process>/call/modules.
type modBinding struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	ModuleID string `json:"moduleID"`
	Active   bool   `json:"active"`
}

// readModules lists every binding (sorted, deterministic) with its active
// flag. The keys it read are reported so the node can return the usual
// self-consistent {result, root, inputs} triple (I-DR-3).
func (h *ModHostProcess) readModules(view *state.Working) ([]byte, []string, error) {
	list := []modBinding{}
	readKeys := []string{}
	view.Range(func(k string, v []byte) bool {
		if !strings.HasPrefix(k, "mods:") {
			return true
		}
		name, version, ok := strings.Cut(k[len("mods:"):], "@")
		if !ok {
			return true // the active pointer — collected below
		}
		list = append(list, modBinding{
			Name:     name,
			Version:  version,
			ModuleID: string(v),
			Active:   string(view.Value(activeKey(name))) == version,
		})
		readKeys = append(readKeys, k)
		return true
	})
	for _, k := range view.Keys() {
		if strings.HasPrefix(k, "mods:") && !strings.Contains(k[len("mods:"):], "@") {
			readKeys = append(readKeys, k)
		}
	}
	sort.Strings(readKeys)
	sort.Slice(list, func(i, j int) bool {
		if list[i].Name != list[j].Name {
			return list[i].Name < list[j].Name
		}
		return list[i].Version < list[j].Version
	})
	out, err := json.Marshal(list)
	if err != nil {
		return nil, nil, err
	}
	return out, readKeys, nil
}

// ReadForProcess implements scp.ProcessReader (SDD §17.4): `modules` serves
// the binding list; any other handler name is a loaded module, and the rest
// of the URL is the delegated handler call — `GET /<pid>/call/db/get/<key>`
// runs the db artifact's `get` with the standard read dispatch. The diff
// refusal is the artifact reader's (I-DR-1).
func (h *ModHostProcess) ReadForProcess(ctx context.Context, processID, fn string, args []string, view *state.Working) ([]byte, []string, error) {
	if fn == "" {
		return nil, nil, fmt.Errorf("modhost: read requires a module name")
	}
	if fn == "modules" {
		return h.readModules(view)
	}
	if len(args) == 0 || args[0] == "" {
		return nil, nil, fmt.Errorf("modhost: read requires a handler (/<module>/<handler>/<args...>)")
	}
	if h.read == nil {
		return nil, nil, fmt.Errorf("modhost: runtime not wired")
	}
	artifact, err := h.artifactFor(fn, view)
	if err != nil {
		return nil, nil, err
	}
	return h.read(ctx, artifact, processID, args[0], args[1:], view)
}
