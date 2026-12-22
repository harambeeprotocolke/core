package scp

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/types"
)

// ModuleFormatKV is the module format for the native KV process. It mirrors
// hymx's pattern of native Go core processes (token/registry), where the
// runtime is a Go struct rather than a WASM module.
const ModuleFormatKV = types.ModuleFormatKV

// KVProcess is a deterministic native Go process exposing a simple key-value
// store with a counter. It is the vertical-slice stand-in for a WASM module:
// identical state + message always yields identical outputs and diffs.
type KVProcess struct{}

// NewKVProcess returns a KVProcess instance.
func NewKVProcess() *KVProcess { return &KVProcess{} }

// Declare implements scp.Declarer: the KV process can derive its write
// footprint statically from the message, so the mother's key-aware scheduler
// knows which keys a message will touch BEFORE execution (SDD §9.2). The
// derivation mirrors Exec's key logic exactly: `set k=v` writes k, `incr k`
// writes k, `get k` reads only (no write), anything malformed or unknown
// declares nothing (it will be rejected by Exec anyway). The node layer binds
// this declaration into the message id and signature, and commit verifies it
// against the keys actually written.
func (k *KVProcess) Declare(msg types.Message) []string {
	parts := strings.SplitN(string(msg.Data), " ", 2)
	switch parts[0] {
	case "set":
		if len(parts) != 2 {
			return nil
		}
		kv := strings.SplitN(parts[1], "=", 2)
		if len(kv) != 2 {
			return nil
		}
		return []string{kv[0]}
	case "incr":
		if len(parts) != 2 {
			return nil
		}
		return []string{parts[1]}
	default:
		// `get` reads only (no write footprint); `send`/`call` emit messages
		// (no state write, SDD §17); unknown actions declare nothing and are
		// rejected by Exec anyway.
		return nil
	}
}

// ValidateMessage implements scp.Validator: the KV process can statically
// reject a message whose data could NEVER execute — malformed independent of
// any state. This is the dead-grant prevention of slot-first ordering (SDD
// §9.2): the mempool gate runs it BEFORE a message can hold a slot, so a
// granted slot can never be burned by a message that fails in Exec. The
// checks mirror Exec's format rules exactly (never reject what Exec would
// accept; state-dependent rejections like `incr` on a non-numeric key stay in
// Exec, where the state is visible).
func (k *KVProcess) ValidateMessage(msg types.Message) error {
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
	case "send", "call":
		// Inter-process emission (SDD §17): `send <target> <action> <data>`
		// is async, `call <target> <action> <data>` is a synchronous call.
		// Needs a target and an action; the data may be empty.
		if len(parts) != 2 {
			return fmt.Errorf("kv: %s requires a target", parts[0])
		}
		rest := strings.SplitN(parts[1], " ", 3)
		if len(rest) < 2 || rest[0] == "" || rest[1] == "" {
			return fmt.Errorf("kv: %s requires <target> <action>", parts[0])
		}
		return nil
	case "caller":
		// `caller` reads the authenticated sender (SDD §17.5 I-IPC-8/9): the
		// caller's process ID for inter-process messages, the address hash
		// otherwise. Read-only — no state write.
		return nil
	case "setfeepolicy":
		// Owner-level fee policy command: intercepted by the SCP engine before
		// VM execution. Whitelisted here so ValidateMessage does not reject it
		// as a dead grant.
		return nil
	case "topup":
		// Owner-level balance top-up: intercepted by the SCP engine. Whitelisted.
		return nil
	case "setowner":
		// Owner-level ownership transfer/renunciation: intercepted by the SCP
		// engine (handleSetOwner). Whitelisted — genesis renounces every core
		// process, so this must pass admission on every module.
		if len(parts) != 2 || parts[1] == "" {
			return fmt.Errorf("kv: setowner requires <new-owner|nil>")
		}
		return nil
	case "delete":
		// Owner-level process deletion: intercepted by the SCP engine.
		return nil
	case "Debit-Notice", "Credit-Notice":
		// Token-transfer notices (SDD §17): the token emits them to the
		// sender's and recipient's WALLET ADDRESSES; the node routes an
		// address owned by this process to this Exec, which reacts to the
		// movement. Shape mirrors the emission payload exactly:
		// `<kind> <quantity>`. Static check so a malformed notice never
		// holds a slot (dead-grant prevention).
		if len(parts) != 2 || parts[1] == "" {
			return fmt.Errorf("kv: %s requires <quantity>", parts[0])
		}
		if qty, ok := new(big.Int).SetString(parts[1], 10); !ok || qty.Sign() < 0 {
			return fmt.Errorf("kv: %s quantity must be a non-negative integer", parts[0])
		}
		return nil
	default:
		return fmt.Errorf("kv: unknown action %q", parts[0])
	}
}

// Exec implements VM. Supported actions:
//
//	set <key>=<value>   — write a key (may create or overwrite)
//	get <key>           — read a key
//	incr <key>          — increment a numeric key (starts at 0)
//
// The state snapshot passed in must not be mutated; a copy is made internally.
func (k *KVProcess) Exec(_ context.Context, msg types.Message, view *state.Working) (
	outputs []byte, diff map[string][]byte, readKeys, writeKeys []string, err error,
) {
	// SplitN(s, " ", 2) always yields at least one element; an empty message
	// produces [""] and falls through to the default case below.
	parts := strings.SplitN(string(msg.Data), " ", 2)
	action := parts[0]
	switch action {
	case "set":
		if len(parts) != 2 {
			return nil, nil, nil, nil, fmt.Errorf("kv: set requires key=value")
		}
		kv := strings.SplitN(parts[1], "=", 2)
		if len(kv) != 2 {
			return nil, nil, nil, nil, fmt.Errorf("kv: set requires key=value")
		}
		key, value := kv[0], kv[1]
		writeKeys = []string{key}
		diff = map[string][]byte{key: []byte(value)}
		return []byte("ok"), diff, nil, writeKeys, nil

	case "get":
		if len(parts) != 2 {
			return nil, nil, nil, nil, fmt.Errorf("kv: get requires a key")
		}
		key := parts[1]
		readKeys = []string{key}
		val, exists := view.Lookup(key)
		if !exists {
			return []byte("<nil>"), nil, readKeys, nil, nil
		}
		return val, nil, readKeys, nil, nil

	case "incr":
		if len(parts) != 2 {
			return nil, nil, nil, nil, fmt.Errorf("kv: incr requires a key")
		}
		key := parts[1]
		cur := int64(0)
		if raw, exists := view.Lookup(key); exists {
			parsed, perr := strconv.ParseInt(string(raw), 10, 64)
			if perr != nil {
				return nil, nil, nil, nil, fmt.Errorf("kv: incr on non-numeric key %q", key)
			}
			cur = parsed
		}
		readKeys = []string{key}
		writeKeys = []string{key}
		next := strconv.FormatInt(cur+1, 10)
		diff = map[string][]byte{key: []byte(next)}
		return []byte(next), diff, readKeys, writeKeys, nil

	case "send", "call":
		// Inter-process emission (SDD §17): `send <target> <action> <data>`
		// emits an async message; `call <target> <action> <data>` a sync one.
		// Emitting writes no local state — the emission is recorded in the
		// log body (Messages), not in the KV store.
		if len(parts) != 2 {
			return nil, nil, nil, nil, fmt.Errorf("kv: %s requires a target", action)
		}
		rest := strings.SplitN(parts[1], " ", 3)
		if len(rest) < 2 || rest[0] == "" || rest[1] == "" {
			return nil, nil, nil, nil, fmt.Errorf("kv: %s requires <target> <action>", action)
		}
		return []byte(action + " " + rest[0]), nil, nil, nil, nil

	case "caller":
		// `caller` returns the authenticated sender (SDD §17.5 I-IPC-8): the
		// caller's process ID for inter-process messages (FromProcess), or
		// the hex address hash for user messages. Read-only.
		if msg.FromProcess != "" {
			return []byte(msg.FromProcess), nil, nil, nil, nil
		}
		return []byte(fmt.Sprintf("%x", msg.From)), nil, nil, nil, nil

	case "Debit-Notice", "Credit-Notice":
		// Token-transfer notices (SDD §17): the balances already moved in
		// the token's own state — this records that THIS process observed
		// the movement, accumulating the noticed quantity under
		// `notice:<kind>` so a consumer (indexer, orchestrator, test) can
		// read what has been noticed. Delivery is exactly-once (I-IPC-4),
		// so the accumulation never double-counts. The parse mirrors
		// ValidateMessage — both gates reject the same malformed quantity.
		// WHO may send a notice (currently any token process; hardened to
		// the genesis HB token once the vault lands) gates here with the
		// reaction, per the SDD.
		if len(parts) != 2 {
			return nil, nil, nil, nil, fmt.Errorf("kv: %s requires <quantity>", action)
		}
		amt, ok := new(big.Int).SetString(parts[1], 10)
		if !ok || amt.Sign() < 0 {
			return nil, nil, nil, nil, fmt.Errorf("kv: %s quantity must be a non-negative integer", action)
		}
		key := "notice:" + action
		cur := big.NewInt(0)
		if raw, exists := view.Lookup(key); exists {
			prev, valid := new(big.Int).SetString(string(raw), 10)
			if !valid {
				return nil, nil, nil, nil, fmt.Errorf("kv: %s on non-numeric key %q", action, key)
			}
			cur = prev
		}
		readKeys = []string{key}
		writeKeys = []string{key}
		next := new(big.Int).Add(cur, amt)
		diff = map[string][]byte{key: []byte(next.String())}
		return []byte(next.String()), diff, readKeys, writeKeys, nil

	default:
		return nil, nil, nil, nil, fmt.Errorf("kv: unknown action %q", action)
	}
}

// Read implements scp.Reader (SDD §17.4 Tier-2 computed reads): read-only
// handler functions served over the URL pipeline (`/call/<fn>/<arg>*`,
// `/compute/<fn>`). Read NEVER mutates state — it runs against the caller's
// committed snapshot (I-DR-1). Handlers:
//
//	get <key>        — the raw value of a key (error when absent)
//	balanceOf <key>  — the numeric value, 0 when absent (balance semantics)
//	count            — the number of keys
//	keys             — the sorted key list (JSON array)
//
// The reported readKeys are exactly the state inputs the output depends on,
// so the node can return a self-consistent {result, root, inputs proof}
// triple (I-DR-3).
func (k *KVProcess) Read(_ context.Context, fn string, args []string, view *state.Working) (outputs []byte, readKeys []string, err error) {
	switch fn {
	case "get":
		if len(args) != 1 {
			return nil, nil, fmt.Errorf("kv: get requires one argument")
		}
		key := args[0]
		v, ok := view.Lookup(key)
		if !ok {
			return nil, nil, fmt.Errorf("kv: key %q not found", key)
		}
		return append([]byte(nil), v...), []string{key}, nil

	case "balanceOf":
		if len(args) != 1 {
			return nil, nil, fmt.Errorf("kv: balanceOf requires one argument")
		}
		key := args[0]
		if v, ok := view.Lookup(key); ok {
			return append([]byte(nil), v...), []string{key}, nil
		}
		// Balance semantics: a never-funded account has balance zero, which
		// reads nothing (no input to prove).
		return []byte("0"), nil, nil

	case "count":
		// The count depends on the whole key set, so every key is an input.
		keys := view.Keys()
		return []byte(strconv.Itoa(len(keys))), keys, nil

	case "keys":
		keys := view.Keys()
		out, err := json.Marshal(keys)
		if err != nil {
			return nil, nil, err
		}
		return out, keys, nil

	default:
		return nil, nil, fmt.Errorf("kv: unknown read handler %q", fn)
	}
}

// EmitMessages implements scp.MessageEmitter (SDD §17): the KV process
// reports the outgoing inter-process messages its Exec would emit — `send`
// emits an async message, `call` a synchronous one. It derives the emission
// from the SAME message data Exec parsed, so Exec and EmitMessages always
// agree (both are pure functions of the message), and the emitted set is a
// chain fact bound into the log body (I-IPC-6 tree replay).
func (k *KVProcess) EmitMessages(_ context.Context, msg types.Message, _ *state.Working) ([]types.OutgoingMessage, error) {
	parts := strings.SplitN(string(msg.Data), " ", 2)
	if len(parts) != 2 {
		return nil, nil
	}
	action := parts[0]
	if action != "send" && action != "call" {
		return nil, nil
	}
	rest := strings.SplitN(parts[1], " ", 3)
	if len(rest) < 2 || rest[0] == "" || rest[1] == "" {
		return nil, nil
	}
	var data []byte
	if len(rest) == 3 {
		data = []byte(rest[2])
	}
	return []types.OutgoingMessage{{
		Target: rest[0],
		Action: rest[1],
		Data:   data,
		Sync:   action == "call",
	}}, nil
}
