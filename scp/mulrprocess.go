package scp

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/types"
)

// ModuleFormatMulr is the native "mulr" (multiply-result-key) compute
// process: like mul, but each result is written to its OWN state key
// `r:<a>x<b>` instead of overwriting a shared `last`. Distinct transactions
// therefore touch DISTINCT keys — the property batch-by-state-key sharding
// needs to spread a workload across mothers (the single-`last` shape routes
// everything to one shard).
const ModuleFormatMulr = "harambee.core.mulr.0.0.0"

// MulrProcess is the deterministic native Go "mulr" process.
type MulrProcess struct{}

// NewMulrProcess returns a MulrProcess instance.
func NewMulrProcess() *MulrProcess { return &MulrProcess{} }

// mulrKey derives the per-pair result key.
func mulrKey(a, b int64) string { return fmt.Sprintf("r:%dx%d", a, b) }

// Declare implements scp.Declarer: `mulr a b` overwrites exactly its own
// `r:<a>x<b>` key; anything malformed declares nothing.
func (m *MulrProcess) Declare(msg types.Message) []string {
	parts := strings.Fields(string(msg.Data))
	if len(parts) == 3 && parts[0] == "mulr" {
		if a, err1 := strconv.ParseInt(parts[1], 10, 64); err1 == nil {
			if b, err2 := strconv.ParseInt(parts[2], 10, 64); err2 == nil {
				return []string{mulrKey(a, b)}
			}
		}
	}
	return nil
}

// ValidateMessage implements scp.Validator: statically reject malformed
// mulrs. `topup <amount>` is statically valid (engine management command).
func (m *MulrProcess) ValidateMessage(msg types.Message) error {
	parts := strings.Fields(string(msg.Data))
	if len(parts) == 2 && parts[0] == "topup" {
		if _, err := strconv.ParseUint(parts[1], 10, 64); err != nil {
			return fmt.Errorf("mulr: topup amount must be a positive integer")
		}
		return nil
	}
	if len(parts) != 3 || parts[0] != "mulr" {
		return fmt.Errorf("mulr: message must be `mulr <a> <b>`")
	}
	for _, s := range parts[1:] {
		if _, err := strconv.ParseInt(s, 10, 64); err != nil {
			return fmt.Errorf("mulr: %q is not an integer", s)
		}
	}
	return nil
}

// Exec computes a*b into the pair's own key. Deterministic: no clocks, no
// randomness, no map order. Two identical `mulr a b` messages are the same
// write — idempotent per pair, disjoint across pairs.
func (m *MulrProcess) Exec(_ context.Context, msg types.Message, view *state.Working) (
	outputs []byte, diff map[string][]byte, readKeys, writeKeys []string, err error,
) {
	parts := strings.Fields(string(msg.Data))
	if len(parts) != 3 || parts[0] != "mulr" {
		return nil, nil, nil, nil, fmt.Errorf("mulr: message must be `mulr <a> <b>`")
	}
	a, err1 := strconv.ParseInt(parts[1], 10, 64)
	b, err2 := strconv.ParseInt(parts[2], 10, 64)
	if err1 != nil || err2 != nil {
		return nil, nil, nil, nil, fmt.Errorf("mulr: operands must be integers")
	}
	_ = view // own key only; nothing read
	key := mulrKey(a, b)
	prod := a * b
	out := []byte(strconv.FormatInt(prod, 10))
	return out, map[string][]byte{key: append([]byte(nil), out...)}, nil, []string{key}, nil
}

// Read serves `result a b` (the pair's stored product) and `last`-style
// `any a b` aliases for tooling.
func (m *MulrProcess) Read(_ context.Context, fn string, args []string, view *state.Working) (outputs []byte, readKeys []string, err error) {
	switch fn {
	case "result":
		if len(args) != 2 {
			return nil, nil, fmt.Errorf("mulr: result requires two arguments")
		}
		a, err1 := strconv.ParseInt(args[0], 10, 64)
		b, err2 := strconv.ParseInt(args[1], 10, 64)
		if err1 != nil || err2 != nil {
			return nil, nil, fmt.Errorf("mulr: result operands must be integers")
		}
		if v, ok := view.Lookup(mulrKey(a, b)); ok {
			return append([]byte(nil), v...), nil, nil
		}
		return []byte("0"), nil, nil
	}
	return nil, nil, fmt.Errorf("mulr: unknown read %q", fn)
}
