package scp

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/types"
)

// ModuleFormatAdd is the native "add" compute process: a minimal arithmetic
// module whose whole purpose is to be VERIFIED. Every `add a b` message is a
// mother-executed, child-attested computation — the canonical live demo of
// the mother/child verification flow (SDD v3.0 §6.5): the mother executes,
// ring-selected children re-execute against the same snapshot without
// trusting her trace, and their identities are sealed into the signed log.
const ModuleFormatAdd = types.ModuleFormatAdd

// AddProcess is the deterministic native Go "add" process.
type AddProcess struct{}

// NewAddProcess returns an AddProcess instance.
func NewAddProcess() *AddProcess { return &AddProcess{} }

// Declare implements scp.Declarer: `add a b` overwrites the "last" key;
// anything malformed declares nothing (Exec rejects it anyway).
func (a *AddProcess) Declare(msg types.Message) []string {
	parts := strings.Fields(string(msg.Data))
	if len(parts) == 3 && parts[0] == "add" {
		return []string{"last"}
	}
	return nil
}

// ValidateMessage implements scp.Validator: statically reject malformed adds.
func (a *AddProcess) ValidateMessage(msg types.Message) error {
	parts := strings.Fields(string(msg.Data))
	if len(parts) != 3 || parts[0] != "add" {
		return fmt.Errorf("add: message must be `add <a> <b>`")
	}
	for _, s := range parts[1:] {
		if _, err := strconv.ParseInt(s, 10, 64); err != nil {
			return fmt.Errorf("add: %q is not an integer", s)
		}
	}
	return nil
}

// Exec computes a+b. The result is BOTH the output (what a child's
// re-execution must reproduce byte-for-byte) and the "last" state key (the
// replicated fact). Deterministic: no clocks, no randomness, no map order.
func (a *AddProcess) Exec(_ context.Context, msg types.Message, view *state.Working) (
	outputs []byte, diff map[string][]byte, readKeys, writeKeys []string, err error,
) {
	parts := strings.Fields(string(msg.Data))
	if len(parts) != 3 || parts[0] != "add" {
		return nil, nil, nil, nil, fmt.Errorf("add: message must be `add <a> <b>`")
	}
	x, err1 := strconv.ParseInt(parts[1], 10, 64)
	y, err2 := strconv.ParseInt(parts[2], 10, 64)
	if err1 != nil || err2 != nil {
		return nil, nil, nil, nil, fmt.Errorf("add: operands must be integers")
	}
	_ = view // "last" is overwritten; nothing read
	sum := x + y
	out := []byte(strconv.FormatInt(sum, 10))
	return out, map[string][]byte{"last": append([]byte(nil), out...)}, nil, []string{"last"}, nil
}

// Read serves `sum a b` (pure compute, no state) and `last` (stored result).
func (a *AddProcess) Read(_ context.Context, fn string, args []string, view *state.Working) (outputs []byte, readKeys []string, err error) {
	switch fn {
	case "last":
		if v, ok := view.Lookup("last"); ok {
			return append([]byte(nil), v...), nil, nil
		}
		return []byte("0"), nil, nil
	case "sum":
		if len(args) != 2 {
			return nil, nil, fmt.Errorf("add: sum requires two arguments")
		}
		x, err1 := strconv.ParseInt(args[0], 10, 64)
		y, err2 := strconv.ParseInt(args[1], 10, 64)
		if err1 != nil || err2 != nil {
			return nil, nil, fmt.Errorf("add: sum operands must be integers")
		}
		return []byte(strconv.FormatInt(x+y, 10)), nil, nil
	}
	return nil, nil, fmt.Errorf("add: unknown read %q", fn)
}
