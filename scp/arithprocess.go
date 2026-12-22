package scp

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/types"
)

// The arithmetic process family: mul, sub, div — siblings of AddProcess.
// Each is a deterministic native Go module whose whole purpose is to be
// VERIFIED: every message is a mother-executed, child-attested computation
// (SDD v3.0 §6.5). Three separate processes with three separate mother sets
// exercise per-process sync and convergence independently.
const (
	ModuleFormatMul = "harambee.core.mul.0.0.0"
	ModuleFormatSub = "harambee.core.sub.0.0.0"
	ModuleFormatDiv = "harambee.core.div.0.0.0"
)

// ── MulProcess: `mul a b` → a*b ──────────────────────────────────────────

// MulProcess is the deterministic native Go "mul" process.
type MulProcess struct{}

// NewMulProcess returns a MulProcess instance.
func NewMulProcess() *MulProcess { return &MulProcess{} }

// Declare implements scp.Declarer: `mul a b` overwrites the "last" key.
func (m *MulProcess) Declare(msg types.Message) []string {
	parts := strings.Fields(string(msg.Data))
	if len(parts) == 3 && parts[0] == "mul" {
		return []string{"last"}
	}
	return nil
}

// ValidateMessage implements scp.Validator: statically reject malformed muls.
// The engine-level `topup <amount>` management command is statically valid
// too (the KV process accepts it the same way — management commands are
// handled by the engine before the module Exec runs).
func (m *MulProcess) ValidateMessage(msg types.Message) error {
	parts := strings.Fields(string(msg.Data))
	if len(parts) == 2 && parts[0] == "topup" {
		if _, err := strconv.ParseUint(parts[1], 10, 64); err != nil {
			return fmt.Errorf("mul: topup amount must be a positive integer")
		}
		return nil
	}
	if len(parts) != 3 || parts[0] != "mul" {
		return fmt.Errorf("mul: message must be `mul <a> <b>`")
	}
	for _, s := range parts[1:] {
		if _, err := strconv.ParseInt(s, 10, 64); err != nil {
			return fmt.Errorf("mul: %q is not an integer", s)
		}
	}
	return nil
}

// Exec computes a*b. Deterministic: no clocks, no randomness, no map order.
func (m *MulProcess) Exec(_ context.Context, msg types.Message, view *state.Working) (
	outputs []byte, diff map[string][]byte, readKeys, writeKeys []string, err error,
) {
	parts := strings.Fields(string(msg.Data))
	if len(parts) != 3 || parts[0] != "mul" {
		return nil, nil, nil, nil, fmt.Errorf("mul: message must be `mul <a> <b>`")
	}
	x, err1 := strconv.ParseInt(parts[1], 10, 64)
	y, err2 := strconv.ParseInt(parts[2], 10, 64)
	if err1 != nil || err2 != nil {
		return nil, nil, nil, nil, fmt.Errorf("mul: operands must be integers")
	}
	_ = view // "last" is overwritten; nothing read
	prod := x * y
	out := []byte(strconv.FormatInt(prod, 10))
	return out, map[string][]byte{"last": append([]byte(nil), out...)}, nil, []string{"last"}, nil
}

// Read serves `last` (stored result) and `product a b` (pure compute).
func (m *MulProcess) Read(_ context.Context, fn string, args []string, view *state.Working) (outputs []byte, readKeys []string, err error) {
	switch fn {
	case "last":
		if v, ok := view.Lookup("last"); ok {
			return append([]byte(nil), v...), nil, nil
		}
		return []byte("0"), nil, nil
	case "product":
		if len(args) != 2 {
			return nil, nil, fmt.Errorf("mul: product requires two arguments")
		}
		x, err1 := strconv.ParseInt(args[0], 10, 64)
		y, err2 := strconv.ParseInt(args[1], 10, 64)
		if err1 != nil || err2 != nil {
			return nil, nil, fmt.Errorf("mul: product operands must be integers")
		}
		return []byte(strconv.FormatInt(x*y, 10)), nil, nil
	}
	return nil, nil, fmt.Errorf("mul: unknown read %q", fn)
}

// ── SubProcess: `sub a b` → a-b ──────────────────────────────────────────

// SubProcess is the deterministic native Go "sub" process.
type SubProcess struct{}

// NewSubProcess returns a SubProcess instance.
func NewSubProcess() *SubProcess { return &SubProcess{} }

// Declare implements scp.Declarer: `sub a b` overwrites the "last" key.
func (s *SubProcess) Declare(msg types.Message) []string {
	parts := strings.Fields(string(msg.Data))
	if len(parts) == 3 && parts[0] == "sub" {
		return []string{"last"}
	}
	return nil
}

// ValidateMessage implements scp.Validator: statically reject malformed subs.
// `topup <amount>` is statically valid (engine-level management command).
func (s *SubProcess) ValidateMessage(msg types.Message) error {
	parts := strings.Fields(string(msg.Data))
	if len(parts) == 2 && parts[0] == "topup" {
		if _, err := strconv.ParseUint(parts[1], 10, 64); err != nil {
			return fmt.Errorf("sub: topup amount must be a positive integer")
		}
		return nil
	}
	if len(parts) != 3 || parts[0] != "sub" {
		return fmt.Errorf("sub: message must be `sub <a> <b>`")
	}
	for _, s := range parts[1:] {
		if _, err := strconv.ParseInt(s, 10, 64); err != nil {
			return fmt.Errorf("sub: %q is not an integer", s)
		}
	}
	return nil
}

// Exec computes a-b. Deterministic.
func (s *SubProcess) Exec(_ context.Context, msg types.Message, view *state.Working) (
	outputs []byte, diff map[string][]byte, readKeys, writeKeys []string, err error,
) {
	parts := strings.Fields(string(msg.Data))
	if len(parts) != 3 || parts[0] != "sub" {
		return nil, nil, nil, nil, fmt.Errorf("sub: message must be `sub <a> <b>`")
	}
	x, err1 := strconv.ParseInt(parts[1], 10, 64)
	y, err2 := strconv.ParseInt(parts[2], 10, 64)
	if err1 != nil || err2 != nil {
		return nil, nil, nil, nil, fmt.Errorf("sub: operands must be integers")
	}
	_ = view // "last" is overwritten; nothing read
	diffv := x - y
	out := []byte(strconv.FormatInt(diffv, 10))
	return out, map[string][]byte{"last": append([]byte(nil), out...)}, nil, []string{"last"}, nil
}

// Read serves `last` (stored result) and `difference a b` (pure compute).
func (s *SubProcess) Read(_ context.Context, fn string, args []string, view *state.Working) (outputs []byte, readKeys []string, err error) {
	switch fn {
	case "last":
		if v, ok := view.Lookup("last"); ok {
			return append([]byte(nil), v...), nil, nil
		}
		return []byte("0"), nil, nil
	case "difference":
		if len(args) != 2 {
			return nil, nil, fmt.Errorf("sub: difference requires two arguments")
		}
		x, err1 := strconv.ParseInt(args[0], 10, 64)
		y, err2 := strconv.ParseInt(args[1], 10, 64)
		if err1 != nil || err2 != nil {
			return nil, nil, fmt.Errorf("sub: difference operands must be integers")
		}
		return []byte(strconv.FormatInt(x-y, 10)), nil, nil
	}
	return nil, nil, fmt.Errorf("sub: unknown read %q", fn)
}

// ── DivProcess: `div a b` → a/b (integer, b=0 is a FAILED log) ───────────

// DivProcess is the deterministic native Go "div" process. Division by zero
// is the SDD §11 deterministic-failure path: the log commits FAILED (fee
// burned, slot advanced, no state change) — never a mesh-wide divergence.
type DivProcess struct{}

// NewDivProcess returns a DivProcess instance.
func NewDivProcess() *DivProcess { return &DivProcess{} }

// Declare implements scp.Declarer: `div a b` overwrites the "last" key.
func (d *DivProcess) Declare(msg types.Message) []string {
	parts := strings.Fields(string(msg.Data))
	if len(parts) == 3 && parts[0] == "div" {
		return []string{"last"}
	}
	return nil
}

// ValidateMessage implements scp.Validator: statically reject malformed divs.
// `topup <amount>` is statically valid (engine-level management command).
func (d *DivProcess) ValidateMessage(msg types.Message) error {
	parts := strings.Fields(string(msg.Data))
	if len(parts) == 2 && parts[0] == "topup" {
		if _, err := strconv.ParseUint(parts[1], 10, 64); err != nil {
			return fmt.Errorf("div: topup amount must be a positive integer")
		}
		return nil
	}
	if len(parts) != 3 || parts[0] != "div" {
		return fmt.Errorf("div: message must be `div <a> <b>`")
	}
	for _, s := range parts[1:] {
		if _, err := strconv.ParseInt(s, 10, 64); err != nil {
			return fmt.Errorf("div: %q is not an integer", s)
		}
	}
	return nil
}

// Exec computes a/b (integer division). b=0 returns a deterministic ERROR —
// the caller turns it into a FAILED log (SDD §11): slot advances, fee burns,
// nothing changes, and every verifier reproduces the identical failure.
func (d *DivProcess) Exec(_ context.Context, msg types.Message, view *state.Working) (
	outputs []byte, diff map[string][]byte, readKeys, writeKeys []string, err error,
) {
	parts := strings.Fields(string(msg.Data))
	if len(parts) != 3 || parts[0] != "div" {
		return nil, nil, nil, nil, fmt.Errorf("div: message must be `div <a> <b>`")
	}
	x, err1 := strconv.ParseInt(parts[1], 10, 64)
	y, err2 := strconv.ParseInt(parts[2], 10, 64)
	if err1 != nil || err2 != nil {
		return nil, nil, nil, nil, fmt.Errorf("div: operands must be integers")
	}
	_ = view // "last" is overwritten; nothing read
	if y == 0 {
		return nil, nil, nil, nil, fmt.Errorf("div: division by zero")
	}
	// Overflow guard: MinInt / -1 overflows int64.
	if x == math.MinInt64 && y == -1 {
		return nil, nil, nil, nil, fmt.Errorf("div: overflow")
	}
	q := x / y
	out := []byte(strconv.FormatInt(q, 10))
	return out, map[string][]byte{"last": append([]byte(nil), out...)}, nil, []string{"last"}, nil
}

// Read serves `last` (stored result) and `quotient a b` (pure compute).
func (d *DivProcess) Read(_ context.Context, fn string, args []string, view *state.Working) (outputs []byte, readKeys []string, err error) {
	switch fn {
	case "last":
		if v, ok := view.Lookup("last"); ok {
			return append([]byte(nil), v...), nil, nil
		}
		return []byte("0"), nil, nil
	case "quotient":
		if len(args) != 2 {
			return nil, nil, fmt.Errorf("div: quotient requires two arguments")
		}
		x, err1 := strconv.ParseInt(args[0], 10, 64)
		y, err2 := strconv.ParseInt(args[1], 10, 64)
		if err1 != nil || err2 != nil {
			return nil, nil, fmt.Errorf("div: quotient operands must be integers")
		}
		if y == 0 {
			return nil, nil, fmt.Errorf("div: division by zero")
		}
		if x == math.MinInt64 && y == -1 {
			return nil, nil, fmt.Errorf("div: overflow")
		}
		return []byte(strconv.FormatInt(x/y, 10)), nil, nil
	}
	return nil, nil, fmt.Errorf("div: unknown read %q", fn)
}
