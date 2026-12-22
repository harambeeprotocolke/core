package econ

import (
	"encoding/json"
	"errors"
	"fmt"
)

// Per-process read pricing (plan 3.2.4, decision D3a).
//
// An owner may buy a higher price or a larger burst for THEIR process, but only
// inside protocol caps. The caps are the whole point: without them, an owner
// could set a price high enough to price every reader out of their own data, or
// a burst large enough to turn a paid process into a free amplifier. A record
// that violates a cap is REJECTED, never silently clamped — clamping would make
// the on-chain record a lie about what the operator signed.
//
// The record is stored as process state under ReadPriceOverrideKey, so it is
// replicated, owner-signed and readable by any edge without a new consensus
// primitive: it is a config value, not a transaction type.

// ReadPriceOverrideKey is the process state key holding the override bundle.
const ReadPriceOverrideKey = "read:price"

const (
	// ReadPriceMaxMultiple is the most an owner may charge above the
	// cost-recovery default: 10×. Beyond that, pricing becomes exclusion.
	ReadPriceMaxMultiple = 10
	// ReadBurstMaxMultiple is the most an owner may raise a burst: 4×.
	ReadBurstMaxMultiple = 4
)

// ErrBadOverride is a record the protocol refuses to apply.
var ErrBadOverride = errors.New("econ: invalid read price override")

// ReadPriceOverride is one class's owner-set price and burst.
type ReadPriceOverride struct {
	Class ReadClass `json:"class"`
	// Fee is the per-read price in mHB. Zero means "keep the default".
	Fee uint64 `json:"feeMHB"`
	// Burst is the caller-side bucket capacity multiplier (1..4). Zero means
	// "keep the default".
	Burst uint64 `json:"burst"`
}

// ReadPriceOverrides is what the state key holds: a versioned bundle, so a
// change is visible and an old record cannot be reinterpreted.
type ReadPriceOverrides struct {
	Version uint32              `json:"version"`
	Entries []ReadPriceOverride `json:"entries"`
}

// Effective resolves one class against the caps. Fee is bounded below by the
// cost-recovery default (an owner may not undercut cost into a subsidy they
// cannot sustain) and above by ReadPriceMaxMultiple × default. Burst is bounded
// by ReadBurstMaxMultiple.
func (o ReadPriceOverride) Effective(base ReadPrice) (ReadPrice, error) {
	switch o.Class {
	case ReadStateHit, ReadStateMiss, ReadComputed, ReadPinned:
	default:
		return base, fmt.Errorf("%w: unknown class %q", ErrBadOverride, o.Class)
	}
	if o.Fee == 0 && o.Burst == 0 {
		return base, nil
	}
	out := base
	if o.Fee != 0 {
		def := base.PerClass(o.Class)
		if def == 0 {
			return base, fmt.Errorf("%w: class %q cannot be priced (free by construction)", ErrBadOverride, o.Class)
		}
		if o.Fee < def {
			return base, fmt.Errorf("%w: fee %d below the cost-recovery floor %d", ErrBadOverride, o.Fee, def)
		}
		if o.Fee > def*ReadPriceMaxMultiple {
			return base, fmt.Errorf("%w: fee %d above the %d× cap (%d)", ErrBadOverride, o.Fee, ReadPriceMaxMultiple, def*ReadPriceMaxMultiple)
		}
		switch o.Class {
		case ReadStateMiss:
			out.Miss = o.Fee
		case ReadComputed:
			out.Computed = o.Fee
		case ReadPinned:
			out.Pinned = o.Fee
		}
	}
	if o.Burst > ReadBurstMaxMultiple {
		return base, fmt.Errorf("%w: burst %d above the %d× cap", ErrBadOverride, o.Burst, ReadBurstMaxMultiple)
	}
	// The burst is applied by the caller; the price table records the fact so
	// every node computes the same thing from the same record.
	out.Burst = o.Burst
	if out.Burst == 0 {
		out.Burst = 1
	}
	// A price change is a new version: readers can tell which table priced a
	// receipt, and an old receipt is never re-read under new rules.
	out.Version = base.Version + 1
	return out, nil
}

// ApplyOverrides folds a bundle onto the default table. Validation is strict:
// any bad entry rejects the whole bundle, so an owner cannot half-apply a
// change and leave readers on an inconsistent table.
func ApplyOverrides(base ReadPrice, bundle ReadPriceOverrides) (ReadPrice, error) {
	if bundle.Version == 0 {
		return base, fmt.Errorf("%w: version must be non-zero", ErrBadOverride)
	}
	out := base
	for _, e := range bundle.Entries {
		next, err := e.Effective(out)
		if err != nil {
			return base, err
		}
		out = next
	}
	return out, nil
}

// ReadPriceFor decodes the override bundle stored for a process and applies it.
// get returns the raw state value; a missing key means "defaults", which is the
// normal case and never an error.
func ReadPriceFor(base ReadPrice, get func(key string) ([]byte, bool)) (ReadPrice, error) {
	raw, ok := get(ReadPriceOverrideKey)
	if !ok || len(raw) == 0 {
		return base, nil
	}
	var bundle ReadPriceOverrides
	if err := json.Unmarshal(raw, &bundle); err != nil {
		// A corrupt record must not silently price reads at zero; keep the
		// defaults and report the problem to the caller.
		return base, fmt.Errorf("%w: decode: %v", ErrBadOverride, err)
	}
	return ApplyOverrides(base, bundle)
}
