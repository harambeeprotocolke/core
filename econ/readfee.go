package econ

import (
	"fmt"

	"github.com/harambeeprotocolke/core/types"
)

// Read pricing (plan Phase 3, decision C1: COST RECOVERY, not revenue).
//
// Reads are the cheapest thing the node does, so the price is anchored to what
// they cost rather than to what a caller might pay:
//
//   - StateHit is free. It is an in-memory lookup; charging for it would tax
//     the very behaviour the cache exists to produce. It still consumes a
//     rate-limit token, so "free" is not "unmetered".
//   - StateMiss recovers one SMT proof plus the response bytes — measured at
//     ~1/1000 of DefaultBaseFee (benchmark-read.md §9-10).
//   - Computed recovers a dry-run execution: the most expensive read by far.
//   - Pinned is a read a caller demands be served at a specific slot (a
//     checkpoint-boundary read); it costs a second lookup, so 2x a miss.
//
// Prices are in mHB (the smallest unit) and versioned: a node may only bill a
// body that states the version it priced it with, so a later price change
// cannot silently reinterpret an old receipt.

// ReadClass is what a read actually did — the unit pricing is defined over.
type ReadClass uint8

const (
	// ReadStateHit: served from the node's cache, no execution, no store.
	ReadStateHit ReadClass = iota
	// ReadStateMiss: a proven lookup against committed state.
	ReadStateMiss
	// ReadComputed: a read-only process execution (dry-run) plus its proofs.
	ReadComputed
	// ReadPinned: served at a caller-named slot instead of the current one.
	ReadPinned
)

func (c ReadClass) String() string {
	switch c {
	case ReadStateHit:
		return "state-hit"
	case ReadStateMiss:
		return "state-miss"
	case ReadComputed:
		return "computed"
	case ReadPinned:
		return "pinned"
	default:
		return fmt.Sprintf("read-class(%d)", uint8(c))
	}
}

// ReadPriceVersion is the price-table version stamped on every receipt. Bump
// it whenever a number in DefaultReadPrice changes.
const ReadPriceVersion uint16 = 1

// ReadPrice is a complete price table. Zero is never a valid table: use
// DefaultReadPrice.
type ReadPrice struct {
	Version  uint16
	Hit      uint64 // mHB per served-from-cache read (0: free)
	Miss     uint64 // mHB per proven state read
	Computed uint64 // mHB per computed (dry-run) read
	Pinned   uint64 // mHB per read pinned to a slot
	// PerKB is the bandwidth component, charged per KiB of value returned.
	// Small on purpose: the proof, not the payload, is the cost.
	PerKB uint64
	// MinCharge floors any non-free class, so sub-unit remainders cannot be
	// waived into a free unlimited read stream.
	MinCharge uint64
	// Burst is the caller-side bucket multiplier an owner bought for this
	// process (1..ReadBurstMaxMultiple). Default 1: the standard ladder.
	Burst uint64
}

// DefaultReadPrice returns the cost-recovery table (decision C1).
func DefaultReadPrice() ReadPrice {
	miss := DefaultBaseFee / 1000 // 5e12 mHB ≈ one SMT proof + response
	return ReadPrice{
		Version:   ReadPriceVersion,
		Hit:       0,
		Miss:      miss,
		Computed:  4 * miss, // a dry-run dwarfs a lookup
		Pinned:    2 * miss, // slot-consistent serve: two lookups
		PerKB:     miss / 100,
		MinCharge: miss / 100,
		Burst:     1,
	}
}

// PerClass returns the per-read component of the price.
func (p ReadPrice) PerClass(class ReadClass) uint64 {
	switch class {
	case ReadStateMiss:
		return p.Miss
	case ReadComputed:
		return p.Computed
	case ReadPinned:
		return p.Pinned
	default:
		return p.Hit
	}
}

// Fee prices one read of the given class returning nbytes. A hit is free and
// ignores the byte component: no proof, no store, nothing to recover.
func (p ReadPrice) Fee(class ReadClass, nbytes int) uint64 {
	base := p.PerClass(class)
	if base == 0 {
		return 0
	}
	if nbytes > 0 {
		base += p.PerKB * uint64((nbytes+1023)/1024)
	}
	if base < p.MinCharge {
		base = p.MinCharge
	}
	return base
}

// ReadTier is decision D2's identity ladder expressed as burst multipliers.
// A signed wallet gets the largest bucket, a gateway token (bound to the
// gateway's address) the middle, and an anonymous remote address the smallest
// — the same order of trust the caller proved.
func ReadTier(staked bool, gateway bool) int {
	switch {
	case staked:
		return 4
	case gateway:
		return 2
	default:
		return 1
	}
}

// ReadReserveFloor is how much process balance reads must leave untouched
// (decision C2). Reads and commit fees draw on the same wallet, so without a
// floor a read-heavy caller could make a process unable to pay for its own
// commits. Reads refuse at the floor; commits keep working.
const ReadReserveFloor = 10 * DefaultBaseFee

// ReadEpochBudget reports the process's spendable read budget for one epoch:
// balance minus the reserve floor, capped by types.ReadEpochBudgetCap when it
// is > 0. Returns 0 when the balance is at or below the floor. The cap is 0
// in MVP, meaning no cap.
func ReadEpochBudget(balance uint64) uint64 {
	if balance <= ReadReserveFloor {
		return 0
	}
	budget := balance - ReadReserveFloor
	if types.ReadEpochBudgetCap > 0 && budget > types.ReadEpochBudgetCap {
		budget = types.ReadEpochBudgetCap
	}
	return budget
}
