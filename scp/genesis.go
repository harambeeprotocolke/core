// Package scp — HB token genesis constants (SDD §22).
//
// The HB token is NOT a deployable process: it is a protocol-level
// singleton that exists in every mesh from its first chain fact. Any node
// that boots with zero peers founds a new mesh and publishes the genesis
// spawn; nodes that join later receive the identical ledger by replaying
// the chain (spawn logs carry their StateDiff, so the mint converges
// deterministically with zero trust).
package scp

import (
	"github.com/harambeeprotocolke/core/crypto/hash"
)

// GenesisTokenID is the deterministic process ID of the HB token ledger.
// It is a protocol constant (like "hns" and "gateway"): every node can find
// the ledger with an O(1) state lookup, and fee settlement routes through
// it without any registry call.
const GenesisTokenID = "hb"

// GenesisTokenState builds the initial ledger state for a new mesh: the
// full 19.64B HB supply minted to the founding owner. Deterministic —
// the same founder always yields the same bytes, so the StateDiff carried
// in the spawn log replays identically on every node.
func GenesisTokenState(founder hash.H256) map[string][]byte {
	state := make(map[string][]byte)
	MintInitialSupply(state, founder)
	return state
}

// GenesisTokenStateWithAllocations builds the initial ledger for a new mesh
// with the configured allocation split (the treasury entry absorbs rounding,
// so Σ balances == supply always holds). Deterministic for a given config.
func GenesisTokenStateWithAllocations(allocs []GenesisAllocation) (map[string][]byte, error) {
	state := make(map[string][]byte)
	if err := MintInitialSupplyAllocations(state, allocs); err != nil {
		return nil, err
	}
	return state, nil
}
