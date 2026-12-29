package scp

import (
	"math/big"
)

// ComputeReadShares splits totalBudget (mHB) among a process's mothers,
// weighted by their bond. Paused or inactive mothers receive 0. The division
// is integer-exact (big.Int) so every node computes the identical share for
// the same inputs; any remainder goes to the primary mother.
//
// Read accounting itself is node-local (see node/readepoch.go): shares are
// derived when needed and never written into replicated process state. This
// helper is the single arithmetic rule shared by admission, refill and
// settlement validation.
func ComputeReadShares(mothers []string, primary string, bondOf func(string) uint64, paused func(string) bool, active func(string) bool, totalBudget uint64) map[string]uint64 {
	out := map[string]uint64{}
	if len(mothers) == 0 {
		return out
	}
	if primary == "" {
		primary = mothers[0]
	}
	weights := map[string]*big.Int{}
	totalW := new(big.Int)
	seen := map[string]struct{}{}
	for _, m := range mothers {
		if _, dup := seen[m]; dup {
			continue
		}
		seen[m] = struct{}{}
		out[m] = 0
		if paused != nil && paused(m) {
			weights[m] = new(big.Int)
			continue
		}
		if active != nil && !active(m) {
			weights[m] = new(big.Int)
			continue
		}
		var w *big.Int
		if bondOf != nil {
			w = new(big.Int).SetUint64(bondOf(m))
		} else {
			w = new(big.Int)
		}
		if w.Sign() <= 0 {
			// Preserve the historical fallback: a mother with no bond (or an
			// engine with no vault/registry attached) still participates with
			// unit weight so a configured set never divides by zero.
			w = big.NewInt(1)
		}
		weights[m] = w
		totalW.Add(totalW, w)
	}
	if totalW.Sign() <= 0 {
		// Every mother paused or inactive: nobody may serve.
		return out
	}
	budget := new(big.Int).SetUint64(totalBudget)
	allocated := new(big.Int)
	var allocatedU uint64
	for _, m := range mothers {
		w := weights[m]
		if w == nil || w.Sign() <= 0 {
			continue
		}
		share := new(big.Int).Mul(budget, w)
		share.Quo(share, totalW)
		u := share.Uint64()
		out[m] = u
		allocated.Add(allocated, share)
		allocatedU += u
	}
	if allocatedU < totalBudget {
		out[primary] += totalBudget - allocatedU
	}
	return out
}
