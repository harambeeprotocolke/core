// Package consensus implements Harambee's staking layer (SDD §11.6–11.7):
// nodes and verifiers stake to be selectable as child verifiers, a stake at
// or above the minimum auto-whitelists an address, child verifiers are chosen
// per transaction by a stake-weighted hash ring (DR-10), and a false
// verification slashes the attesting children.
package consensus

import (
	"encoding/binary"
	"math/big"
	"sort"
	"sync"

	"github.com/harambeeprotocolke/core/crypto/hash"
)

// SlashFraction is the share of a verifier's stake lost on a false
// verification (SDD §11.7).
const SlashFraction = 0.25

// Registry tracks stake by address. A stake at or above the minimum
// auto-whitelists the address as a selectable child verifier.
type Registry struct {
	mu      sync.RWMutex
	minimum *big.Int
	stakes  map[hash.H256]*big.Int
}

// NewRegistry creates a stake registry with the given whitelist minimum.
// The minimum is a big.Int because a 100,000 HB bond is 1e23 base units,
// which does not fit in uint64.
func NewRegistry(minimum *big.Int) *Registry {
	return &Registry{minimum: copyInt(minimum), stakes: map[hash.H256]*big.Int{}}
}

// copyInt returns an independent copy of v, never nil.
func copyInt(v *big.Int) *big.Int {
	if v == nil {
		return new(big.Int)
	}
	return new(big.Int).Set(v)
}

// Stake adds amount to an address's stake.
func (r *Registry) Stake(addr hash.H256, amount *big.Int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cur, ok := r.stakes[addr]
	if !ok {
		cur = new(big.Int)
		r.stakes[addr] = cur
	}
	cur.Add(cur, copyInt(amount))
}

// StakeOf returns an address's current stake. The caller owns the result.
func (r *Registry) StakeOf(addr hash.H256) *big.Int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return copyInt(r.stakes[addr])
}

// Has reports whether an address has an entry at all. A zero stake and an
// address never seen are different facts: Has distinguishes them so a
// membership floor can seed the unseen without resurrecting an address the
// ledger has deliberately staked down to zero.
func (r *Registry) Has(addr hash.H256) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.stakes[addr]
	return ok
}

// TotalStake returns the exact sum of all staked tokens.
//
// big.Int, not uint64: uint64 tops out at ~18.45 HB, so TWO ordinary bonds
// (10 HB each, the BondMinimum) already overflow it — and a wrapped total
// silently shortens every hash-ring selection computed from it. Observed
// live: three 10 HB bonds summed to 11553255926290448384, so HolderPool
// returned 2 candidates where 3 were whitelisted, the retention pool had no
// reserve, and the heal pass could not re-replicate a failed holder — wrong
// identically on every node, so no divergence, just lost redundancy.
//
// A caller that needs a bounded scalar has to decide how to bound it; this
// function will not lie about the sum.
func (r *Registry) TotalStake() *big.Int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	total := new(big.Int)
	for _, s := range r.stakes {
		total.Add(total, s)
	}
	return total
}

// Minimum returns the whitelist minimum.
func (r *Registry) Minimum() *big.Int { return copyInt(r.minimum) }

// StakeEntry is one address's stake as reported by Snapshot.
type StakeEntry struct {
	Addr  hash.H256
	Stake *big.Int
}

// Snapshot returns every (address, stake) pair, sorted by address so two
// nodes holding the same registry derive byte-identical output. The stakes
// map is private and there was no list-all, which blocked both replication
// and any audit of who has staked what (progress.md §14.5): a stake-in
// event has to be reproducible from a snapshot, exactly as SlashEvent
// carries an exact amount so every node lands on the same balance.
func (r *Registry) Snapshot() []StakeEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]StakeEntry, 0, len(r.stakes))
	for addr, stake := range r.stakes {
		out = append(out, StakeEntry{Addr: addr, Stake: copyInt(stake)})
	}
	sort.Slice(out, func(i, j int) bool {
		return string(out[i].Addr[:]) < string(out[j].Addr[:])
	})
	return out
}

// SetStake sets an address's stake to an exact value rather than
// incrementing it. Replicated stake-in needs this: an event that says
// "A now has N" must be idempotent under re-delivery, where Stake's
// `+=` would double-count a re-gossiped copy.
func (r *Registry) SetStake(addr hash.H256, amount *big.Int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stakes[addr] = copyInt(amount)
}

// Whitelisted reports whether an address's stake meets the minimum
// (auto-whitelisting, SDD §11.6).
func (r *Registry) Whitelisted(addr hash.H256) bool {
	return r.StakeOf(addr).Cmp(r.minimum) >= 0
}

// SlashPenalty is the deterministic penalty for a false verification: 25% of
// the verifier's current stake.
//
// Written as stake/4, NOT stake*25/100. The two are identical — 25/100 is
// exactly 1/4, so floor(stake·25/100) = floor(stake/4) for every input — but
// the multiply overflows uint64 above 737,869,762,948,382,064 (~0.74 HB) and
// silently wraps. BondMinimum is 1e19, so under the old form EVERY bonded
// holder was slashed 1.019e17 instead of 2.5e18 — a 24x under-slash that
// would have been identical on every node and therefore never surfaced as a
// divergence, only as a hole in the penalty.
func SlashPenalty(stake *big.Int) *big.Int {
	return new(big.Int).Div(copyInt(stake), big.NewInt(4))
}

// Slash reduces an address's stake by the given amount, never below zero.
// Returns the amount actually slashed.
func (r *Registry) Slash(addr hash.H256, amount *big.Int) *big.Int {
	r.mu.Lock()
	defer r.mu.Unlock()
	cur, ok := r.stakes[addr]
	if !ok {
		return new(big.Int)
	}
	taken := copyInt(amount)
	if taken.Cmp(cur) > 0 {
		taken.Set(cur)
	}
	r.stakes[addr] = new(big.Int).Sub(cur, taken)
	return taken
}

// ApplySlash reduces an address's stake by an exact amount, never below zero
// (the same semantics as Slash, without the re-derived penalty). Gossiped
// slash events carry the exact slashed amount so every node that applies the
// same event derives the same stake and fund — the convergence property
// slash events need.
func (r *Registry) ApplySlash(addr hash.H256, amount *big.Int) *big.Int {
	return r.Slash(addr, amount)
}

// Verifiers lists the whitelisted addresses, sorted by address for
// deterministic iteration (the hash ring is built over this order).
func (r *Registry) Verifiers() []hash.H256 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]hash.H256, 0, len(r.stakes))
	for addr, stake := range r.stakes {
		if stake.Cmp(r.minimum) >= 0 {
			out = append(out, addr)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return string(out[i][:]) < string(out[j][:])
	})
	return out
}

// Uint64Capped converts a stake to uint64 for weight arithmetic, saturating
// at MaxUint64. Bond amounts themselves are unbounded (big.Int); only scalar
// weight computations need a ceiling, and saturating is the safe direction:
// it never lets a huge bond wrap to a small weight.
func Uint64Capped(v *big.Int) uint64 {
	if v == nil || v.Sign() <= 0 {
		return 0
	}
	if !v.IsUint64() {
		return ^uint64(0)
	}
	return v.Uint64()
}

// SelectVerifiers picks up to n child verifiers deterministically, biased by
// stake (DR-10): each whitelisted verifier owns a [cum, cum+stake) interval of
// a hash ring over the total stake, and each pick is hash(seed‖i) mod total.
// Identical seed + registry ⇒ identical selection on every node. Returns
// fewer than n only when fewer distinct verifiers are whitelisted.
//
// The ring arithmetic is big.Int, and the pick comes from ringPoint, not the
// 8-byte pickPoint. Stakes are uint64 PER ADDRESS (the bond cap), but their
// SUM is not: uint64 wraps at ~18.45 HB, so two full bonds overflowed the
// modulus — and an 8-byte coordinate cannot address a ring wider than 2^64,
// so the tail verifier's interval was unreachable either way. HolderPool
// asked for motherTarget+1 candidates and got motherTarget, leaving the heal
// pass no reserve to re-replicate to (I-HEAL-1). Where the old arithmetic did
// not overflow the result is bit-for-bit identical, so a mesh that was
// already above board derives the same holders as before.
func SelectVerifiers(r *Registry, seed hash.H256, n int) []hash.H256 {
	verifiers := r.Verifiers()
	total := r.TotalStake()
	if total.Sign() == 0 || len(verifiers) == 0 || n <= 0 {
		return nil
	}
	selected := make([]hash.H256, 0, n)
	seen := map[hash.H256]struct{}{}
	// Sample hash-ring points until n distinct verifiers are found (or the
	// whitelist is exhausted). Multiple points can land on one verifier, so
	// sampling is not capped at n picks — the 1000-iteration bound only
	// guards against a pathological tiny-stake interval.
	for i := 0; i < 1000 && len(selected) < n && len(selected) < len(verifiers); i++ {
		point := ringPoint(seed, i, total)
		cum := new(big.Int)
		for _, v := range verifiers {
			upper := new(big.Int).Add(cum, r.StakeOf(v))
			// point ∈ [cum, upper)
			if point.Cmp(cum) >= 0 && point.Cmp(upper) < 0 {
				if _, ok := seen[v]; !ok {
					seen[v] = struct{}{}
					selected = append(selected, v)
				}
				break
			}
			cum.Set(upper)
		}
	}
	return selected
}

// pickPoint hashes (seed ‖ i) and returns the first 8 bytes as an unsigned
// integer — the hash-ring coordinate for the i-th pick. Only correct for a
// ring that fits in uint64; use ringPoint for anything wider.
func pickPoint(seed hash.H256, i int) uint64 {
	h := pointBytes(seed, i)
	var b [8]byte
	copy(b[:], h[:8])
	return binary.BigEndian.Uint64(b[:])
}

// pointBytes is the raw ring-coordinate material for the i-th pick: the hash
// of (seed ‖ i). 256 bits, from which ringPoint takes as many as the ring
// needs.
func pointBytes(seed hash.H256, i int) [32]byte {
	seedCopy := seed
	return hash.Sum256(append(seedCopy[:], byte(i>>24), byte(i>>16), byte(i>>8), byte(i)))
}

// maxUint64 is uint64's ceiling as a big.Int — the widest ring pickPoint's
// 8-byte coordinate can address.
var maxUint64 = new(big.Int).SetUint64(^uint64(0))

// ringPoint returns a hash-ring coordinate in [0, total).
//
// A coordinate has to be at least as wide as the ring it indexes, or the tail
// of the ring is UNREACHABLE: its verifiers own intervals no pick can ever
// land in, so they are never selected. That is exactly what happened when
// total stake grew past uint64 — the modulus wrapped AND the 8-byte point
// could not reach past 2^64, so the last verifier's interval was dead and
// HolderPool came back one candidate short of its retention reserve.
//
// hash(seed‖i) is 256 bits, so this takes as many leading bytes as the total
// actually needs: 8 (the original pickPoint) whenever the ring fits in
// uint64, 16 beyond that. Every mesh that was already above board keeps its
// exact coordinate, so no staked operator's holder set moves under them.
func ringPoint(seed hash.H256, i int, total *big.Int) *big.Int {
	h := pointBytes(seed, i)
	if total.Cmp(maxUint64) <= 0 {
		var b [8]byte
		copy(b[:], h[:8])
		return new(big.Int).Mod(new(big.Int).SetUint64(binary.BigEndian.Uint64(b[:])), total)
	}
	return new(big.Int).Mod(new(big.Int).SetBytes(h[:16]), total)
}

// holderSeed derives the deterministic hash-ring seed for a blob's mother
// holder set from its data root. The seed is a pure function of the content
// address, so every node derives the same holder set for the same blob.
func holderSeed(root hash.H256) hash.H256 {
	return hash.Sum256(append(append([]byte(nil), root[:]...), []byte("harambee/replica-holders")...))
}

// HolderSet deterministically designates the mother holders for a blob with
// the given data root: up to motherTarget whitelisted verifiers, selected by the
// stake-weighted hash ring seeded from the data root (DR-10). "MotherTarget" is
// the declared durability from the process config (1..10): a blob's copies
// are held by the N stake-weighted designated holders, and every other node
// may prune its local copy (the archive is derived state, so non-holders can
// always re-derive on demand). Same root + registry ⇒ same holder set on
// every node.
func HolderSet(r *Registry, root hash.H256, motherTarget int) []hash.H256 {
	return SelectVerifiers(r, holderSeed(root), motherTarget)
}

// HolderAt reports whether addr is one of the designated mother holders for
// the blob with the given data root (i.e. whether addr is a member of the
// deterministic designated set that the heal loop's primary gate and slash
// decisions key on).
func HolderAt(r *Registry, root hash.H256, addr hash.H256, motherTarget int) bool {
	set := HolderSet(r, root, motherTarget)
	for _, h := range set {
		if h == addr {
			return true
		}
	}
	return false
}

// HolderReserve is the number of spare holder slots every blob keeps beyond
// its designated motherTarget: the deterministic replacement pool (SDD §10.3). A
// designated holder that fails a storage challenge is replaced by a reserve
// holder, and because the pool is a chain fact — same root + registry ⇒ same
// pool on every node — reserve holders retain their copies under
// PruneNonHolders, so a healed copy is never transient.
const HolderReserve = 1

// HolderPool returns a blob's full deterministic retention pool: its
// designated mother holders plus the HolderReserve spare slots (SDD §10.3).
// Every node derives the same pool, so pool members may keep their copies
// without any node pruning a copy another node expects to exist (I-REP-1).
// Returns fewer than motherTarget+HolderReserve only when the whitelisted pool
// is too small to fill it.
func HolderPool(r *Registry, root hash.H256, motherTarget int) []hash.H256 {
	return SelectVerifiers(r, holderSeed(root), motherTarget+HolderReserve)
}

// HolderPoolAt reports whether addr is a member of the blob's retention
// pool (designated holder or reserve) — i.e. whether addr may retain the
// blob under PruneNonHolders.
func HolderPoolAt(r *Registry, root hash.H256, addr hash.H256, motherTarget int) bool {
	for _, h := range HolderPool(r, root, motherTarget) {
		if h == addr {
			return true
		}
	}
	return false
}

// Reputation tracks the competitiveness signals that bias snapshot-committee
// selection (SDD §9.2, I-SNAP-4): uptime (storage challenges answered vs
// failed) and tx volume (committed transactions executed). Both are derived
// from committed, signed data — a challenge result and a committed log are
// chain facts — so any node derives the same reputation for the same
// operator, and the committee draw is computable by anyone. This is what
// keeps snapshot signing a competitive, funded role instead of a fixed
// cartel: operators who serve challenges and execute transactions are more
// likely to be sampled (and paid).
type Reputation struct {
	mu       sync.RWMutex
	answered map[hash.H256]uint64 // successful challenge answers
	failed   map[hash.H256]uint64 // failed challenges (offline / bad proof)
	volume   map[hash.H256]uint64 // committed transactions executed
}

// NewReputation creates an empty reputation tracker.
func NewReputation() *Reputation {
	return &Reputation{
		answered: map[hash.H256]uint64{},
		failed:   map[hash.H256]uint64{},
		volume:   map[hash.H256]uint64{},
	}
}

// ChallengeAnswered records a successful proof-of-retrievability response.
func (rp *Reputation) ChallengeAnswered(addr hash.H256) {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	rp.answered[addr]++
}

// ChallengeFailed records a failed challenge (the holder could not prove the
// blob — offline, pruned, or a bad proof).
func (rp *Reputation) ChallengeFailed(addr hash.H256) {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	rp.failed[addr]++
}

// Executed records a committed transaction executed by an operator (the
// executor of a published log).
func (rp *Reputation) Executed(addr hash.H256) {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	rp.volume[addr]++
}

// Uptime returns the fraction of challenges an operator answered, in [0,1].
// An operator with no challenges scores 1 (nothing observed to deduct).
func (rp *Reputation) Uptime(addr hash.H256) float64 {
	rp.mu.RLock()
	defer rp.mu.RUnlock()
	answered := rp.answered[addr]
	failed := rp.failed[addr]
	if answered+failed == 0 {
		return 1
	}
	return float64(answered) / float64(answered+failed)
}

// Volume returns the committed transactions an operator executed.
func (rp *Reputation) Volume(addr hash.H256) uint64 {
	rp.mu.RLock()
	defer rp.mu.RUnlock()
	return rp.volume[addr]
}

// TotalVolume returns the sum of all operators' committed volume — the
// denominator of the volume share.
func (rp *Reputation) TotalVolume() uint64 {
	rp.mu.RLock()
	defer rp.mu.RUnlock()
	var total uint64
	for _, v := range rp.volume {
		total += v
	}
	return total
}

// UptimeFloor is the minimum effective uptime an operator can score in
// committee selection (SDD §9.2). A holder that failed every challenge is
// down-weighted to this fraction of its stake — never to zero — so it can
// never be frozen out of the committee entirely (which would let a run of
// slashes collapse the committee below the 3-of-5 threshold, I-SNAP-1) and
// can earn its way back via volume. Competitiveness penalizes, it does not
// exile.
const UptimeFloor = 0.1

// Weight computes an operator's snapshot-committee selection weight (SDD
// §9.2): stake × effective_uptime × (1 + volume_share), where
// effective_uptime = max(uptime, UptimeFloor). Uptime scales stake down for
// operators that miss challenges; volume adds a bounded bonus capped at 100%
// of stake (volume share saturates at 1.0), so no operator can dominate
// purely by volume. The zero-observation case is stake (uptime 1, no bonus).
func (rp *Reputation) Weight(reg *Registry, addr hash.H256) uint64 {
	stakeBig := reg.StakeOf(addr)
	if stakeBig.Sign() == 0 {
		return 0
	}
	stake, _ := new(big.Float).SetInt(stakeBig).Float64()
	uptime := rp.Uptime(addr)
	if uptime < UptimeFloor {
		uptime = UptimeFloor
	}
	share := float64(0)
	if total := rp.TotalVolume(); total > 0 {
		share = float64(rp.Volume(addr)) / float64(total)
		if share > 1 {
			share = 1 // volume bonus saturates at 100% of stake
		}
	}
	w := float64(stake) * uptime * (1 + share)
	if w > float64(^uint64(0)) {
		return ^uint64(0)
	}
	return uint64(w)
}

// SnapshotSeed derives the deterministic sortition seed for a snapshot epoch
// (SDD §9.2, I-SNAP-4): a pure function of the epoch height, so every node
// derives the same committee for the same epoch with zero coordination.
func SnapshotSeed(epoch int64) hash.H256 {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(epoch))
	return hash.Sum256(append([]byte("harambee/snapshot-committee"), b[:]...))
}

// SelectSnapshotSigners samples up to n snapshot-committee members
// deterministically from the whitelisted staked pool (SDD §9.2, I-SNAP-4): a
// stake-weighted hash ring where each operator owns a [cum, cum+weight)
// interval of its competitiveness weight (stake × uptime × volume), and each
// pick is hash(seed‖i) mod total. Identical registry + reputation + seed ⇒
// identical committee on every node — the snapshot anchor is computable by
// anyone, with no fixed cartel and no coordination. Returns fewer than n only
// when fewer distinct operators are whitelisted.
//
// big.Int ring arithmetic, for the same reason as SelectVerifiers: each
// weight is a uint64 but their sum is not, and a coordinate that cannot
// address the whole ring leaves the tail unreachable. See SelectVerifiers
// and ringPoint for the observed failure.
func SelectSnapshotSigners(reg *Registry, rp *Reputation, seed hash.H256, n int) []hash.H256 {
	verifiers := reg.Verifiers()
	if len(verifiers) == 0 || n <= 0 {
		return nil
	}
	// Total competitive weight (with a zero-rep registry defaulting to pure
	// stake, so callers without a reputation still get a deterministic draw).
	total := new(big.Int)
	weights := make([]uint64, len(verifiers))
	for i, v := range verifiers {
		if rp != nil {
			weights[i] = rp.Weight(reg, v)
		} else {
			weights[i] = Uint64Capped(reg.StakeOf(v))
		}
		total.Add(total, new(big.Int).SetUint64(weights[i]))
	}
	if total.Sign() == 0 {
		return nil
	}
	selected := make([]hash.H256, 0, n)
	seen := map[hash.H256]struct{}{}
	for i := 0; i < 1000 && len(selected) < n && len(selected) < len(verifiers); i++ {
		point := ringPoint(seed, i, total)
		cum := new(big.Int)
		for j, v := range verifiers {
			upper := new(big.Int).Add(cum, new(big.Int).SetUint64(weights[j]))
			if point.Cmp(cum) >= 0 && point.Cmp(upper) < 0 {
				if _, ok := seen[v]; !ok {
					seen[v] = struct{}{}
					selected = append(selected, v)
				}
				break
			}
			cum.Set(upper)
		}
	}
	return selected
}
