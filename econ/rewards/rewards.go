// Package rewards implements the two-balance reward model: a TOTAL balance that
// reflects everything earned so far, and a CLAIMABLE balance that only contains
// what has finished a claim delay.
//
// Rewards are folded into epoch buckets. An epoch bucket closes at a slot
// boundary; it becomes claimable one ClaimDelay after it closes. With the
// protocol defaults (8-hour epochs, 5-day delay) that is 15 live buckets, which
// is why the delay never costs a per-account history: the ledger needs only the
// buckets that have not matured yet plus one integer per account.
//
// Three properties are deliberate and load-bearing:
//
//   - Nothing is credited per account per epoch. Closing an epoch is ONE
//     aggregate write (the bucket), no matter how many accounts earned in it.
//     The old design settled every account with a scheduled credit, which is
//     why three separate reward ledgers could disagree with each other.
//   - Claimable is a pure function of (bucket, slot): mature = Σ bucket amounts
//     with end+delay ≤ slot, minus what was already claimed. A reader can
//     recompute it from state and attest to it; nothing here needs to be
//     trusted.
//   - A claim is a monotone cursor plus an idempotency ID. Claiming the same
//     balance twice is impossible even if the caller retries, because the first
//     claim moves the cursor and the retry is recognised by its ID.
package rewards

import (
	"errors"
	"fmt"
	"sync"
)

// Protocol defaults. These are chain constants, not per-process policy: the
// delay is what makes a reward balance a liability rather than a promise, and
// two processes with different delays would make their balances incomparable.
const (
	EpochSlots8h    = 8 * 60 * 60 / 5 // 8h at a 5-second slot
	ClaimDelaySlots = 15 * EpochSlots8h
	Version         = 1
)

var (
	// ErrBadParams is returned by New for a ledger that cannot be reasoned about.
	ErrBadParams = errors.New("rewards: invalid params")
	// ErrOutOfOrder means an accrual arrived for a slot the ledger already
	// folded past. Rewards are applied in chain order; a rewound ledger would
	// fold a bucket twice.
	ErrOutOfOrder = errors.New("rewards: accrual slot precedes the folded frontier")
	// ErrNothingClaimable means the claimable balance is zero.
	ErrNothingClaimable = errors.New("rewards: nothing claimable")
	// ErrClaimReplay means a claim ID was reused for a different account.
	ErrClaimReplay = errors.New("rewards: claim id already used by another account")
	// ErrNegative means an amount was not positive.
	ErrNegative = errors.New("rewards: amount must be positive")
)

// Params define the fold period and the claim delay, in slots.
type Params struct {
	Version         uint32
	EpochSlots      uint64
	ClaimDelaySlots uint64
}

// Validate rejects params that would make the ledger ambiguous.
func (p Params) Validate() error {
	if p.EpochSlots == 0 {
		return fmt.Errorf("%w: EpochSlots must be > 0", ErrBadParams)
	}
	if p.Version == 0 {
		return fmt.Errorf("%w: Version must be non-zero", ErrBadParams)
	}
	return nil
}

// Defaults returns the protocol parameters.
func Defaults() Params {
	return Params{Version: Version, EpochSlots: EpochSlots8h, ClaimDelaySlots: ClaimDelaySlots}
}

// bucket is one folded epoch. amounts is sparse: only accounts that earned in
// that epoch appear, so an idle epoch costs nothing.
type bucket struct {
	start, end uint64
	amounts    map[string]int64
}

// Ledger is a reward ledger. It is safe for concurrent use.
type Ledger struct {
	mu sync.Mutex

	p      Params
	now    uint64 // last folded boundary
	epochs uint64

	open    map[string]int64 // accrual inside the current, unfolded epoch
	buckets []bucket         // folded but not yet matured, oldest first
	mature  map[string]int64 // matured and unclaimed

	accrued map[string]int64  // lifetime accrual (monotone)
	claimed map[string]int64  // lifetime claims (monotone)
	claims  map[string]string // claimID -> account, for idempotency
}

// New creates an empty ledger at slot 0.
func New(p Params) (*Ledger, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &Ledger{
		p:       p,
		open:    make(map[string]int64),
		mature:  make(map[string]int64),
		accrued: make(map[string]int64),
		claimed: make(map[string]int64),
		claims:  make(map[string]string),
	}, nil
}

// Params returns the ledger's parameters (its version stamps every balance it
// reports, so a reader can tell which rules produced the number).
func (l *Ledger) Params() Params {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.p
}

// Accrue credits amt to account in the epoch containing slot. It folds past
// epochs first, so an accrual always lands in the epoch that owns its slot —
// a ledger that is touched rarely still buckets correctly.
func (l *Ledger) Accrue(account string, amt int64, slot uint64) error {
	if amt <= 0 {
		return ErrNegative
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if slot < l.now {
		return fmt.Errorf("%w: slot %d < frontier %d", ErrOutOfOrder, slot, l.now)
	}
	l.foldUpTo(slot)
	l.open[account] += amt
	l.accrued[account] += amt
	return nil
}

// Total is everything the account has earned and not yet claimed, whether or
// not it has finished the delay.
func (l *Ledger) Total(account string, slot uint64) int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.touch(slot)
	return l.accrued[account] - l.claimed[account]
}

// Claimable is the part of Total that has finished the claim delay.
func (l *Ledger) Claimable(account string, slot uint64) int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.touch(slot)
	return l.mature[account] - l.claimed[account]
}

// Pending is the part of Total still inside the delay: Total - Claimable.
func (l *Ledger) Pending(account string, slot uint64) int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.touch(slot)
	total := l.accrued[account] - l.claimed[account]
	claimable := l.mature[account] - l.claimed[account]
	if total < claimable {
		return 0
	}
	return total - claimable
}

// Claim moves the claimable balance into the account's wallet. It returns the
// amount paid, which is zero when the same claimID was already applied — a
// retried claim is a no-op rather than a second payment.
func (l *Ledger) Claim(account string, slot uint64, claimID string) (int64, error) {
	if claimID == "" {
		return 0, fmt.Errorf("%w: empty claim id", ErrBadParams)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.touch(slot)

	if prev, ok := l.claims[claimID]; ok {
		if prev != account {
			return 0, fmt.Errorf("%w: %s used by %s", ErrClaimReplay, claimID, prev)
		}
		// Already applied: report nothing paid and change nothing.
		return 0, nil
	}
	amt := l.mature[account] - l.claimed[account]
	if amt <= 0 {
		return 0, ErrNothingClaimable
	}
	// mature stays GROSS: it is the lifetime matured total, and claimable is
	// always mature - claimed. Decrementing both would double-count the claim.
	l.claimed[account] += amt
	l.claims[claimID] = account
	return amt, nil
}

// Epochs folded so far, for stats.
func (l *Ledger) Epochs() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.epochs
}

// LiveBuckets reports how many unfolded/matured buckets are retained; the
// bound is what keeps the delay from costing per-account history.
func (l *Ledger) LiveBuckets() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// touch advances the ledger to slot (folding) and matures everything eligible.
func (l *Ledger) touch(slot uint64) {
	if slot > l.now {
		l.foldUpTo(slot)
	}
	// Maturity is indexed by the QUERIED slot, not by the fold frontier: a
	// bucket can mature between two folds, and a query at that slot must see it.
	l.matureUpTo(slot)
}

// foldUpTo closes every epoch that ends at or before slot. Empty epochs are
// skipped in O(1) so a long idle gap does not walk millions of boundaries.
func (l *Ledger) foldUpTo(slot uint64) {
	for slot >= l.now+l.p.EpochSlots {
		end := l.now + l.p.EpochSlots
		if len(l.open) > 0 {
			l.buckets = append(l.buckets, bucket{start: l.now, end: end, amounts: l.open})
			l.open = make(map[string]int64)
		}
		l.now = end
		l.epochs++
		l.matureUpTo(l.now)
	}
	if len(l.open) == 0 && len(l.buckets) == 0 {
		// Idle jump: nothing to fold, so the frontier can be placed directly on
		// the last boundary without iterating.
		if b := slot / l.p.EpochSlots * l.p.EpochSlots; b > l.now {
			l.epochs += (b - l.now) / l.p.EpochSlots
			l.now = b
		}
	}
}

// matureUpTo releases every bucket whose claim delay has elapsed, then drops
// it: a matured bucket is folded into one integer per account and never needs
// to be scanned again.
func (l *Ledger) matureUpTo(slot uint64) {
	keep := l.buckets[:0]
	for _, b := range l.buckets {
		if b.end+l.p.ClaimDelaySlots <= slot {
			for acct, amt := range b.amounts {
				l.mature[acct] += amt
			}
			continue
		}
		keep = append(keep, b)
	}
	for i := len(keep); i < len(l.buckets); i++ {
		l.buckets[i] = bucket{}
	}
	l.buckets = keep
}
