// Package econ implements Harambee's economics (SDD §11): the banded fee
// formula, the Self-Reliance Fund share, and the constants that denominate
// reverse-gas accounting. Fees are computed exactly as
//
//	fee = base × priority_mult × storage_mult × children_mult × ussd_mult
//
// and every node recomputes the fee from the signed log fields, so an
// executor cannot under-price its own log (Phase 6 gate: "computed fee
// matches base×priority×storage×children×ussd exactly").
package econ

import (
	"fmt"
	"math"
	"strings"

	"github.com/harambeeprotocolke/core/types"
)

// DefaultBaseFee is the protocol-level base fee in mHB (the smallest unit).
// 1 HB = 1e18 mHB. At the default, a normal-priority tx with 0 children
// and 3 motherTarget costs base × 1.0 × 5.0 × 0.3 × 1.0 = 1.5e15 mHB = 0.0015 HB.
// The banded formula multiplies this by the declared bands.
const DefaultBaseFee = uint64(5_000_000_000_000_000) // 5e15 mHB = 0.005 HB

// DefaultProcessBalance is the reverse-gas balance a node gives a spawned
// process (SDD §11.3: developers top up; the process auto-pays commit fees).
// Denominated in mHB (1 HB = 1e18 mHB). At 5e15 base, a normal tx costs
// ~1.5e15 mHB (0.0015 HB), so 1e19 mHB (10 HB) funds ~6,666 normal txs.
// Worst-case tx (HIGH + PERM + 2 children + 3 motherTarget + USSD) costs
// ~1.2e16 mHB (0.012 HB) — the balance covers ~833 worst-case txs.
const DefaultProcessBalance = uint64(10_000_000_000_000_000_000) // 1e19 mHB = 10 HB

// FundShare is the immutable share of every fee that accrues to the
// Self-Reliance Fund (SDD §11.8); the Fund's records are PERMANENT.
const FundShare = 0.05

// GatewayShare is the share of every fee that accrues to the Read Pool
// for gateway rewards (SDD §21.6). 15% of storage fees fund the phone
// read gateway incentive program. This is deducted from the remainder
// after the Fund's 5% share.
const GatewayShare = 0.15

// UnitsPerHB is the number of base units (mHB) in one HB.
// 1 HB = 1e18 mHB, analogous to 1 ETH = 1e18 wei.
// NOTE: uint64 max is ~1.8e19, so values above ~18 HB overflow.
const UnitsPerHB uint64 = 1_000_000_000_000_000_000 // 1e18

// ToHB converts a base-unit (mHB) amount to HB as a float64 for display.
// Example: ToHB(5_000_000) = 5.0.
func ToHB(units uint64) float64 {
	return float64(units) / float64(UnitsPerHB)
}

// FromHB converts an HB float64 to base units (mHB) for storage.
// Example: FromHB(5.0) = 5_000_000.
func FromHB(hb float64) uint64 {
	return uint64(math.Round(hb * float64(UnitsPerHB)))
}

// FormatHB formats a base-unit amount as a human-readable HB string.
// Uses adaptive precision: 2 decimals for amounts ≥ 0.01 HB, up to 6 for
// smaller amounts. Example: FormatHB(5e18) = "5.00 HB",
// FormatHB(375e12) = "0.000375 HB".
func FormatHB(units uint64) string {
	return formatHB(float64(units) / float64(UnitsPerHB))
}

// FormatHBFloat formats a base-unit amount as HB using float64 math.
// Needed for balances that exceed uint64 (e.g. the 19.64B HB total supply
// = 1.964e28 mHB, while uint64 max is ~1.8e19). Same formatting as FormatHB.
func FormatHBFloat(units float64) string {
	return formatHB(units / float64(UnitsPerHB))
}

func formatHB(hb float64) string {
	switch {
	case hb <= 0:
		return "0.00 HB"
	case hb >= 100:
		return fmt.Sprintf("%.0f HB", hb)
	case hb >= 1:
		return fmt.Sprintf("%.2f HB", hb)
	case hb >= 0.01:
		return fmt.Sprintf("%.4f HB", hb)
	default:
		return fmt.Sprintf("%.6f HB", hb)
	}
}

// FormatHBStringExact formats a base-unit (mHB) amount given as its exact
// decimal STRING (the ledger stores balances as strings — they exceed
// uint64) with FULL precision: integer part grouped, then all 18 decimals.
// No float64 anywhere: float64 cannot represent 20-digit mHB balances
// exactly (1e28 > 2^53), which silently rounded small wallets to "0.000000".
func FormatHBStringExact(s string) string {
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	if s == "" {
		s = "0"
	}
	// Right-pad to at least 19 digits so the split always yields a whole part.
	for len(s) < 19 {
		s = "0" + s
	}
	whole, frac := s[:len(s)-18], s[len(s)-18:]
	// Trim trailing zeros but keep at least 2 decimals for readability.
	frac = strings.TrimRight(frac, "0")
	if len(frac) < 2 {
		frac += strings.Repeat("0", 2-len(frac))
	}
	// Thousands separators on the whole part.
	var groups []string
	for len(whole) > 3 {
		groups = append([]string{whole[len(whole)-3:]}, groups...)
		whole = whole[:len(whole)-3]
	}
	groups = append([]string{whole}, groups...)
	sign := ""
	if neg {
		sign = "-"
	}
	return fmt.Sprintf("%s%s.%s HB", sign, strings.Join(groups, ","), frac)
}

// ChildrenMultiplier maps the verification dial to its fee multiplier per the
// v3.0.0 banded table (SDD Appendix D): 0→0.3 · 1→1.0 · 2→1.6 · 3→2.5 ·
// 4→3.2 · 5→4.0 · 6→4.7 · 7→5.5 · 8→6.5 · 9→8.0 · 10→10.0. This is an
// exact table, not an interpolation — each dial has a spec-defined price.
func ChildrenMultiplier(children uint8) (float64, error) {
	if children > 10 {
		return 0, fmt.Errorf("econ: children dial %d exceeds max 10", children)
	}
	table := [...]float64{0.3, 1.0, 1.6, 2.5, 3.2, 4.0, 4.7, 5.5, 6.5, 8.0, 10.0}
	return table[children], nil
}

// USSDMultiplier is 1.5 for USSD-originated interactions, else 1.0 (SDD §11.2).
func USSDMultiplier(ussd bool) float64 {
	if ussd {
		return 1.5
	}
	return 1.0
}

// MotherTargetMultiplier maps the declared durability (stored copies) to its fee
// multiplier, per the v3.0.0 banded table (SDD Appendix D): 1→0.5 · 3→1.0 ·
// 5→1.5 · 7→2.0 · 10→3.0 · 15→4.0 · 20→5.0 · 32→7.0,
// interpolated linearly between the anchor points.
// One copy is the discounted base; extra copies price up toward 7.0× at 32.
func MotherTargetMultiplier(motherTarget uint8) (float64, error) {
	if motherTarget < 1 || motherTarget > 32 {
		return 0, fmt.Errorf("econ: mothers %d outside 1..32", motherTarget)
	}
	// Anchor points from the spec table.
	anchors := []struct {
		n uint8
		m float64
	}{{1, 0.5}, {3, 1.0}, {5, 1.5}, {7, 2.0}, {10, 3.0}, {15, 4.0}, {20, 5.0}, {32, 7.0}}
	for i := 1; i < len(anchors); i++ {
		if motherTarget <= anchors[i].n {
			lo, hi := anchors[i-1], anchors[i]
			frac := float64(motherTarget-lo.n) / float64(hi.n-lo.n)
			return lo.m + frac*(hi.m-lo.m), nil
		}
	}
	return 7.0, nil // motherTarget == 32
}

// Breakdown is the fully-itemized banded fee (SDD §11.2): base × priority ×
// storage × children × motherTarget × ussd.
type Breakdown struct {
	Base             uint64
	Priority         types.Priority
	PriorityMult     float64
	StorageTerm      types.StorageTerm
	StorageMult      float64
	Children         uint8
	ChildrenMult     float64
	MotherTarget     uint8
	MotherTargetMult float64
	USSD             bool
	USSDMult         float64
	Total            uint64
}

// FeeBreakdown computes the itemized fee for the given bands.
func FeeBreakdown(base uint64, p types.Priority, term types.StorageTerm, children, motherTarget uint8, ussd bool) (Breakdown, error) {
	if !p.Valid() {
		return Breakdown{}, fmt.Errorf("econ: invalid priority band %d", p)
	}
	if !term.Valid() {
		return Breakdown{}, fmt.Errorf("econ: invalid storage term %d", term)
	}
	cm, err := ChildrenMultiplier(children)
	if err != nil {
		return Breakdown{}, err
	}
	rm, err := MotherTargetMultiplier(motherTarget)
	if err != nil {
		return Breakdown{}, err
	}
	um := USSDMultiplier(ussd)
	total := uint64(math.Round(float64(base) * p.FeeMultiplier() * term.FeeMultiplier() * cm * rm * um))
	return Breakdown{
		Base:             base,
		Priority:         p,
		PriorityMult:     p.FeeMultiplier(),
		StorageTerm:      term,
		StorageMult:      term.FeeMultiplier(),
		Children:         children,
		ChildrenMult:     cm,
		MotherTarget:     motherTarget,
		MotherTargetMult: rm,
		USSD:             ussd,
		USSDMult:         um,
		Total:            total,
	}, nil
}

// Fee computes the banded fee for the given bands.
func Fee(base uint64, p types.Priority, term types.StorageTerm, children, motherTarget uint8, ussd bool) (uint64, error) {
	b, err := FeeBreakdown(base, p, term, children, motherTarget, ussd)
	if err != nil {
		return 0, err
	}
	return b.Total, nil
}

// FundContribution is the Self-Reliance Fund's immutable 5% of a fee.
func FundContribution(fee uint64) uint64 {
	return uint64(math.Round(float64(fee) * FundShare))
}

// GatewayContribution is the Read Pool's 15% share of the remainder after Fund.
func GatewayContribution(fee uint64) uint64 {
	fund := FundContribution(fee)
	remainder := fee - fund
	return uint64(math.Round(float64(remainder) * GatewayShare))
}

// PaymentSplit is the deterministic allocation of a committed fee (SDD §11.5):
// the Self-Reliance Fund takes an immutable 5%; of the remainder, the Read
// Pool takes 15% for gateway rewards; of the second remainder, the child
// verifiers split 30% among themselves (70/30), the process owner earns 10%
// dev revenue, and the executor keeps what is left. For a log-only dial
// (children 0) there are no children to pay: the executor keeps 90% of the
// second remainder and the owner earns 10%.
type PaymentSplit struct {
	// Fee is the total banded fee.
	Fee uint64
	// Fund is the Self-Reliance Fund's 5% share.
	Fund uint64
	// Remainder is Fee minus Fund.
	Remainder uint64
	// GatewayPool is the Read Pool's 15% share for gateway rewards.
	GatewayPool uint64
	// SecondRemainder is Remainder minus GatewayPool.
	SecondRemainder uint64
	// Children is the number of attested child verifiers.
	Children int
	// ChildShare is 30% of the second remainder, split equally among the children.
	ChildShare uint64
	// DevShare is 10% of the second remainder, paid to the process owner.
	DevShare uint64
	// ExecutorShare is what the mother node keeps (secondRemainder − child − dev).
	ExecutorShare uint64
}

// SplitPayment computes the deterministic fee split for a committed log with
// the given number of attested child verifiers. Integer math throughout, so
// every node derives the same shares; the shares always sum to the fee.
//
// Split: Fee → 5% Fund → 15% GatewayPool → remainder split 70/30
func SplitPayment(fee uint64, children int) PaymentSplit {
	fund := FundContribution(fee)
	remainder := fee - fund

	// 15% of remainder goes to the Read Pool for gateway rewards.
	gatewayPool := uint64(math.Round(float64(remainder) * GatewayShare))
	secondRemainder := remainder - gatewayPool

	var childShare uint64
	if children > 0 {
		childShare = uint64(math.Round(float64(secondRemainder) * 0.30))
	}
	devShare := uint64(math.Round(float64(secondRemainder) * 0.10))
	executorShare := secondRemainder - childShare - devShare
	return PaymentSplit{
		Fee:             fee,
		Fund:            fund,
		Remainder:       remainder,
		GatewayPool:     gatewayPool,
		SecondRemainder: secondRemainder,
		Children:        children,
		ChildShare:      childShare,
		DevShare:        devShare,
		ExecutorShare:   executorShare,
	}
}
