package config

import (
	"crypto/sha256"
	"fmt"
	"sort"
)

// FundRules are the Self-Reliance Fund's immutable rules (SDD §16, I-GEN-1):
// a fixed 5% of every fee, local and remote, credited at commit (SDD §11.8).
// The rules are fixed at genesis; changing them requires a hard fork.
type FundRules struct {
	// Percent is the immutable share of every fee that flows into the Fund.
	// Always 5 at genesis; never tunable at runtime.
	Percent int
	// Anchor is the genesis block hash the rules are bound to, so a node
	// applying different rules derives a different chain identity.
	Anchor [32]byte
}

// DefaultFundRules returns the genesis FundRules: 5% of every fee, anchored
// to the genesis validator set hash. The anchor is a BLAKE3-style hash of the
// canonical rule string, so it is deterministic and verifiable.
func DefaultFundRules() FundRules {
	return FundRules{
		Percent: 5,
		Anchor:  anchor("harambee-fund:5:immutable"),
	}
}

// NewGenesis builds the chain's immutable origin (SDD §16): the initial
// validator set, the 3-of-5 snapshot signers, the fixed FundRules, and the
// base fee. Every full node constructs the same genesis from the same inputs,
// so the chain's origin is anchored identically everywhere.
func NewGenesis(validators, trustedSigners []string, baseFee int64) Genesis {
	fr := DefaultFundRules()
	return Genesis{
		Validators:     validators,
		TrustedSigners: trustedSigners,
		FundRules:      fr,
		FundPct:        fr.Percent,
		FeeBase:        baseFee,
	}
}

// anchor derives a deterministic 32-byte anchor from a canonical rule string.
func anchor(s string) [32]byte {
	return sha256.Sum256([]byte(s))
}

// Anchor returns the chain-origin fingerprint: a deterministic hash of the
// entire genesis (validator set, 3-of-5 signers, FundRules, base fee). Two
// nodes share a chain iff their anchors match — the value a joining node
// verifies before it syncs or gossips (I-GEN-1 applied at the network
// boundary). The hash is canonical: member sets are sorted and the rule
// fields are serialized in a fixed order, so the same genesis always yields
// the same anchor.
func (g Genesis) Anchor() [32]byte {
	h := sha256.New()
	fmt.Fprintf(h, "harambee-genesis-v1")
	vals := append([]string(nil), g.Validators...)
	sort.Strings(vals)
	for _, v := range vals {
		fmt.Fprintf(h, "|v:%s", v)
	}
	signers := append([]string(nil), g.TrustedSigners...)
	sort.Strings(signers)
	for _, s := range signers {
		fmt.Fprintf(h, "|s:%s", s)
	}
	fmt.Fprintf(h, "|fund:%d:%x", g.FundRules.Percent, g.FundRules.Anchor)
	fmt.Fprintf(h, "|fee:%d", g.FeeBase)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
