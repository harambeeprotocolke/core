package types

import (
	"encoding/binary"
	"sort"

	"github.com/harambeeprotocolke/core/crypto/hash"
)

// ReadPass is a pre-paid read allowance (plan W3.5, layers 1-4): an issuer
// signs a quota for a process, and an edge node honours it WITHOUT chain
// access — the signature, the process id, the expiry slot and the quota are
// all in the body. The issuer reconciles usage per epoch; unused quota expires
// and is never billed (3.5.3), so a pass is a cap, not a debt.
//
// A pass is deliberately NOT a token that grants identity: it grants reads of
// ONE process up to a quota, which is exactly what an anonymous caller can be
// given safely.
type ReadPass struct {
	// Holder is the issuer (signer) address the edge verifies against.
	Holder hash.H256 `json:"holder"`
	// Process is the only process this pass may read.
	Process string `json:"process"`
	// Quota is the maximum number of reads the pass covers.
	Quota uint64 `json:"quota"`
	// ExpirySlot is the last slot at which the pass is valid. Zero means a
	// slot-based expiry was not set, and an edge must reject it (no unbounded
	// passes).
	ExpirySlot uint64 `json:"expirySlot"`
	// Nonce makes two otherwise identical passes distinct, so a pass cannot be
	// replayed across issuers or reused after it was issued twice.
	Nonce uint64 `json:"nonce"`
	// PubKey is the issuer's raw public key: verification is self-contained,
	// exactly like a checkpoint holder signature.
	PubKey []byte `json:"pubKey"`
	// Signature is the issuer's signature over ID().
	Signature []byte `json:"signature"`
}

// BodyBytes is the signed part of a pass (signatures cannot sign themselves).
// Fields are length-delimited so no two different passes serialize the same.
func (p *ReadPass) BodyBytes() []byte {
	b := make([]byte, 0, 32+len(p.Process)+16+len(p.PubKey))
	b = append(b, p.Holder[:]...)
	b = append(b, 0)
	b = append(b, []byte(p.Process)...)
	b = append(b, 0)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], p.Quota)
	b = append(b, n[:]...)
	binary.BigEndian.PutUint64(n[:], p.ExpirySlot)
	b = append(b, n[:]...)
	binary.BigEndian.PutUint64(n[:], p.Nonce)
	b = append(b, n[:]...)
	b = append(b, p.PubKey...)
	return b
}

// ID is the hash the issuer signs.
func (p *ReadPass) ID() hash.H256 { return hash.Sum256(p.BodyBytes()) }

// Covers reports whether the pass is currently valid for one read of process
// at slot, before any quota arithmetic. The caller owns the remaining-quota
// bookkeeping (an edge decrements locally and reconciles per epoch).
func (p *ReadPass) Covers(process string, slot uint64) bool {
	if p == nil || p.Process != process || p.Quota == 0 {
		return false
	}
	if p.ExpirySlot == 0 || slot > p.ExpirySlot {
		return false
	}
	return true
}

// SortReadPasses orders passes deterministically for hashing a bundle.
func SortReadPasses(passes []*ReadPass) {
	sort.Slice(passes, func(i, j int) bool {
		a, b := passes[i].ID(), passes[j].ID()
		return string(a[:]) < string(b[:])
	})
}
