package types

import (
	"encoding/json"
	"math/big"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
)

// SlashEvent is a signed slash notification: the challenger that observed a
// holder fail a storage challenge slashes the exact amount and broadcasts the
// event. Because the amount is carried in the event (not re-derived from a
// node's local stake), any node applying the same set of events converges on
// the same stakes and Self-Reliance Fund balance.
type SlashEvent struct {
	// ID is the event id — the hash of the signed body — used to dedupe
	// gossip deliveries of the same slash.
	ID hash.H256 `json:"id"`
	// Offence identifies the FAULT being punished (for a storage fault, the
	// blob root whose challenge failed). The vault's once-only guard keys on
	// (offence, holder), never on the amount or the challenger: the same
	// failed challenge re-observed later recomputes a different penalty from
	// the current bond, and another bonded node may raise the same fault —
	// neither is a second offence. Zero means "no evidence id" and keeps the
	// legacy per-body guard (pre-offence events).
	Offence hash.H256 `json:"offence"`
	// Holder is the address being slashed.
	Holder hash.H256 `json:"holder"`
	// Amount is the exact slashed amount, already taken from the holder's
	// stake by the challenger. big.Int because a 100,000 HB bond's 25 %
	// penalty (2.5e22) does not fit in uint64.
	Amount *big.Int `json:"amount"`
	// Challenger is the node that observed the failed challenge.
	Challenger hash.H256 `json:"challenger"`
	// PubKey is the challenger's secp256k1 ECDSA public key, for signature
	// verification on every receiving node.
	PubKey []byte `json:"pubKey"`
	// Signature covers Body().
	Signature []byte `json:"signature"`
}

// Body returns the signed bytes of the event (everything except the
// signature), so every node verifies the identical payload. The offence is
// inside the signature: a relay cannot swap the fault a slash is for.
func (e *SlashEvent) Body() []byte {
	raw, _ := json.Marshal(struct {
		Offence    hash.H256 `json:"offence"`
		Holder     hash.H256 `json:"holder"`
		Amount     *big.Int  `json:"amount"`
		Challenger hash.H256 `json:"challenger"`
	}{e.Offence, e.Holder, amountOf(e), e.Challenger})
	return raw
}

// copyBig returns an independent, non-nil copy.
func copyBig(v *big.Int) *big.Int {
	if v == nil {
		return new(big.Int)
	}
	return new(big.Int).Set(v)
}

// amountOf is the event's amount as a non-nil value for signing.
func amountOf(e *SlashEvent) *big.Int { return copyBig(e.Amount) }

// NewSlashEvent signs a slash of the given holder by the challenger key.
func NewSlashEvent(kp *keys.KeyPair, holder hash.H256, amount *big.Int) (*SlashEvent, error) {
	return NewSlashEventFor(kp, holder, hash.H256{}, amount)
}

// NewSlashEventFor signs a slash that names the OFFENCE (the fault being
// punished, e.g. a blob root). The vault applies at most one slash per
// (offence, holder), so a re-observed failure cannot drain the bond again
// under a fresh amount or a different challenger.
func NewSlashEventFor(kp *keys.KeyPair, holder, offence hash.H256, amount *big.Int) (*SlashEvent, error) {
	ev := &SlashEvent{
		Offence:    offence,
		Holder:     holder,
		Amount:     copyBig(amount),
		Challenger: kp.Address(),
		PubKey:     kp.PublicKeyBytes(),
	}
	ev.ID = hash.Sum256(ev.Body())
	sig, err := kp.Sign(ev.Body())
	if err != nil {
		return nil, err
	}
	ev.Signature = sig
	return ev, nil
}

// Verify checks the event's signature against its embedded public key.
func (e *SlashEvent) Verify() bool {
	kp, err := keys.FromPublicKey(e.PubKey)
	if err != nil {
		return false
	}
	if kp.Address() != e.Challenger {
		return false
	}
	return kp.Verify(e.Body(), e.Signature)
}
