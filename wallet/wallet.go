// Package wallet implements Harambee's dual-wallet identity model (SDD §9):
// a Public wallet is a pseudonymous secp256k1 ECDSA keypair; an Identity wallet
// additionally holds an IDP-issued credential. Accredited IDPs issue signed
// credentials — including granular predicate credentials for ZK-free
// selective disclosure (§9.3) — and DApps regulate access at the boundary via
// RequireIdentityWallet against their accredited IDP set (§9.4).
package wallet

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/types"
)

// Class identifies the wallet kind (SDD §9.1).
type Class string

const (
	// ClassPublic is a pseudonymous wallet (no credential).
	ClassPublic Class = "public"
	// ClassIdentity is an IDP-bound wallet (carries a credential).
	ClassIdentity Class = "identity"
)

// Identity admission errors.
var (
	// ErrNoIdentity: the message carries no identity proof.
	ErrNoIdentity = errors.New("wallet: no identity proof")
	// ErrBadCredential: the proof's credential is malformed, mis-bound to
	// the holder, or carries an invalid IDP signature.
	ErrBadCredential = errors.New("wallet: invalid identity credential")
	// ErrUnauthorizedIssuer: the credential was issued by an IDP this node
	// does not accredit.
	ErrUnauthorizedIssuer = errors.New("wallet: issuer not accredited")
)

// Wallet is a Harambee wallet: an secp256k1 ECDSA keypair plus an optional identity
// credential. Both wallet classes transact identically; DApps decide which
// they require (Process.RequireIdentity).
type Wallet struct {
	keys  *keys.KeyPair
	class Class
	cred  *Credential
}

// NewPublic wraps a keypair as a pseudonymous Public wallet.
func NewPublic(kp *keys.KeyPair) *Wallet {
	return &Wallet{keys: kp, class: ClassPublic}
}

// NewIdentity wraps a keypair and its IDP-issued credential as an Identity
// wallet.
func NewIdentity(kp *keys.KeyPair, cred *Credential) *Wallet {
	return &Wallet{keys: kp, class: ClassIdentity, cred: cred}
}

// Class returns the wallet kind.
func (w *Wallet) Class() Class { return w.class }

// Address is the wallet's on-chain address (BLAKE3 of its public key).
func (w *Wallet) Address() hash.H256 { return w.keys.Address() }

// PublicKeyBytes returns the raw secp256k1 ECDSA public key.
func (w *Wallet) PublicKeyBytes() []byte { return w.keys.PublicKeyBytes() }

// Sign signs a message body with the wallet's key.
func (w *Wallet) Sign(msg []byte) ([]byte, error) { return w.keys.Sign(msg) }

// Credential returns the wallet's identity credential (nil for a public
// wallet).
func (w *Wallet) Credential() *Credential { return w.cred }

// Prove builds the on-chain identity proof a message carries. Returns nil for
// a public wallet — an anonymous message.
func (w *Wallet) Prove() *types.IdentityProof {
	if w.cred == nil {
		return nil
	}
	raw, err := json.Marshal(w.cred)
	if err != nil {
		return nil
	}
	return &types.IdentityProof{Holder: w.Address(), Credential: raw}
}

// Credential is an IDP-issued identity credential: signed claims bound to a
// holder address (SDD §9.2). The IDP's secp256k1 ECDSA signature makes it
// self-verifying anywhere — no key registry required.
type Credential struct {
	// Holder is the wallet address the credential was issued to.
	Holder hash.H256 `json:"holder"`
	// Claims are the attested attributes (e.g. {"over18": "true"}).
	Claims map[string]string `json:"claims"`
	// Issuer is the issuing IDP's address.
	Issuer hash.H256 `json:"issuer"`
	// IssuerPubKey is the IDP's raw secp256k1 ECDSA public key, so the credential
	// is self-verifying without a key registry.
	IssuerPubKey []byte `json:"issuerPubKey"`
	// IssuedAt is the issue time in Unix seconds.
	IssuedAt int64 `json:"issuedAt"`
	// Signature is the IDP's secp256k1 ECDSA signature over BodyBytes.
	Signature []byte `json:"signature"`
}

// BodyBytes serializes the credential content that is signed. Claims are
// sorted by key so the serialization is deterministic.
func (c *Credential) BodyBytes() []byte {
	b := make([]byte, 0, 160)
	b = append(b, c.Holder[:]...)
	b = append(b, 0)
	claimKeys := make([]string, 0, len(c.Claims))
	for k := range c.Claims {
		claimKeys = append(claimKeys, k)
	}
	sort.Strings(claimKeys)
	for _, k := range claimKeys {
		b = append(b, []byte(k)...)
		b = append(b, 0)
		b = append(b, []byte(c.Claims[k])...)
		b = append(b, 0)
	}
	b = append(b, 0)
	b = append(b, c.Issuer[:]...)
	b = append(b, c.IssuerPubKey...)
	b = append(b, 0)
	b = append(b, byte(c.IssuedAt>>56), byte(c.IssuedAt>>48), byte(c.IssuedAt>>40), byte(c.IssuedAt>>32))
	b = append(b, byte(c.IssuedAt>>24), byte(c.IssuedAt>>16), byte(c.IssuedAt>>8), byte(c.IssuedAt))
	return b
}

// Verify checks the IDP signature over the credential body. The issuer's
// embedded public key makes the check self-contained.
func (c *Credential) Verify() error {
	if c == nil {
		return ErrBadCredential
	}
	kp, err := keys.FromPublicKey(c.IssuerPubKey)
	if err != nil {
		return ErrBadCredential
	}
	if kp.Address() != c.Issuer {
		return ErrBadCredential
	}
	if !kp.Verify(c.BodyBytes(), c.Signature) {
		return ErrBadCredential
	}
	return nil
}

// HasClaim reports whether the credential attests the given attribute.
func (c *Credential) HasClaim(key, value string) bool {
	if c == nil || c.Claims == nil {
		return false
	}
	return c.Claims[key] == value
}

// IDP is an accredited identity provider (SDD §9.2): it issues signed
// credentials binding claims to a holder address, and granular predicate
// credentials for ZK-free selective disclosure (§9.3).
type IDP struct {
	keys *keys.KeyPair
}

// NewIDP creates an IDP from its secp256k1 ECDSA keypair.
func NewIDP(kp *keys.KeyPair) *IDP { return &IDP{keys: kp} }

// Address returns the IDP's address; nodes accredit IDPs by address.
func (i *IDP) Address() hash.H256 { return i.keys.Address() }

// Issue attests claims for a holder address, signed by the IDP.
func (i *IDP) Issue(holder hash.H256, claims map[string]string) (*Credential, error) {
	cred := &Credential{
		Holder:       holder,
		Claims:       claims,
		Issuer:       i.keys.Address(),
		IssuerPubKey: i.keys.PublicKeyBytes(),
		IssuedAt:     types.Now(),
	}
	sig, err := i.keys.Sign(cred.BodyBytes())
	if err != nil {
		return nil, err
	}
	cred.Signature = sig
	return cred, nil
}

// IssuePredicate issues a credential attesting a single predicate — the
// ZK-free selective-disclosure primitive (SDD §9.3): the IDP verifies the
// underlying attribute (e.g. birthdate) and issues ONLY the derived claim
// (e.g. over18=true), so the attribute never leaves the IDP.
func (i *IDP) IssuePredicate(holder hash.H256, predicate string, attested bool) (*Credential, error) {
	return i.Issue(holder, map[string]string{predicate: fmt.Sprintf("%v", attested)})
}

// RequireIdentityWallet is the DApp regulation helper (SDD §9.4): it admits a
// message only when it carries a valid identity credential from an accredited
// IDP, bound to the declared holder. The node's admission policy calls it for
// processes with RequireIdentity set.
func RequireIdentityWallet(proof *types.IdentityProof, accredited map[hash.H256]struct{}) error {
	if proof == nil {
		return ErrNoIdentity
	}
	var cred Credential
	if err := json.Unmarshal(proof.Credential, &cred); err != nil {
		return ErrBadCredential
	}
	// The credential must be bound to the holder the proof declares (which
	// the admission policy further requires to equal the message's From).
	if cred.Holder != proof.Holder {
		return ErrBadCredential
	}
	if _, ok := accredited[cred.Issuer]; !ok {
		return ErrUnauthorizedIssuer
	}
	return cred.Verify()
}

// RequireAttribute is the selective-disclosure DApp gate (SDD §9.3, §11.5):
// it admits a message only when its credential attests the required
// attribute. The protocol verifies the credential cryptographically (the
// holder's proof has already passed RequireIdentityWallet); the DApp decides
// which attributes it accepts (I-DAPP-1). Returns types.ErrNoAttribute when
// the credential carries no such claim.
func RequireAttribute(proof *types.IdentityProof, attribute string) error {
	if proof == nil {
		return ErrNoIdentity
	}
	var cred Credential
	if err := json.Unmarshal(proof.Credential, &cred); err != nil {
		return ErrBadCredential
	}
	if err := cred.Verify(); err != nil {
		return err
	}
	if cred.Claims == nil {
		return types.ErrNoAttribute
	}
	if _, ok := cred.Claims[attribute]; !ok {
		return types.ErrNoAttribute
	}
	return nil
}

// RequireChildren is the DApp children-floor gate (SDD §11.5, I-DAPP-1): a
// DApp (e.g. a land-registry) declares a minimum verification dial and admits
// only transactions whose process meets it. Returns types.ErrChildrenTooFew
// when the dial is below the floor. The floor itself is a DApp decision; the
// protocol only enforces that the declared process dial satisfies it.
func RequireChildren(children uint8, min int) error {
	if int(children) < min {
		return types.ErrChildrenTooFew
	}
	return nil
}
