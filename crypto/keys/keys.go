// Package keys implements Harambee identity: secp256k1 ECDSA keypairs,
// signing, and verification — the same curve and signature construction
// Bitcoin uses.
//
// # Why secp256k1
//
// The chain speaks Bitcoin-shaped keys end to end: an address is
// RIPEMD160(SHA256(compressed public key)) rendered as Base58Check (see
// address.go), and the signature over a message is a compact 64-byte
// r‖s ECDSA signature over SHA-256(message) with a low-S canonical form
// (BIP-62 — the same malleability rule Bitcoin enforces). A Bitcoin wallet's
// mental model therefore applies without translation: one key, one address,
// one signature scheme.
//
// # The trade-off, stated plainly
//
// ECDSA over secp256k1 is NOT post-quantum. The previous scheme (ML-DSA-44,
// a lattice signature) resisted a quantum adversary; this one does not. That is a deliberate,
// requested change, and it is the one place where Harambee's security posture
// is weaker than it was. If post-quantum resistance is wanted later without
// changing addresses, the migration path is a new address version byte and a
// second signature field, not a silent swap: existing signatures must keep
// verifying for a chain to remain replayable.
//
// # Determinism
//
// Signing is RFC 6979 deterministic: the same key and message always produce
// the same signature, so a re-signed log is byte-identical and a signed payload
// can be compared without a nonce. S is normalised to the lower half of the
// curve order so a signature has exactly one valid encoding.
package keys

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// PublicKeySize is the COMPRESSED secp256k1 public key size in bytes (the
// form Bitcoin hashes into a P2PKH address).
const PublicKeySize = 33

// PrivateKeySize is the secp256k1 private key size in bytes (32).
const PrivateKeySize = 32

// SignatureSize is the compact ECDSA signature size: r‖s, 32 bytes each.
const SignatureSize = 64

// KeyPair is a secp256k1 keypair. The zero value is not usable.
type KeyPair struct {
	pub  *secp256k1.PublicKey
	priv *secp256k1.PrivateKey
}

// Generate creates a fresh secp256k1 keypair from a cryptographically secure
// random source.
func Generate(rng io.Reader) (*KeyPair, error) {
	if rng == nil {
		rng = rand.Reader
	}
	priv, err := secp256k1.GeneratePrivateKeyFromRand(rng)
	if err != nil {
		return nil, fmt.Errorf("secp256k1 generate: %w", err)
	}
	return &KeyPair{pub: priv.PubKey(), priv: priv}, nil
}

// FromPublicKey reconstructs a verification-only keypair from a compressed
// (33-byte) or uncompressed (65-byte) public key.
func FromPublicKey(pubBytes []byte) (*KeyPair, error) {
	if len(pubBytes) != PublicKeySize && len(pubBytes) != 65 {
		return nil, fmt.Errorf("secp256k1: public key must be 33 or 65 bytes, got %d", len(pubBytes))
	}
	pub, err := secp256k1.ParsePubKey(pubBytes)
	if err != nil {
		return nil, fmt.Errorf("secp256k1 parse pub: %w", err)
	}
	return &KeyPair{pub: pub}, nil
}

// FromPrivateKey reconstructs a full keypair from raw private key bytes. The
// public key is derived from the private key — secp256k1 defines the mapping,
// so no separate public key bytes are needed.
func FromPrivateKey(privBytes []byte) (*KeyPair, error) {
	if len(privBytes) != PrivateKeySize {
		return nil, fmt.Errorf("secp256k1: private key must be %d bytes, got %d", PrivateKeySize, len(privBytes))
	}
	priv := secp256k1.PrivKeyFromBytes(privBytes)
	if priv.Key.IsZero() {
		return nil, errors.New("keys: private key is zero")
	}
	return &KeyPair{pub: priv.PubKey(), priv: priv}, nil
}

// PublicKeyBytes returns the compressed public key.
func (k *KeyPair) PublicKeyBytes() []byte {
	if k == nil || k.pub == nil {
		return nil
	}
	return k.pub.SerializeCompressed()
}

// PrivateKeyBytes returns the raw private key. Callers must treat this as
// secret material.
func (k *KeyPair) PrivateKeyBytes() []byte {
	if k == nil || k.priv == nil {
		return nil
	}
	return k.priv.Serialize()
}

// Sign signs SHA-256(message) and returns a compact 64-byte r‖s signature with
// a low-S canonical form (BIP-62).
func (k *KeyPair) Sign(message []byte) ([]byte, error) {
	if k == nil || k.priv == nil {
		return nil, errors.New("keys: cannot sign without a private key")
	}
	digest := sha256.Sum256(message)
	// SignCompact returns [recovery-header, r(32), s(32)]; the header is only
	// useful for public-key recovery, which this chain never does — the
	// sender's public key travels in the message.
	compact := ecdsa.SignCompact(k.priv, digest[:], true) // RFC 6979 deterministic
	return canonicalSig(compact[1:]), nil
}

// Verify checks a compact signature over SHA-256(message).
//
// High-S signatures are accepted: they are cryptographically valid, and a
// verifier that refused them would reject anything signed by an older or
// foreign signer. Canonical form is enforced at SIGNING time, where this chain
// controls the output.
func (k *KeyPair) Verify(message, signature []byte) bool {
	if k == nil || k.pub == nil || len(signature) != SignatureSize {
		return false
	}
	digest := sha256.Sum256(message)
	var r, s secp256k1.ModNScalar
	if r.SetByteSlice(signature[:32]) || s.SetByteSlice(signature[32:]) {
		return false // a value at or above the curve order is not a scalar
	}
	if r.IsZero() || s.IsZero() {
		return false
	}
	return ecdsa.NewSignature(&r, &s).Verify(digest[:], k.pub)
}

// canonicalSig returns the low-S form of a compact signature (BIP-62). ECDSA
// yields (r, s) and (r, n−s) as equally valid signatures for one message; only
// one encoding should ever leave this package, or the same transaction could be
// re-signed into a different byte string and a hash-addressed log would have
// two ids for one fact.
func canonicalSig(sig []byte) []byte {
	out := make([]byte, len(sig))
	copy(out, sig)
	s := new(big.Int).SetBytes(out[32:])
	half := new(big.Int).Rsh(secp256k1.S256().N, 1)
	if s.Cmp(half) > 0 {
		s.Sub(secp256k1.S256().N, s)
		// Left-pad to 32 bytes.
		b := s.Bytes()
		for i := range out[32:] {
			out[32+i] = 0
		}
		copy(out[32+(32-len(b)):], b)
	}
	return out
}

// BatchVerify verifies multiple signatures in parallel. Returns a slice of
// booleans indicating which signatures are valid.
func BatchVerify(keys []*KeyPair, messages, signatures [][]byte) []bool {
	n := len(keys)
	if n == 0 {
		return nil
	}
	results := make([]bool, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx] = keys[idx].Verify(messages[idx], signatures[idx])
		}(i)
	}
	wg.Wait()
	return results
}

// SigningContext caches per-key signing state. secp256k1 signing takes no
// per-message setup, so the context exists purely to keep the call sites that
// pre-compute state (SDD §5.1) working.
type SigningContext struct {
	key    *KeyPair
	mu     sync.Mutex
	cached bool
}

// NewSigningContext creates a signing context for a key.
func NewSigningContext(key *KeyPair) *SigningContext {
	if key == nil || key.priv == nil {
		return nil
	}
	return &SigningContext{key: key, cached: true}
}

// Sign signs a message using the context's key.
func (sc *SigningContext) Sign(message []byte) ([]byte, error) {
	if sc == nil || sc.key == nil {
		return nil, errors.New("keys: nil signing context")
	}
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return sc.key.Sign(message)
}

// AmortizedBatchSign signs multiple messages with one key. ECDSA has no
// expensive per-message setup to amortize (unlike a lattice scheme's matrix
// expansion), so this is a bounded-parallelism loop; the name is kept because
// callers and docs refer to it.
func AmortizedBatchSign(key *KeyPair, messages [][]byte) ([][]byte, error) {
	return BatchSign(key, messages, 4)
}

// ParallelSign signs messages concurrently, one goroutine each.
func ParallelSign(key *KeyPair, messages [][]byte) ([][]byte, error) {
	if key == nil || key.priv == nil {
		return nil, errors.New("keys: cannot sign without a private key")
	}
	n := len(messages)
	if n == 0 {
		return nil, nil
	}
	signatures := make([][]byte, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			signatures[idx], errs[idx] = key.Sign(messages[idx])
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return signatures, nil
}

// BatchSign signs a batch of messages with bounded parallelism — the
// production signing path for high-throughput nodes.
func BatchSign(key *KeyPair, messages [][]byte, workers int) ([][]byte, error) {
	if key == nil || key.priv == nil {
		return nil, errors.New("keys: cannot sign without a private key")
	}
	n := len(messages)
	if n == 0 {
		return nil, nil
	}
	if workers <= 0 {
		workers = 4
	}
	if workers > n {
		workers = n
	}
	signatures := make([][]byte, n)
	errs := make([]error, n)

	var wg sync.WaitGroup
	msgsPerWorker := (n + workers - 1) / workers
	for w := 0; w < workers; w++ {
		start := w * msgsPerWorker
		end := start + msgsPerWorker
		if end > n {
			end = n
		}
		if start >= n {
			break
		}
		wg.Add(1)
		go func(s, e int) {
			defer wg.Done()
			for i := s; i < e; i++ {
				signatures[i], errs[i] = key.Sign(messages[i])
			}
		}(start, end)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return signatures, nil
}
