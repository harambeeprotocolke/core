// Addresses: Bitcoin-style P2PKH.
//
// An address is HASH160 = RIPEMD160(SHA256(public key)), rendered as
// Base58Check with version byte 0x00 — the same construction and the same
// leading '1' as a Bitcoin P2PKH address, so the strings look and behave like
// the ones people already know: 34 characters, typo-detecting checksum, no
// case ambiguity.
//
// # Why the 32-byte form is padded
//
// The engine keys everything by a 32-byte value (`hash.H256`): balances live at
// `bal:<hex>`, a message's `From` is 32 bytes, the stake vault keys bonds by
// 32 bytes. Changing that type would touch every process, log format and
// signature in the chain. Instead the 20-byte HASH160 occupies the LAST 20
// bytes and the first 12 are zero — a reserved namespace, so a padded address
// can never collide with a 32-byte hash that was not produced this way, and
// every existing key path keeps working unchanged.
//
// The wire/UI form is always Base58Check. The padded 64-hex form is an
// internal encoding (and accepted on input for compatibility), never what a
// user is shown.
package keys

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/ripemd160"

	"github.com/harambeeprotocolke/core/crypto/hash"
)

const (
	// AddressVersion is the Base58Check version byte. 0x00 is Bitcoin's
	// mainnet P2PKH version, which is why an address starts with '1'.
	AddressVersion byte = 0x00
	// AddressLen is the HASH160 length in bytes.
	AddressLen = 20
	// addressPad is how many zero bytes precede the hash inside hash.H256.
	addressPad = 32 - AddressLen
)

var (
	// ErrBadAddress is returned for any string that is not a well-formed
	// address in either accepted encoding.
	ErrBadAddress = errors.New("keys: invalid address")
	// ErrAddressChecksum is returned when a Base58Check address decodes but
	// its checksum does not match — the classic single-character typo.
	ErrAddressChecksum = errors.New("keys: address checksum mismatch")
)

// Address derives this keypair's on-chain address: HASH160 of its COMPRESSED
// public key (33 bytes — the form Bitcoin hashes for a P2PKH address),
// right-aligned in the engine's 32-byte key form. Format it with
// FormatAddress to get the "1…" string a user sees.
func (k *KeyPair) Address() hash.H256 {
	return AddressHash(k.PublicKeyBytes())
}

// AddressHash derives the 20-byte HASH160 of a public key, right-aligned in
// the 32-byte form the engine keys state by.
func AddressHash(pub []byte) hash.H256 {
	sum := sha256.Sum256(pub)
	r := ripemd160.New()
	r.Write(sum[:]) //nolint:errcheck // hash.Hash.Write never fails
	h := hash.H256{}
	copy(h[addressPad:], r.Sum(nil))
	return h
}

// IsAddress reports whether a 32-byte value is a padded address (leading 12
// bytes zero) rather than an arbitrary hash.
func IsAddress(a hash.H256) bool {
	for _, b := range a[:addressPad] {
		if b != 0 {
			return false
		}
	}
	return true
}

// FormatAddress renders an address as Base58Check. The zero-padded 32-byte form
// is what the engine stores; the string is what humans see.
func FormatAddress(a hash.H256) (string, error) {
	if !IsAddress(a) {
		return "", fmt.Errorf("%w: 32-byte value is not a padded HASH160", ErrBadAddress)
	}
	return encodeBase58Check(a[addressPad:]), nil
}

// MustFormatAddress is FormatAddress for values already known to be
// addresses (a KeyPair's own Address), where an error is a programming bug.
func MustFormatAddress(a hash.H256) string {
	s, err := FormatAddress(a)
	if err != nil {
		return hex.EncodeToString(a[:])
	}
	return s
}

// ParseAddress accepts an address in any of its encodings and returns the
// padded 32-byte form:
//
//   - Base58Check (the user-facing form; the checksum and version are checked)
//   - 40 hex characters (the bare HASH160)
//   - 64 hex characters (the padded internal form, which MUST have zero
//     leading bytes — otherwise it is not an address)
func ParseAddress(s string) (hash.H256, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return hash.H256{}, ErrBadAddress
	}
	switch len(s) {
	case 40:
		raw, err := hex.DecodeString(s)
		if err != nil {
			return hash.H256{}, ErrBadAddress
		}
		h := hash.H256{}
		copy(h[addressPad:], raw)
		return h, nil
	case 64:
		raw, err := hex.DecodeString(s)
		if err != nil {
			return hash.H256{}, ErrBadAddress
		}
		h := hash.H256{}
		copy(h[:], raw)
		if !IsAddress(h) {
			return hash.H256{}, fmt.Errorf("%w: not a padded HASH160", ErrBadAddress)
		}
		return h, nil
	}
	raw, err := decodeBase58Check(s)
	if err != nil {
		return hash.H256{}, err
	}
	h := hash.H256{}
	copy(h[addressPad:], raw)
	return h, nil
}

// CanonicalAddress returns the 64-hex internal form of an address string, so
// callers that key state by address accept Base58Check on the wire while still
// landing on one key per address. It returns an error for anything that is not
// an address, letting callers reject typos instead of writing a balance to a
// key nobody owns.
func CanonicalAddress(s string) (string, error) {
	a, err := ParseAddress(s)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(a[:]), nil
}

// ── Base58Check (Bitcoin's encoding) ──────────────────────────────────────
//
// Base58 drops the characters that are easy to confuse in print: 0 (zero),
// O (capital o), I (capital i) and l (lowercase L). The 4-byte checksum is the
// first four bytes of SHA256(SHA256(payload)), so a single mistyped character
// is caught before it becomes a payment to nowhere.

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

func encodeBase58Check(payload []byte) string {
	buf := make([]byte, 0, len(payload)+5)
	buf = append(buf, AddressVersion)
	buf = append(buf, payload...)
	sum := sha256.Sum256(buf)
	sum = sha256.Sum256(sum[:])
	buf = append(buf, sum[:4]...)
	return base58Encode(buf)
}

func decodeBase58Check(s string) ([]byte, error) {
	raw, err := base58Decode(s)
	if err != nil || len(raw) < 5 {
		return nil, ErrBadAddress
	}
	body, sum := raw[:len(raw)-4], raw[len(raw)-4:]
	got := sha256.Sum256(body)
	got = sha256.Sum256(got[:])
	if string(got[:4]) != string(sum) {
		return nil, ErrAddressChecksum
	}
	if body[0] != AddressVersion {
		return nil, fmt.Errorf("%w: version 0x%02x", ErrBadAddress, body[0])
	}
	payload := body[1:]
	if len(payload) != AddressLen {
		return nil, fmt.Errorf("%w: HASH160 length %d", ErrBadAddress, len(payload))
	}
	return payload, nil
}

func base58Encode(in []byte) string {
	x := new(big.Int).SetBytes(in)
	base := big.NewInt(58)
	zero := new(big.Int)
	mod := new(big.Int)
	var out []byte
	for x.Cmp(zero) > 0 {
		x.DivMod(x, base, mod)
		out = append(out, base58Alphabet[mod.Int64()])
	}
	// Every leading zero byte is one leading '1'.
	for _, b := range in {
		if b != 0 {
			break
		}
		out = append(out, base58Alphabet[0])
	}
	// The digits were produced least-significant first.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

func base58Decode(s string) ([]byte, error) {
	x := new(big.Int)
	base := big.NewInt(58)
	for _, r := range s {
		idx := strings.IndexRune(base58Alphabet, r)
		if idx < 0 {
			return nil, ErrBadAddress
		}
		x.Mul(x, base)
		x.Add(x, big.NewInt(int64(idx)))
	}
	decoded := x.Bytes()
	// Restore the leading zero bytes the alphabet's '1's encoded.
	ones := 0
	for _, r := range s {
		if r != '1' {
			break
		}
		ones++
	}
	out := make([]byte, ones+len(decoded))
	copy(out[ones:], decoded)
	return out, nil
}
