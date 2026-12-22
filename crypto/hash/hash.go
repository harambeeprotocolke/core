// Package hash provides the Harambee hashing primitives: BLAKE3 for general
// hashing and SHA-256 for Merkle/hashpath compatibility (AO-style).
package hash

import (
	"crypto/sha256"

	"github.com/zeebo/blake3"
)

// H256 is a 32-byte hash.
type H256 = [32]byte

// Sum256 returns the BLAKE3 hash of data.
func Sum256(data []byte) H256 {
	return blake3.Sum256(data)
}

// SumSHA256 returns the SHA-256 hash of data.
func SumSHA256(data []byte) H256 {
	return sha256.Sum256(data)
}

// HashPair hashes two 32-byte nodes into one, using SHA-256 over the
// concatenation (Merkle/hashpath convention, AO-compatible).
func HashPair(left, right H256) H256 {
	var buf [64]byte
	copy(buf[:32], left[:])
	copy(buf[32:], right[:])
	return sha256.Sum256(buf[:])
}
