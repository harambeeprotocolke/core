package econ

import (
	"encoding/binary"

	"github.com/harambeeprotocolke/core/crypto/hash"
)

// Anonymous anti-abuse fallback (plan 3.7.2).
//
// When an unauthenticated caller exhausts its bucket, it may still earn a
// read by solving a small proof-of-work over a node-issued challenge. This is
// deliberately NOT a substitute for the identity ladder: it costs the node
// nothing to verify and costs the caller CPU, which is exactly the trade when
// there is no wallet and no gateway to bill.

// HashcashValid reports whether nonce solves challenge at the given
// difficulty, measured in leading zero BITS of BLAKE3(challenge || nonce).
// Difficulty 0 is trivially valid; callers should demand >= 16 in practice.
func HashcashValid(challenge []byte, nonce uint64, bits uint) bool {
	if bits == 0 {
		return true
	}
	if bits > 256 {
		return false
	}
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], nonce)
	buf := make([]byte, 0, len(challenge)+8)
	buf = append(buf, challenge...)
	buf = append(buf, n[:]...)
	sum := hash.Sum256(buf)
	zeros := 0
	for _, b := range sum {
		if b == 0 {
			zeros += 8
			if zeros >= int(bits) {
				return true
			}
			continue
		}
		for i := 7; i >= 0; i-- {
			if b&(1<<uint(i)) != 0 {
				zeros += 7 - i
				return zeros >= int(bits)
			}
		}
	}
	return zeros >= int(bits)
}
