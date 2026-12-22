// Package crypto's erasure layer: Reed-Solomon redundancy and data
// availability sampling (SDD v3.0 §5.4). Data is split into k data shards
// plus m-k parity shards, so any k of the m shards reconstruct the original.
// Sampling with ~30 random shards detects a node withholding 50% of shards
// with probability > 1 - 0.5^30.
package crypto

import (
	"bytes"
	"fmt"
	"math/rand"

	"github.com/klauspost/reedsolomon"
)

// ErasureEncode splits data into k data shards plus m-k parity shards
// (Reed-Solomon, §5.4). Returns m shards; any k of them reconstruct the
// data.
func ErasureEncode(data []byte, k, m int) ([][]byte, error) {
	if k <= 0 || m <= k {
		return nil, fmt.Errorf("crypto: erasure k=%d m=%d invalid (need 0 < k < m)", k, m)
	}
	enc, err := reedsolomon.New(k, m-k)
	if err != nil {
		return nil, fmt.Errorf("crypto: reedsolomon new: %w", err)
	}
	shards, err := enc.Split(data)
	if err != nil {
		return nil, fmt.Errorf("crypto: erasure split: %w", err)
	}
	if err := enc.Encode(shards); err != nil {
		return nil, fmt.Errorf("crypto: erasure encode: %w", err)
	}
	return shards, nil
}

// ErasureDecode reconstructs the original data (of size originalSize) from
// any k (or more) of the m shards. Missing shards may be nil; at least k
// non-nil shards must be present. The original size is needed to trim the
// padding Reed-Solomon adds to the final shard.
func ErasureDecode(shards [][]byte, k, originalSize int) ([]byte, error) {
	if k <= 0 || originalSize < 0 {
		return nil, fmt.Errorf("crypto: erasure k=%d size=%d invalid", k, originalSize)
	}
	enc, err := reedsolomon.New(k, len(shards)-k)
	if err != nil {
		return nil, fmt.Errorf("crypto: reedsolomon new: %w", err)
	}
	if err := enc.Reconstruct(shards); err != nil {
		return nil, fmt.Errorf("crypto: erasure reconstruct: %w", err)
	}
	// After reconstruction every shard is present at the padded size; the
	// padded data size is shardSize × k. Trim to originalSize.
	var out bytes.Buffer
	padded := len(shards[0]) * k
	if err := enc.Join(&out, shards, padded); err != nil {
		return nil, fmt.Errorf("crypto: erasure join: %w", err)
	}
	joined := out.Bytes()
	if len(joined) < originalSize {
		return nil, fmt.Errorf("crypto: erasure joined %d bytes, want %d", len(joined), originalSize)
	}
	return joined[:originalSize], nil
}

// SampleAvailability requests `samples` random shards of `total`; if all are
// retrievable it declares the data available. A node withholding half the
// shards is caught with overwhelming probability at 30 samples (§5.4).
func SampleAvailability(fetch func(shardIndex int) ([]byte, error), total, samples int) (bool, error) {
	for i := 0; i < samples; i++ {
		idx := rand.Intn(total)
		if _, err := fetch(idx); err != nil {
			return false, nil
		}
	}
	return true, nil
}
