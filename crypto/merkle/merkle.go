// Package merkle implements the binary Merkle tree used for chunk data roots,
// state roots, and hashpath-style message linking. Hashing is SHA-256 over
// concatenated pairs (AO-compatible per the SDD, §5).
package merkle

import (
	"fmt"
	"sync"

	"github.com/harambeeprotocolke/core/crypto/hash"
)

// Proof is the set of sibling hashes needed to verify that a leaf belongs to a
// root, in order from the leaf toward the root.
type Proof struct {
	// Index is the leaf position (0-based) the proof was built for.
	Index int
	// Siblings holds the sibling hash at each level, leaf-to-root.
	Siblings []hash.H256
}

// Tree is an immutable binary Merkle tree over a fixed leaf set.
type Tree struct {
	levels [][]hash.H256
}

// IncrementalTree is a binary Merkle tree that supports O(log n) updates.
// When a key changes, only the path from that leaf to the root is recomputed,
// not the entire tree.
type IncrementalTree struct {
	levels [][]hash.H256
	mu     sync.RWMutex
}

// NewIncrementalTree builds an incremental Merkle tree over leaves.
func NewIncrementalTree(leaves []hash.H256) *IncrementalTree {
	t := &IncrementalTree{}
	t.levels = t.buildLevels(leaves)
	return t
}

func (t *IncrementalTree) buildLevels(leaves []hash.H256) [][]hash.H256 {
	if len(leaves) == 0 {
		return nil
	}
	padded := leaves
	nextPow2 := 1
	for nextPow2 < len(leaves) {
		nextPow2 *= 2
	}
	if nextPow2 > len(leaves) {
		padded = make([]hash.H256, nextPow2)
		copy(padded, leaves)
		last := leaves[len(leaves)-1]
		for i := len(leaves); i < nextPow2; i++ {
			padded[i] = last
		}
	}
	levels := [][]hash.H256{padded}
	cur := padded
	for len(cur) > 1 {
		next := make([]hash.H256, len(cur)/2)
		for i := 0; i < len(cur); i += 2 {
			next[i/2] = hash.HashPair(cur[i], cur[i+1])
		}
		levels = append(levels, next)
		cur = next
	}
	return levels
}

// Update replaces the leaf at index and recomputes only the path to the root.
// O(log n) instead of O(n) for a full rebuild.
func (t *IncrementalTree) Update(index int, newLeaf hash.H256) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.levels) == 0 || index < 0 || index >= len(t.levels[0]) {
		return
	}
	t.levels[0][index] = newLeaf
	idx := index
	for level := 0; level < len(t.levels)-1; level++ {
		siblingIdx := idx ^ 1
		left := t.levels[level][idx&^1]
		right := t.levels[level][siblingIdx]
		if idx%2 == 0 {
			t.levels[level+1][idx/2] = hash.HashPair(left, right)
		} else {
			t.levels[level+1][idx/2] = hash.HashPair(right, left)
		}
		idx /= 2
	}
}

// Root returns the current Merkle root.
func (t *IncrementalTree) Root() hash.H256 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if len(t.levels) == 0 || len(t.levels[0]) == 0 {
		return hash.H256{}
	}
	return t.levels[len(t.levels)-1][0]
}

// Proof computes the verification path for a leaf.
func (t *IncrementalTree) Proof(index int) (Proof, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if len(t.levels) == 0 {
		return Proof{}, fmt.Errorf("merkle: empty tree")
	}
	if index < 0 || index >= len(t.levels[0]) {
		return Proof{}, fmt.Errorf("merkle: leaf index %d out of range", index)
	}
	proof := Proof{Index: index}
	idx := index
	for level := 0; level < len(t.levels)-1; level++ {
		sibling := idx ^ 1
		proof.Siblings = append(proof.Siblings, t.levels[level][sibling])
		idx /= 2
	}
	return proof, nil
}

// New builds a Merkle tree over the given leaves. The zero-value leaf count is
// allowed and yields a zero root. A non power-of-two leaf count is padded by
// duplicating the last leaf (Bitcoin/AO convention).
func New(leaves []hash.H256) *Tree {
	if len(leaves) == 0 {
		return &Tree{}
	}
	// Pad to a power of two by duplicating the last leaf.
	padded := leaves
	nextPow2 := 1
	for nextPow2 < len(leaves) {
		nextPow2 *= 2
	}
	if nextPow2 > len(leaves) {
		padded = make([]hash.H256, nextPow2)
		copy(padded, leaves)
		last := leaves[len(leaves)-1]
		for i := len(leaves); i < nextPow2; i++ {
			padded[i] = last
		}
	}

	levels := [][]hash.H256{padded}
	cur := padded
	for len(cur) > 1 {
		next := make([]hash.H256, len(cur)/2)
		for i := 0; i < len(cur); i += 2 {
			next[i/2] = hash.HashPair(cur[i], cur[i+1])
		}
		levels = append(levels, next)
		cur = next
	}
	return &Tree{levels: levels}
}

// Root returns the Merkle root. The zero value (all-zero hash) for empty trees.
func (t *Tree) Root() hash.H256 {
	if t == nil || len(t.levels) == 0 || len(t.levels[0]) == 0 {
		return hash.H256{}
	}
	return t.levels[len(t.levels)-1][0]
}

// Proof computes the verification path for the leaf at index.
func (t *Tree) Proof(index int) (Proof, error) {
	if t == nil || len(t.levels) == 0 {
		return Proof{}, fmt.Errorf("merkle: empty tree")
	}
	if index < 0 || index >= len(t.levels[0]) {
		return Proof{}, fmt.Errorf("merkle: leaf index %d out of range (0..%d)", index, len(t.levels[0])-1)
	}
	proof := Proof{Index: index}
	idx := index
	for level := 0; level < len(t.levels)-1; level++ {
		sibling := idx ^ 1
		proof.Siblings = append(proof.Siblings, t.levels[level][sibling])
		idx /= 2
	}
	return proof, nil
}

// Verify checks that leaf at proof.Index hashes up to root via the proof
// siblings.
func Verify(root hash.H256, leaf hash.H256, proof Proof) bool {
	cur := leaf
	idx := proof.Index
	for _, sibling := range proof.Siblings {
		if idx%2 == 0 {
			cur = hash.HashPair(cur, sibling)
		} else {
			cur = hash.HashPair(sibling, cur)
		}
		idx /= 2
	}
	return cur == root
}
