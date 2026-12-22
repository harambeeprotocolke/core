// Package smt implements the authenticated state dictionary that replaces the
// sorted-key rebuild in state.Index (see progress §18.52).
//
// The previous construction built a Merkle root over leaves ORDERED BY SORTED
// KEY, so a key's leaf position was its rank in the key set: inserting one key
// renumbered every later leaf and the whole root had to be rebuilt. Its cost
// was O(K log K) per commit in the size of the state — 2.1 s per commit at 1 M
// keys, and unbounded beyond that.
//
// This package addresses leaves by the BITS OF sha256(key) instead of by
// position, which gives three properties the old construction could not:
//
//   - The root is a pure function of the (key, value) set: independent of
//     insertion order, of history, and of which log subset a node replayed.
//   - A write touches one root path: O(log n) hashes, never a rebuild.
//   - Versions are immutable and path-copied, so a snapshot is O(1) — hold the
//     root pointer. Old roots stay readable (MVCC), which is exactly what the
//     commit freshness check and proof-carrying reads need.
//
// The tree is a COMPRESSED binary sparse Merkle tree: a subtree containing a
// single key is stored as one leaf carrying its full 256-bit path, not as 256
// single-child branches. Compression does not change the root — an empty child
// hashes as 32 zero bytes — so the root is identical to the fully materialized
// 256-level tree (TestMatchesUncompressedReference checks exactly this) while
// node count stays O(n) instead of O(256·n).
//
// Hashing is domain-separated to make leaf/branch confusion impossible:
//
//	leaf   = sha256(0x00 || keyHash || valueHash)
//	branch = sha256(0x01 || leftHash || rightHash)      (empty child = 0x00…00)
//
// Cost per Put is depth(root path) hashes: ~20 at 1 M keys, ~30 at 1 B keys.
// Nothing in Put is proportional to the number of keys.
package smt

import (
	"crypto/sha256"
	"errors"
	"sort"

	"github.com/harambeeprotocolke/core/crypto/hash"
)

// Hash is a 32-byte digest. Aliased to the codebase's type so roots compare
// directly with scp.StateRoot / types.ExecutionLog.ExecRoot.
type Hash = hash.H256

const (
	// maxDepth is the bit length of a key hash: every key path is 256 bits.
	maxDepth = 256

	leafTag   = byte(0x00)
	branchTag = byte(0x01)
)

// zeroHash is the root of an empty subtree, and of the empty tree.
var zeroHash Hash

// ErrEmptyTree is returned by Prove on a tree with no keys.
var ErrEmptyTree = errors.New("smt: empty tree")

// node is a tree node. Exactly one layout is live per node: a leaf carries
// path/key/value, a branch carries left/right. hash is cached for both.
//
// A node carries NO depth field: a node's slot depth is its position in the
// tree. That is what makes collapsing a single-key subtree O(1) on delete —
// the subtree can simply be re-anchored one level up because nothing inside it
// records where it used to sit.
type node struct {
	leaf bool

	// leaf
	path  Hash // sha256(key): the leaf's full 256-bit address
	key   []byte
	value []byte
	vhash Hash // sha256(value)

	// branch
	left  *node
	right *node

	hash Hash
}

// Tree is one immutable version of the dictionary. Every mutating method
// returns a new Tree and leaves the receiver untouched, so concurrent readers
// of an old root never need a lock and a snapshot costs nothing.
type Tree struct {
	root *node
	size int
}

// New returns the empty tree.
func New() *Tree { return &Tree{} }

// Root returns the 32-byte state root of this version. O(1).
func (t *Tree) Root() Hash {
	if t == nil || t.root == nil {
		return zeroHash
	}
	return t.root.hash
}

// Size returns the number of keys in this version. O(1).
func (t *Tree) Size() int {
	if t == nil {
		return 0
	}
	return t.size
}

// Snapshot returns this version. It exists to make the O(1) snapshot contract
// explicit at call sites: snapshots share structure and are never copied.
func (t *Tree) Snapshot() *Tree { return t }

// Put returns a new version with key set to value.
//
// Path copying allocates only the nodes on the root path, so a Put is
// O(log n) allocations and O(log n) hashes, independent of the number of keys.
func (t *Tree) Put(key, value []byte) *Tree {
	hk := sha256.Sum256(key)
	vh := sha256.Sum256(value)
	root := putNode(t.rootOrNil(), hk, key, value, vh, 0)
	size := t.Size()
	if !containsKey(t.root, hk) {
		size++
	}
	return &Tree{root: root, size: size}
}

// Delete returns a new version without key. Absent keys are a no-op.
func (t *Tree) Delete(key []byte) *Tree {
	hk := sha256.Sum256(key)
	if !containsKey(t.root, hk) {
		return t
	}
	root := deleteNode(t.rootOrNil(), hk, 0)
	return &Tree{root: root, size: t.Size() - 1}
}

// Get returns the value stored for key in this version.
func (t *Tree) Get(key []byte) ([]byte, bool) {
	if t == nil || t.root == nil {
		return nil, false
	}
	hk := sha256.Sum256(key)
	n := t.root
	d := 0
	for n != nil {
		if n.leaf {
			if n.path == hk {
				return n.value, true
			}
			return nil, false
		}
		if bitOf(&hk, d) == 0 {
			n = n.left
		} else {
			n = n.right
		}
		d++
	}
	return nil, false
}

// ForEach visits every key/value in the version. This is the one O(n)
// operation in the package, and deliberately named so it cannot be mistaken
// for a constant-time accessor: enumerating n keys costs n.
func (t *Tree) ForEach(fn func(key, value []byte) bool) {
	if t == nil || t.root == nil {
		return
	}
	stack := []*node{t.root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n.leaf {
			if !fn(n.key, n.value) {
				return
			}
			continue
		}
		if n.right != nil {
			stack = append(stack, n.right)
		}
		if n.left != nil {
			stack = append(stack, n.left)
		}
	}
}

// Keys returns every key in sorted order. O(n log n) — an enumeration, not a
// state operation; callers that need per-key access use Get.
func (t *Tree) Keys() [][]byte {
	keys := make([][]byte, 0, t.Size())
	t.ForEach(func(k, _ []byte) bool {
		keys = append(keys, k)
		return true
	})
	sort.Slice(keys, func(i, j int) bool { return string(keys[i]) < string(keys[j]) })
	return keys
}

func (t *Tree) rootOrNil() *node {
	if t == nil {
		return nil
	}
	return t.root
}

// ---------------------------------------------------------------------------
// node construction
// ---------------------------------------------------------------------------

func newLeaf(hk Hash, key, value []byte, vh Hash) *node {
	return &node{
		leaf:  true,
		path:  hk,
		key:   append([]byte(nil), key...),
		value: append([]byte(nil), value...),
		vhash: vh,
		hash:  leafHash(&hk, &vh),
	}
}

func newBranch(left, right *node) *node {
	n := &node{left: left, right: right}
	n.hash = branchHash(left, right)
	return n
}

func leafHash(hk, vh *Hash) Hash {
	var buf [1 + 32 + 32]byte
	buf[0] = leafTag
	copy(buf[1:], hk[:])
	copy(buf[33:], vh[:])
	return sha256.Sum256(buf[:])
}

func branchHash(left, right *node) Hash {
	var buf [1 + 32 + 32]byte
	buf[0] = branchTag
	if left != nil {
		copy(buf[1:], left.hash[:])
	}
	if right != nil {
		copy(buf[33:], right.hash[:])
	}
	return sha256.Sum256(buf[:])
}

func hashOf(n *node) Hash {
	if n == nil {
		return zeroHash
	}
	return n.hash
}

// ---------------------------------------------------------------------------
// structure
// ---------------------------------------------------------------------------

func bitOf(h *Hash, d int) int {
	return int(h[d>>3]>>(7-uint(d&7))) & 1
}

// firstDiff returns the first bit index >= from where a and b differ. Callers
// guarantee a != b, so it always finds one.
func firstDiff(a, b *Hash, from int) int {
	for d := from; d < maxDepth; d++ {
		if bitOf(a, d) != bitOf(b, d) {
			return d
		}
	}
	return maxDepth
}

func containsKey(n *node, hk Hash) bool {
	if n == nil {
		return false
	}
	d := 0
	for n != nil {
		if n.leaf {
			return n.path == hk
		}
		if bitOf(&hk, d) == 0 {
			n = n.left
		} else {
			n = n.right
		}
		d++
	}
	return false
}

// putNode returns the subtree at slot (depth d) with key inserted. The node is
// never mutated: branches on the path are copied, subtrees off the path are
// shared between versions.
func putNode(n *node, hk Hash, key, value []byte, vh Hash, d int) *node {
	if n == nil {
		return newLeaf(hk, key, value, vh)
	}
	if n.leaf {
		if n.path == hk {
			return newLeaf(hk, key, value, vh)
		}
		// Two distinct keys now share this slot: split at the first bit they
		// disagree on and hang both leaves below the split.
		db := firstDiff(&n.path, &hk, d)
		var l, r *node
		if bitOf(&n.path, db) == 0 {
			l = newLeaf(n.path, n.key, n.value, n.vhash)
			r = newLeaf(hk, key, value, vh)
		} else {
			l = newLeaf(hk, key, value, vh)
			r = newLeaf(n.path, n.key, n.value, n.vhash)
		}
		cur := newBranch(l, r)
		// Compress the shared prefix: single-child branches from d to db-1.
		// These hash exactly as the fully materialized tree would, because the
		// missing child is the zero hash.
		for dd := db - 1; dd >= d; dd-- {
			if bitOf(&hk, dd) == 0 {
				cur = newBranch(cur, nil)
			} else {
				cur = newBranch(nil, cur)
			}
		}
		return cur
	}
	// Branch: copy it, replace one child, rehash.
	nn := *n
	if bitOf(&hk, d) == 0 {
		nn.left = putNode(n.left, hk, key, value, vh, d+1)
	} else {
		nn.right = putNode(n.right, hk, key, value, vh, d+1)
	}
	nn.hash = branchHash(nn.left, nn.right)
	return &nn
}

// deleteNode removes hk and returns the new subtree for slot depth d.
//
// The shape rule is the same one insert produces: a subtree holding exactly one
// key is a LEAF, a subtree holding two or more is a branch. So when a branch
// loses a child, a surviving leaf collapses up to this slot (O(1) — leaves
// carry no depth), while a surviving branch stays put and rehashes with the
// zero sibling. Getting this wrong is not cosmetic: a root that depends on how
// a key was deleted is history-dependent, and two nodes that reached the same
// key set by different paths would disagree.
func deleteNode(n *node, hk Hash, d int) *node {
	if n == nil {
		return nil
	}
	if n.leaf {
		if n.path == hk {
			return nil
		}
		return n
	}
	nn := *n
	if bitOf(&hk, d) == 0 {
		nn.left = deleteNode(n.left, hk, d+1)
	} else {
		nn.right = deleteNode(n.right, hk, d+1)
	}
	switch {
	case nn.left == nil && nn.right == nil:
		return nil
	case nn.left == nil && nn.right.leaf:
		return nn.right
	case nn.right == nil && nn.left.leaf:
		return nn.left
	}
	nn.hash = branchHash(nn.left, nn.right)
	return &nn
}

// ---------------------------------------------------------------------------
// proofs
// ---------------------------------------------------------------------------

// Proof is a membership or non-membership witness for one key against a root.
// It is O(log n) hashes: 20 siblings at 1 M keys, 30 at 1 B keys.
type Proof struct {
	Key       []byte
	Present   bool
	Value     []byte
	Root      Hash
	LeafDepth uint8
	Siblings  []Hash // siblings from depth LeafDepth-1 down to depth 0

	// When Present is false the slot at LeafDepth may be empty (OccupantPath
	// nil) or occupied by a different key, which must be revealed for the
	// verifier to rebuild the root. Only its path and value hash are
	// disclosed, never the value.
	OccupantPath  *Hash
	OccupantValue *Hash
}

// Prove returns the witness for key against this version's root.
func (t *Tree) Prove(key []byte) (*Proof, error) {
	if t == nil || t.root == nil {
		return nil, ErrEmptyTree
	}
	hk := sha256.Sum256(key)
	p := &Proof{Key: append([]byte(nil), key...), Root: t.Root()}
	n := t.root
	d := 0
	var down []Hash // siblings, top-down
	for {
		if n == nil {
			p.LeafDepth = uint8(d)
			break
		}
		if n.leaf {
			p.LeafDepth = uint8(d)
			if n.path == hk {
				p.Present = true
				p.Value = append([]byte(nil), n.value...)
			} else {
				pth, vh := n.path, n.vhash
				p.OccupantPath, p.OccupantValue = &pth, &vh
			}
			break
		}
		b := bitOf(&hk, d)
		if b == 0 {
			down = append(down, hashOf(n.right))
			n = n.left
		} else {
			down = append(down, hashOf(n.left))
			n = n.right
		}
		d++
	}
	p.Siblings = make([]Hash, len(down))
	for i := range down {
		p.Siblings[len(down)-1-i] = down[i]
	}
	return p, nil
}

// Verify reports whether the proof reconstructs root. It needs no state and no
// trust in the serving node.
func Verify(p *Proof, root Hash) bool {
	if p == nil {
		return false
	}
	hk := sha256.Sum256(p.Key)
	var h Hash
	switch {
	case p.Present:
		vh := sha256.Sum256(p.Value)
		h = leafHash(&hk, &vh)
	case p.OccupantPath != nil:
		if p.OccupantValue == nil || *p.OccupantPath == hk {
			return false // occupied by the requested key: membership was available
		}
		h = leafHash(p.OccupantPath, p.OccupantValue)
	default:
		h = zeroHash
	}
	for i, s := range p.Siblings {
		depth := int(p.LeafDepth) - 1 - i
		if depth < 0 {
			return false
		}
		if bitOf(&hk, depth) == 0 {
			h = hashFromHashes(h, s)
		} else {
			h = hashFromHashes(s, h)
		}
	}
	return h == root
}

func hashFromHashes(left, right Hash) Hash {
	var buf [1 + 32 + 32]byte
	buf[0] = branchTag
	copy(buf[1:], left[:])
	copy(buf[33:], right[:])
	return sha256.Sum256(buf[:])
}
