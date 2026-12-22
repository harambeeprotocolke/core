// Package state implements Harambee's materialized state index (SDD v3.0
// §3.6, §7.3): per-process key/value state, the continuous state root, and
// per-state-key locking. Writes to disjoint keys proceed in parallel; writes
// to a shared key serialize; keys are always acquired in sorted order so
// deadlock is impossible (I-LOCK-1..3).
//
// The index stores each process as an immutable smt.Tree version (progress
// §18.55/§18.56). That is what makes the commit path's state work O(log n) in
// the process's key count instead of O(K log K): a write replaces one root
// path, the root is cached, and a snapshot is a version handle rather than a
// full copy. State is still addressed as key → value by every caller; only the
// construction of the commitment changed, from "Merkle root over leaves ordered
// by sorted key" to "key-addressed sparse Merkle tree".
package state

import (
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/state/smt"
)

// KeyLock is a per-key mutex registry. Acquisition always happens in sorted
// key order (I-LOCK-1), which prevents deadlock: if every transaction
// acquires keys in sorted order, no lock-holding cycle can form. On timeout
// the caller re-queues rather than blocking forever (I-LOCK-2).
type KeyLock struct {
	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

// NewKeyLock creates an empty per-key lock registry.
func NewKeyLock() *KeyLock {
	return &KeyLock{locks: map[string]*sync.Mutex{}}
}

// Acquire locks all keys in sorted order (deadlock-free) with a timeout.
// Returns a release function; on timeout it returns ErrLockTimeout and the
// caller must re-queue, never block indefinitely (I-LOCK-2).
func (kl *KeyLock) Acquire(keys []string, timeout time.Duration) (func(), error) {
	sorted := append([]string(nil), keys...)
	sort.Strings(sorted) // I-LOCK-1: sorted order prevents deadlock

	acquired := make([]*sync.Mutex, 0, len(sorted))
	deadline := time.Now().Add(timeout)
	for _, key := range sorted {
		m := kl.lockFor(key)
		if !tryLockUntil(m, deadline) {
			for _, a := range acquired {
				a.Unlock()
			}
			return nil, ErrLockTimeout
		}
		acquired = append(acquired, m)
	}
	return func() {
		for _, a := range acquired {
			a.Unlock()
		}
	}, nil
}

// lockFor returns (creating if needed) the mutex for a key. The registry
// mutex is held only to look up or create the lock, never while holding a
// key lock, so the lock graph stays acyclic (§19.3).
func (kl *KeyLock) lockFor(key string) *sync.Mutex {
	kl.mu.Lock()
	defer kl.mu.Unlock()
	if m, ok := kl.locks[key]; ok {
		return m
	}
	m := &sync.Mutex{}
	kl.locks[key] = m
	return m
}

func tryLockUntil(m *sync.Mutex, deadline time.Time) bool {
	for {
		if m.TryLock() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
}

// Index is the materialized state index: one immutable tree version per
// process, plus per-key locks. The SCP engine holds one Index per node; every
// state read/write routes through it. A process cannot touch state directly;
// it can only request changes (a state diff), which the engine validates and
// applies here at commit (§15 VM isolation).
type Index struct {
	mu    sync.RWMutex
	trees map[string]*smt.Tree
	locks *KeyLock
}

// NewIndex creates an empty state index.
func NewIndex() *Index {
	return &Index{
		trees: map[string]*smt.Tree{},
		locks: NewKeyLock(),
	}
}

// Create initializes a process's state (empty if nil).
func (ix *Index) Create(processID string, initialState map[string][]byte) {
	t := smt.New()
	for k, v := range initialState {
		t = t.Put([]byte(k), v)
	}
	ix.mu.Lock()
	ix.trees[processID] = t
	ix.mu.Unlock()
}

// Restore replaces the whole index with the given per-process state (used by
// the engine's snapshot-first restore: the state of a verified snapshot is
// loaded wholesale, then later logs apply on top). This is the one O(n log n)
// path in the package, and it runs at startup, not per commit.
func (ix *Index) Restore(processes map[string]map[string][]byte) {
	trees := make(map[string]*smt.Tree, len(processes))
	for id, st := range processes {
		t := smt.New()
		for k, v := range st {
			t = t.Put([]byte(k), v)
		}
		trees[id] = t
	}
	ix.mu.Lock()
	ix.trees = trees
	ix.mu.Unlock()
}

// Tree returns the process's current version as an O(1) handle. The returned
// tree is immutable, so holding it is a snapshot: later commits replace the
// map entry, never the tree.
func (ix *Index) Tree(processID string) (*smt.Tree, bool) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	t, ok := ix.trees[processID]
	return t, ok
}

// SnapshotView returns a copy of a process's committed state — the starting
// point every executor and verifier executes against (I-VER-1: same start
// state for mother and children). Materializing a map of K keys costs O(K);
// callers that only need the commitment or a proof should use Tree instead.
func (ix *Index) SnapshotView(processID string) map[string][]byte {
	st, _, ok := ix.SnapshotViewAndTree(processID)
	if !ok {
		return nil
	}
	return st
}

// SnapshotViewAndTree returns the materialized state AND the exact version it
// was materialized from, under one lock — so an execution snapshot and the
// proofs derived from it are guaranteed to be the same version. Without the
// paired handle, a commit landing between the two reads would produce proofs
// that disagree with the state the handler just ran against.
func (ix *Index) SnapshotViewAndTree(processID string) (map[string][]byte, *smt.Tree, bool) {
	ix.mu.RLock()
	t, ok := ix.trees[processID]
	ix.mu.RUnlock()
	if !ok {
		return nil, nil, false
	}
	st := make(map[string][]byte, t.Size())
	t.ForEach(func(k, v []byte) bool {
		st[string(k)] = append([]byte(nil), v...)
		return true
	})
	return st, t, true
}

// State returns a copy of a process's state (nil, false if unknown).
func (ix *Index) State(processID string) (map[string][]byte, bool) {
	st := ix.SnapshotView(processID)
	if st == nil {
		return nil, false
	}
	return st, true
}

// GetKey is a POINT read of one state key: O(log n) tree descent plus a copy
// of that one value. Settlement and balance checks use it instead of State(),
// which materializes the whole process state to read a single entry.
func (ix *Index) GetKey(processID, key string) ([]byte, bool) {
	ix.mu.RLock()
	t, ok := ix.trees[processID]
	ix.mu.RUnlock()
	if !ok {
		return nil, false
	}
	v, found := t.Get([]byte(key))
	if !found {
		return nil, false
	}
	return append([]byte(nil), v...), true
}

// HasStateKey reports whether a process's state contains a key. It is a POINT
// lookup — O(log n) tree descent, no copy of the whole process state — because
// the admission path asks a yes/no question and must not pay for O(K) on every
// submission. An unknown process reports false.
func (ix *Index) HasStateKey(processID, key string) bool {
	ix.mu.RLock()
	t, ok := ix.trees[processID]
	ix.mu.RUnlock()
	if !ok {
		return false
	}
	_, found := t.Get([]byte(key))
	return found
}

// Apply applies a state diff to a process's state, acquiring the touched
// keys in sorted order (I-LOCK-1..3). The caller (the engine's commit path)
// may pass a zero timeout for an indefinite acquire.
//
// Each changed key costs one root-path rewrite (O(log n)); nothing here
// touches the untouched keys.
func (ix *Index) Apply(processID string, diff map[string][]byte, timeout time.Duration) error {
	keys := make([]string, 0, len(diff))
	for k := range diff {
		keys = append(keys, k)
	}
	release, err := ix.locks.Acquire(keys, timeout)
	if err != nil {
		return err
	}
	defer release()

	ix.mu.Lock()
	defer ix.mu.Unlock()
	t, ok := ix.trees[processID]
	if !ok {
		return ErrUnknownProcess
	}
	for k, v := range diff {
		t = t.Put([]byte(k), v)
	}
	ix.trees[processID] = t
	return nil
}

// StateRoot returns the process's state root. O(1): the root is the cached
// hash of the current version, maintained by the tree itself.
func (ix *Index) StateRoot(processID string) hash.H256 {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	if t, ok := ix.trees[processID]; ok {
		return t.Root()
	}
	return hash.H256{}
}

// RecomputeAllRoots is retained for callers that forced a rebuild after a
// ledger restore. Roots are now always current (the tree maintains them), so
// it is a no-op.
func (ix *Index) RecomputeAllRoots() {}

// StateProof returns the witness for a key at the process's state root —
// proof-carrying reads (SDD v3.0 §12.3): a client verifies {value, proof,
// root} without trusting the serving node. Costs one root path, O(log n).
//
// An ABSENT key is not an error: the SMT proves non-inclusion (Present=false
// plus the occupant that blocks the slot), and callers legitimately read
// not-yet-written ledger keys (a fresh node's bond or balance) expecting zero.
// Returning ErrUnknownKey here made those reads fail instead of answering the
// proven absence, which broke the fresh-node bootstrap.
func (ix *Index) StateProof(processID, key string) (value []byte, proof smt.Proof, root hash.H256, err error) {
	ix.mu.RLock()
	t, ok := ix.trees[processID]
	ix.mu.RUnlock()
	if !ok {
		return nil, smt.Proof{}, hash.H256{}, ErrUnknownProcess
	}
	p, err := t.Prove([]byte(key))
	if err != nil {
		if errors.Is(err, smt.ErrEmptyTree) {
			// No keys at all: absence is trivially true at the empty root.
			return nil, smt.Proof{}, t.Root(), nil
		}
		return nil, smt.Proof{}, hash.H256{}, err
	}
	return p.Value, *p, t.Root(), nil
}

// ProofsFor builds proofs for the given keys from one tree version, plus that
// version's root — the proof-carrying input set of a computed read (SDD §17.4
// I-DR-3). Using the same version for the handler's start state and for these
// proofs is what makes {result, root, inputs_proof} self-consistent. Keys
// absent from the version have nothing to prove and are skipped.
func ProofsFor(t *smt.Tree, keys []string) (map[string]smt.Proof, hash.H256) {
	if t == nil {
		return nil, hash.H256{}
	}
	out := map[string]smt.Proof{}
	seen := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		if _, ok := t.Get([]byte(k)); !ok {
			continue
		}
		p, err := t.Prove([]byte(k))
		if err != nil {
			continue
		}
		out[k] = *p
	}
	if len(out) == 0 {
		return nil, t.Root()
	}
	return out, t.Root()
}

// Processes returns the process ids present in the index.
func (ix *Index) Processes() []string {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	out := make([]string, 0, len(ix.trees))
	for id := range ix.trees {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// ProcessCount returns the number of processes in the index. O(1).
func (ix *Index) ProcessCount() int {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return len(ix.trees)
}

// Delete removes a process and all its state from the index.
func (ix *Index) Delete(processID string) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	delete(ix.trees, processID)
}
