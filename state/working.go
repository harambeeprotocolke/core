package state

import (
	"sort"

	"github.com/harambeeprotocolke/core/state/smt"
)

// Working is a per-execution state view: reads fall through to an immutable
// tree version, writes are buffered in an overlay. It exists so an execution
// no longer pays O(K) to materialize a process's whole state (progress §18.56
// — at 1 M keys that copy was ~800 ms of an 859 ms commit).
//
// Security properties, deliberately, are no weaker than the deep copy it
// replaces:
//
//   - Get returns a COPY of the value. A VM that mutates the bytes it read
//     cannot reach the tree version, which is shared with older roots (MVCC).
//     The old map clone gave the same protection by copying every value; this
//     keeps it while copying only the values actually read.
//   - Writes go to `writes`, never to the tree. The committed state changes
//     only through the diff the engine validates and applies, exactly as
//     before — a VM still cannot mutate committed state, only propose a diff.
//   - Keys is SORTED. Enumerating a Go map is randomized, so any VM that
//     iterates state today is already nondeterministic across nodes; sorted
//     enumeration removes that class of divergence instead of preserving it.
//   - The view is bound to one process's version; there is no path from a
//     Working to another process's tree.
//
// A Working is not safe for concurrent use — it belongs to one execution.
type Working struct {
	base   *smt.Tree           // immutable version this execution started from
	writes map[string][]byte   // overlay: keys written by this execution
	reads  map[string]struct{} // keys read (diagnostics / proof bookkeeping)
}

// NewWorking returns an execution view over the process's current version.
// O(1): it captures the version handle, it does not copy state.
func (ix *Index) NewWorking(processID string) (*Working, bool) {
	t, ok := ix.Tree(processID)
	if !ok {
		return nil, false
	}
	return NewWorkingAt(t), true
}

// WorkingOrEmpty returns an execution view for a process that the caller
// otherwise expects to exist; an absent process sees an empty version rather
// than a nil view.
func (ix *Index) WorkingOrEmpty(processID string) *Working {
	if t, ok := ix.Tree(processID); ok {
		return NewWorkingAt(t)
	}
	return NewWorkingAt(smt.New())
}

// NewWorkingAt opens an execution view over an arbitrary immutable version —
// used when a call tree has already folded earlier nodes' writes into a new
// version and the next node must execute against it.
func NewWorkingAt(t *smt.Tree) *Working {
	return &Working{
		base:   t,
		writes: map[string][]byte{},
		reads:  map[string]struct{}{},
	}
}

// Version returns the immutable tree version this execution started from —
// the source of the node's execRoot. O(1).
func (w *Working) Version() *smt.Tree { return w.base }

// Get returns the value for a key: an uncommitted write first, then the base
// version. The returned bytes are a copy (see the aliasing note above), so the
// cost is O(len(value)), never O(number of keys).
func (w *Working) Get(key string) ([]byte, bool) {
	w.reads[key] = struct{}{}
	if v, ok := w.writes[key]; ok {
		return append([]byte(nil), v...), true
	}
	v, ok := w.base.Get([]byte(key))
	if !ok {
		return nil, false
	}
	return append([]byte(nil), v...), true
}

// Lookup is the two-value read form, for call sites written as `v, ok := m[k]`.
func (w *Working) Lookup(key string) ([]byte, bool) { return w.Get(key) }

// Value is the one-value read form, for call sites written as `m[k]`: it
// returns nil for an absent key, exactly like a map read.
func (w *Working) Value(key string) []byte {
	v, _ := w.Get(key)
	return v
}

// Has reports whether a key exists, without copying its value.
func (w *Working) Has(key string) bool {
	w.reads[key] = struct{}{}
	if _, ok := w.writes[key]; ok {
		return true
	}
	_, ok := w.base.Get([]byte(key))
	return ok
}

// Set buffers a write. It never touches committed state; the engine applies
// the diff after validation.
func (w *Working) Set(key string, value []byte) {
	w.writes[key] = append([]byte(nil), value...)
}

// Len is the number of keys visible to this execution. O(n) — the tree does
// not cache a per-version count for overlay purposes, and a handler asking
// "how many keys" is enumerating by definition.
func (w *Working) Len() int {
	n := w.base.Size()
	for k := range w.writes {
		if _, existed := w.base.Get([]byte(k)); !existed {
			n++
		}
	}
	return n
}

// Keys returns every visible key in sorted order. O(K log K) — an
// enumeration, and only handlers that enumerate pay for it.
func (w *Working) Keys() []string {
	out := make([]string, 0, w.base.Size()+len(w.writes))
	seen := make(map[string]struct{}, len(w.writes))
	for _, k := range w.base.Keys() {
		out = append(out, string(k))
		seen[string(k)] = struct{}{}
	}
	for k := range w.writes {
		if _, ok := seen[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Range visits every visible key in sorted order and returns their values as
// copies. O(K) — explicit enumeration, never on the commit path.
func (w *Working) Range(fn func(key string, value []byte) bool) {
	for _, k := range w.Keys() {
		v, ok := w.Get(k)
		if !ok {
			continue
		}
		if !fn(k, v) {
			return
		}
	}
}

// Reads returns the keys read by this execution, sorted. Proof-carrying reads
// must prove exactly these keys (I-DR-3); sorted order keeps the set
// deterministic for the log body.
func (w *Working) Reads() []string {
	out := make([]string, 0, len(w.reads))
	for k := range w.reads {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Map materializes the visible state as a plain map. It is the LEGACY bridge
// for modules that have not been migrated to overlay access yet: it costs
// O(K) and must never appear on the commit path of a migrated module.
func (w *Working) Map() map[string][]byte {
	if w == nil { // an absent view is an empty state, like the nil map it replaces
		return map[string][]byte{}
	}
	out := make(map[string][]byte, w.base.Size()+len(w.writes))
	w.base.ForEach(func(k, v []byte) bool {
		out[string(k)] = append([]byte(nil), v...)
		return true
	})
	for k, v := range w.writes {
		out[k] = append([]byte(nil), v...)
	}
	return out
}

// Diff returns the buffered writes — the only state change this execution can
// propose. O(written keys), never O(K).
func (w *Working) Diff() map[string][]byte {
	if len(w.writes) == 0 {
		return nil
	}
	out := make(map[string][]byte, len(w.writes))
	for k, v := range w.writes {
		out[k] = append([]byte(nil), v...)
	}
	return out
}

// Fold returns the tree version that results from applying this execution's
// writes to the base — O(written keys × log n). Used when a later node of the
// same call tree must execute against this node's writes.
func (w *Working) Fold() *smt.Tree {
	t := w.base
	keys := make([]string, 0, len(w.writes))
	for k := range w.writes {
		keys = append(keys, k)
	}
	sort.Strings(keys) // deterministic fold order
	for _, k := range keys {
		t = t.Put([]byte(k), w.writes[k])
	}
	return t
}
