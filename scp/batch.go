package scp

import (
	"sort"
	"strings"
	"sync"

	"github.com/harambeeprotocolke/core/types"
)

// Batch-parallel execution types (SDD §22 target model): the primary mother
// coordinates a batch — captures the pre-batch snapshot, reserves a slot
// range, shards transactions by state key, and delegates each shard to a
// designated mother that executes it against the SAME snapshot. Disjoint
// write keys ⇒ shards cannot interfere; reserved slot numbers ⇒ the per-slot
// single-writer invariant holds with exactly one executor per slot.
//
// The dormant prototype (batch_executor.go) designed this flow but never
// wired real delegation; this file supplies the real types. The node layer
// (batch_coordinator.go) implements the flow over them.

// BatchShard is the work unit delegated to ONE mother: the messages it will
// execute and their reserved slots (slots[i] is msg[i]'s slot).
type BatchShard struct {
	Mother string
	Msgs   []types.Message
	Slots  []uint64
	// Declared is each message's statically declared write footprint
	// (parallel to Msgs) — routed by these keys, verified against them.
	Declared [][]string
}

// batchRoute returns the designated mother that owns a write key. The
// mother list is sorted once per call site by the caller (stable assignment:
// every node computing the routing for the same batch derives the SAME
// mother per key). hash-based assignment distributes keys uniformly.
func batchRoute(mothers []string, key string) string {
	if len(mothers) == 0 {
		return ""
	}
	i := murmur3ish(key) % uint32(len(mothers))
	return mothers[i]
}

// murmur3ish is a small deterministic string hash (FNV-1a 32-bit) — not
// cryptographic, only distribution + stability.
func murmur3ish(s string) uint32 {
	var h uint32 = 2166136261
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return h
}

// RouteBatch shards messages by state key. SLOT PRESERVATION is the
// critical contract: RequestSlotRange reserved slot startSlot+i for msgs[i]
// (grant ledger, in-flight keys, declared footprints) — RouteBatch must
// carry that exact mapping into the shards. Grouping is by the mother that
// owns each message's first declared key (hash rule over the mother set —
// deterministic, every node derives the same layout); undeclared messages
// go to mothers[0] (the coordinator). The returned shards enumerate in
// mother-lexical order for stable display, but a message's slot is ALWAYS
// its reserved one.
func RouteBatch(msgs []types.Message, declareds [][]string, mothers []string, startSlot uint64) []BatchShard {
	if len(mothers) == 0 || len(msgs) == 0 {
		return nil
	}
	sorted := append([]string(nil), mothers...)
	sort.Strings(sorted)

	type acc struct {
		msgs     []types.Message
		slots    []uint64
		declared [][]string
	}
	byMother := map[string]*acc{}
	for i := range msgs {
		var keys []string
		if i < len(declareds) {
			keys = declareds[i]
		}
		m := mothers[0]
		if len(keys) > 0 {
			m = batchRoute(sorted, keys[0])
		}
		a := byMother[m]
		if a == nil {
			a = &acc{}
			byMother[m] = a
		}
		a.msgs = append(a.msgs, msgs[i])
		a.slots = append(a.slots, startSlot+uint64(i)) // the RESERVED slot
		if i < len(declareds) {
			a.declared = append(a.declared, declareds[i])
		} else {
			a.declared = append(a.declared, nil)
		}
	}

	shards := make([]BatchShard, 0, len(byMother))
	for _, m := range sorted {
		if a := byMother[m]; a != nil {
			shards = append(shards, BatchShard{Mother: m, Msgs: a.msgs, Slots: a.slots, Declared: a.declared})
		}
	}
	return shards
}

// BatchOrder returns the permutation of message indices grouped by routed
// mother — contiguous per mother, mothers in lexical order, stable within a
// group. The coordinator applies it BEFORE RequestSlotRange so each shard's
// reserved slots form a CONSECUTIVE BLOCK. With interleaved slots (the old
// order), every shard had to wait out its siblings' in-between commits one
// slot at a time (~a gossip hop per slot — the ~2s batch cadence observed
// live); with blocks, each mother commits its block locally back-to-back and
// only the block boundaries need cross-shard prefix waits. The routing rule
// is RouteBatch's exactly (first declared key; undeclared messages →
// mothers[0]), so the shard layout is unchanged — only the slot assignment
// order changes.
func BatchOrder(msgs []types.Message, declareds [][]string, mothers []string) []int {
	if len(mothers) == 0 || len(msgs) == 0 {
		return nil
	}
	sorted := append([]string(nil), mothers...)
	sort.Strings(sorted)
	groups := map[string][]int{}
	for i := range msgs {
		var keys []string
		if i < len(declareds) {
			keys = declareds[i]
		}
		m := mothers[0]
		if len(keys) > 0 {
			m = batchRoute(sorted, keys[0])
		}
		groups[m] = append(groups[m], i)
	}
	order := make([]int, 0, len(msgs))
	for _, m := range sorted {
		order = append(order, groups[m]...)
	}
	return order
}

// ── Conflict-aware, compute-weighted batch planning ─────────────────────

// ConflictGroup is one set of batch messages that must execute on the SAME
// mother: every message in the group is connected to every other through
// shared declared keys (transitively). Splitting a group across two mothers
// would let them write the same state key concurrently — the first-key-only
// routing this replaces did exactly that for multi-key messages.
type ConflictGroup struct {
	// ID is deterministic: the lexicographically smallest key in the
	// component, or "wildcard" for the undeclared-message group.
	ID string
	// Keys is the component's declared keys (sorted, unique) — diagnostics.
	Keys []string
	// MsgIdx are the original batch indices in the group.
	MsgIdx []int
}

// BatchPlan is the coordinator's routing decision for one batch: the conflict
// groups, the mother owning each group, the mother per original message, and
// the order in which messages should be assigned reserved slots. Messages are
// ordered by mother (contiguous slot blocks) while preserving queue order
// within a mother.
type BatchPlan struct {
	Groups        []ConflictGroup
	MotherByGroup map[string]string
	// MotherByMsg is parallel to the ORIGINAL message slice.
	MotherByMsg []string
	// Order is the permutation to apply before RequestSlotRange.
	Order []int
}

// keyDSU is a tiny union-find over declared key strings. Union by
// lexicographic root keeps component IDs deterministic across coordinators.
type keyDSU struct {
	parent map[string]string
}

func (d *keyDSU) find(k string) string {
	p, ok := d.parent[k]
	if !ok {
		d.parent[k] = k
		return k
	}
	if p != k {
		root := d.find(p)
		d.parent[k] = root
		return root
	}
	return k
}

func (d *keyDSU) union(a, b string) {
	ra, rb := d.find(a), d.find(b)
	if ra == rb {
		return
	}
	if ra < rb {
		d.parent[rb] = ra
	} else {
		d.parent[ra] = rb
	}
}

func sortedUniqueKeys(keys []string) []string {
	keys = uniqueKeys(keys)
	sort.Strings(keys)
	return keys
}

// ConflictGroups partitions a batch into groups that share any declared key
// (directly or transitively). Messages with no declared keys are a wildcard:
// they can write anything, so the whole batch becomes ONE serial group.
func ConflictGroups(msgs []types.Message, declareds [][]string) []ConflictGroup {
	if len(msgs) == 0 {
		return nil
	}
	dsu := &keyDSU{parent: map[string]string{}}
	keysByMsg := make([][]string, len(msgs))
	wildcard := false
	for i := range msgs {
		var keys []string
		if i < len(declareds) {
			keys = declareds[i]
		}
		keys = uniqueKeys(keys)
		keysByMsg[i] = keys
		if len(keys) == 0 {
			wildcard = true
			continue
		}
		for j := 1; j < len(keys); j++ {
			dsu.union(keys[0], keys[j])
		}
	}
	if wildcard {
		all := make([]int, len(msgs))
		for i := range all {
			all[i] = i
		}
		return []ConflictGroup{{ID: "wildcard", MsgIdx: all}}
	}
	byRoot := map[string]*ConflictGroup{}
	for i, keys := range keysByMsg {
		root := dsu.find(keys[0])
		g := byRoot[root]
		if g == nil {
			g = &ConflictGroup{ID: root}
			byRoot[root] = g
		}
		g.MsgIdx = append(g.MsgIdx, i)
		g.Keys = append(g.Keys, keys...)
	}
	groups := make([]ConflictGroup, 0, len(byRoot))
	for _, g := range byRoot {
		g.Keys = sortedUniqueKeys(g.Keys)
		groups = append(groups, *g)
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].ID < groups[j].ID })
	return groups
}

// PlanBatch builds a conflict-safe, compute-weighted assignment. weights maps
// a mother entry to its relative capacity (e.g. load-adjusted CPU cores); a
// missing or non-positive weight means "equal" (the caller filters
// unreachable mothers out of the slice). Groups are assigned largest first to
// the mother with the lowest (assigned messages + group size) / weight, so
// the highest-capacity mother receives the most messages subject to key
// granularity. Ties break by sorted mother identity (deterministic).
func PlanBatch(msgs []types.Message, declareds [][]string, mothers []string, weights map[string]float64) BatchPlan {
	plan := BatchPlan{
		MotherByGroup: map[string]string{},
		MotherByMsg:   make([]string, len(msgs)),
	}
	if len(msgs) == 0 || len(mothers) == 0 {
		return plan
	}
	plan.Groups = ConflictGroups(msgs, declareds)
	// Preserve the caller's order for deterministic tie-breaking. The batch
	// coordinator puts itself first, so an equal-weight tie keeps the batch
	// local (no needless network hop); a higher-weight peer still wins.
	sorted := append([]string(nil), mothers...)
	weight := func(m string) float64 {
		if w := weights[m]; w > 0 {
			return w
		}
		return 1
	}
	assigned := map[string]int{}
	groups := append([]ConflictGroup(nil), plan.Groups...)
	sort.SliceStable(groups, func(i, j int) bool {
		if len(groups[i].MsgIdx) != len(groups[j].MsgIdx) {
			return len(groups[i].MsgIdx) > len(groups[j].MsgIdx)
		}
		return groups[i].ID < groups[j].ID
	})
	for _, g := range groups {
		best := ""
		bestScore := 0.0
		for _, m := range sorted {
			score := (float64(assigned[m]) + float64(len(g.MsgIdx))) / weight(m)
			if best == "" || score < bestScore {
				best, bestScore = m, score
			}
		}
		plan.MotherByGroup[g.ID] = best
		assigned[best] += len(g.MsgIdx)
		for _, idx := range g.MsgIdx {
			plan.MotherByMsg[idx] = best
		}
	}
	for i, m := range plan.MotherByMsg {
		if m == "" {
			plan.MotherByMsg[i] = sorted[0]
		}
	}
	// Contiguous slot blocks per mother; stable queue order within a mother.
	for _, m := range sorted {
		for i := range msgs {
			if plan.MotherByMsg[i] == m {
				plan.Order = append(plan.Order, i)
			}
		}
	}
	return plan
}

// OrderedMothers returns the mother per index of a plan.Ordered message
// slice (parallel to the reordered batch).
func (p BatchPlan) OrderedMothers() []string {
	out := make([]string, len(p.Order))
	for i, idx := range p.Order {
		out[i] = p.MotherByMsg[idx]
	}
	return out
}

// BuildShardsPlanned builds the shards from a plan. msgs/declareds MUST
// already be reordered by plan.Order; slots preserve that order
// (startSlot+i is msgs[i]'s reserved slot). Shards enumerate in mother-
// lexical order for stable display.
func BuildShardsPlanned(msgs []types.Message, declareds [][]string, plan BatchPlan, startSlot uint64) []BatchShard {
	if len(msgs) == 0 || len(plan.Order) != len(msgs) {
		return nil
	}
	mothers := plan.OrderedMothers()
	type acc struct {
		msgs     []types.Message
		slots    []uint64
		declared [][]string
	}
	byMother := map[string]*acc{}
	for i := range msgs {
		m := mothers[i]
		a := byMother[m]
		if a == nil {
			a = &acc{}
			byMother[m] = a
		}
		a.msgs = append(a.msgs, msgs[i])
		a.slots = append(a.slots, startSlot+uint64(i))
		if i < len(declareds) {
			a.declared = append(a.declared, declareds[i])
		} else {
			a.declared = append(a.declared, nil)
		}
	}
	sorted := make([]string, 0, len(byMother))
	for m := range byMother {
		sorted = append(sorted, m)
	}
	sort.Strings(sorted)
	shards := make([]BatchShard, 0, len(sorted))
	for _, m := range sorted {
		a := byMother[m]
		shards = append(shards, BatchShard{Mother: m, Msgs: a.msgs, Slots: a.slots, Declared: a.declared})
	}
	return shards
}

// ShardPayload is the wire contract for POST /batch/execute: the coordinator
// hands a shard to its executor mother. The snapshot lets the executor run
// against EXACTLY the pre-batch state (its own applied state may lag or lead
// until the batch commit); the executor adopts the reserved slots via
// RecordObservedGrant and executes each message at its slot with
// SendMessageAtSlot — the proven single-writer commit path.
type ShardPayload struct {
	ProcessID string            `json:"process_id"`
	Snapshot  map[string][]byte `json:"snapshot"`
	Msgs      []types.Message   `json:"msgs"`
	Slots     []uint64          `json:"slots"`
	Declared  [][]string        `json:"declared"`
}

// ShardResult is the executor's reply: per-slot outcomes. Executed logs are
// FULLY SIGNED commits (the executor signs its own logs — the log is the
// fact). Failures carry the reason so the coordinator can void/requeue
// exactly the failed slots.
type ShardResult struct {
	Logs []*types.ExecutionLog `json:"logs,omitempty"`
	// FailedSlots are slots that could not execute (not even as a FAILED
	// log) with their errors — the coordinator voids them (dead-grant
	// ladder) and requeues the messages.
	FailedSlots []FailedSlot `json:"failed_slots,omitempty"`
}

// FailedSlot is one slot the shard executor could not fill.
type FailedSlot struct {
	Slot  uint64 `json:"slot"`
	MsgID string `json:"msg_id"`
	Error string `json:"error"`
}

// batchShardsMutex guards nothing by itself — kept minimal; the coordinator
// owns its own concurrency.
var _ = sync.Mutex{}

// normalizeKeyGroup is a helper for tests and future multi-key routing:
// messages declaring MULTIPLE keys route by their FIRST key (the router's
// contract); first-key routing keeps every message in exactly one shard.
func firstKey(keys []string) string {
	if len(keys) == 0 {
		return ""
	}
	return strings.TrimSpace(keys[0])
}

// StateKeyRouter is the batch prototype's router (batch_executor.go): it
// routes messages to mothers by state key with the same first-key + hash
// rule as RouteBatch. Kept as the standalone form so the prototype compiles;
// the live coordinator uses the slot-aware RouteBatch directly.
type StateKeyRouter struct {
	mothers []string
}

// NewStateKeyRouter returns a router over the given mother set.
func NewStateKeyRouter(mothers []string) *StateKeyRouter {
	return &StateKeyRouter{mothers: mothers}
}

// Mothers returns the routed mother set.
func (r *StateKeyRouter) Mothers() []string { return r.mothers }

// RouteBatch groups messages by the mother owning their first declared key.
// Messages without a declaration go to Mothers()[0] (the coordinator).
func (r *StateKeyRouter) RouteBatch(msgs []types.Message) map[string][]types.Message {
	out := map[string][]types.Message{}
	for _, msg := range msgs {
		m := r.Route(msg)
		out[m] = append(out[m], msg)
	}
	return out
}

// Route returns the mother that owns ONE message: hash of its first declared
// key over the mother set (deterministic — every caller derives the same
// answer); undeclared messages route to Mothers()[0].
func (r *StateKeyRouter) Route(msg types.Message) string {
	m := batchRoute(append([]string(nil), r.mothers...), firstKey(msg.DeclaredKeys))
	if m == "" {
		m = r.mothers[0]
	}
	return m
}
