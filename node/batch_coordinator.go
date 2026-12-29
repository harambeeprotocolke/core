package node

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/mempool"
	"github.com/harambeeprotocolke/core/scp"
	"github.com/harambeeprotocolke/core/types"
)

// Batch-parallel execution (SDD §22 target model — the user's architecture):
//
//   - The PRIMARY mother coordinates when its per-process queue is deep.
//   - It groups the txs by shared declared keys (union-find: every message
//     that can write the same key stays on ONE mother), reserves a slot range,
//     and delegates each conflict group to a compute-weighted mother.
//   - EVERY MOTHER COMMITS ITS OWN SHARD'S TRANSACTIONS at its reserved
//     slots — the executor rotates, the single-writer-per-slot invariant
//     holds. Committed logs gossip and sync exactly like any other commit;
//     every mother verifies every log.
//   - Shards commit CONCURRENTLY: a later slot's commit waits out its
//     canonical prefix via the existing catch-up ladder (PrefixGapError →
//     catchUpPrefix → retry at the held slot). Disjoint conflict groups make
//     the re-execution against fresher state byte-identical.
//   - The primary consumes the batch, and the drain CYCLE immediately
//     coordinates the next one while txs remain — a deep queue drains to empty
//     in one drain pass, not one batch per tick.
//
// This replaces the dormant prototype (batch_executor.go): real network
// delegation, real slot ranges, real remote commits — not local fakes.

// batchMaxShardSize bounds the POST /batch/execute body (messages per shard).
const batchMaxShardSize = 512

// batchExecuteTimeout bounds one shard RPC. A large shard commits its
// slots SEQUENTIALLY (canonical schedule + catch-up waits between slots),
// each commit gossiping and being verified by every mother — tens of
// seconds for a 40-slot shard on a small mesh. The 30s budget aborted the
// RPC mid-shard, cascading context-canceled failures across the executor's
// remaining slots (observed live: the kvbatch 43-slot batch succeeded at
// 43s while mulr shards died at 30s).
const batchExecuteTimeout = 120 * time.Second

// batchQueueThreshold is the per-process pending depth at which the primary
// stops single-writing and starts coordinating batches. Overridable via
// HB_BATCH_THRESHOLD (the CLI wires it) — a small mesh under modest load
// never piles up 8 pending txs against a 3200 tx/s drain, so the operator
// can lower the trigger to actually exercise delegation.
var batchQueueThreshold = 8

// SetBatchThreshold overrides the batch trigger depth (0/1 → 2, the minimum
// meaningful batch). Returns the PREVIOUS value so callers (tests) can
// restore it — a leaked override changes every later drain on the process
// (observed live: chaos tests left the threshold at 2 and unrelated tests
// batched tiny queues for the rest of the suite).
func SetBatchThreshold(v int) int {
	if v < 2 {
		v = 2
	}
	prev := batchQueueThreshold
	batchQueueThreshold = v
	log.Printf("node: batch queue threshold set to %d", batchQueueThreshold)
	return prev
}

// batchDefaultOn makes batch-parallel execution the DEFAULT for every
// process (SDD §22 target model): the acting primary coordinates a batch
// across the mother set whenever a process's queue is deep. Operators opt
// out per process (or wholesale) via --no-batch / HB_NO_BATCH; an explicit
// --batch / HB_BATCH enable still wins for processes opted out by "*".
var batchDefaultOn = true

// SetBatchDefaultOn flips the default (tests and embedders).
func SetBatchDefaultOn(on bool) { batchDefaultOn = on }

// batchMaxSize is the maximum messages per coordinated batch. A deep queue
// drains in several batches (the drain cycle loops); keeping a batch bounded
// keeps each shard's slot block and RPC latency reasonable. Overridable via
// HB_BATCH_SIZE (the CLI wires it) or SetBatchSize.
var batchMaxSize = 100

// SetBatchSize overrides the per-batch message cap (minimum 2, maximum
// batchMaxShardSize). Returns the PREVIOUS value so tests can restore it.
func SetBatchSize(v int) int {
	if v < 2 {
		v = 2
	}
	if v > batchMaxShardSize {
		v = batchMaxShardSize
	}
	prev := batchMaxSize
	batchMaxSize = v
	log.Printf("node: batch size set to %d", batchMaxSize)
	return prev
}

// batchReserved tracks slot ranges reserved by THIS node's batch
// coordination (or adopted by this executor). The PreCommitHook skips the
// slot-aura network probe for exactly these slots: the atomic range
// reservation IS the exclusivity guarantee, and the probe under a
// concurrent burst timed out and failed safe-to-commit shards (observed
// live). Entries clear when the slot commits (the engine's release) or when
// the coordinator's rollback voids it.
var batchReserved sync.Map // "process@slot" → struct{}

// batchSlotReserved reports whether (process, slot) is a coordinated batch
// slot on this node.
func batchSlotReserved(processID string, slot uint64) bool {
	_, ok := batchReserved.Load(processID + "@" + strconv.FormatUint(slot, 10))
	return ok
}

// batchBusy marks a process whose batch is still committing (dispatched, not
// yet consumed). The drain loop skips the SEQUENTIAL fall-through for such a
// process: with the guard released at dispatch (pipelining), every 20 ms tick
// used to fall through to the sequential burst, whose commits spin on prefix
// gaps behind the in-flight batch slots — observed as a 3x slowdown. The
// next BATCH may still start (tryBatchDrain runs first); only the churn path
// waits.
var batchBusy sync.Map // processID → struct{}

// EnableBatch enables batch-parallel execution for a process on this node.
// Called by the CLI (--batch / HB_BATCH: comma-separated process ids or "*").
func (n *Node) EnableBatch(processID string) {
	n.batchProcsMu.Lock()
	defer n.batchProcsMu.Unlock()
	if n.batchProcs == nil {
		n.batchProcs = map[string]struct{}{}
	}
	n.batchProcs[processID] = struct{}{}
	log.Printf("node %s: batch-parallel execution ENABLED for %q", n.ID, processID)
}

// DisableBatch opts a process — or every process ("*") — OUT of
// batch-parallel execution. Naming a process always disables it; a "*"
// opt-out still lets an explicit EnableBatch of a named process win, so
// operators can run "batch off by default, on for these" as well.
func (n *Node) DisableBatch(processID string) {
	if processID == "" {
		return
	}
	n.batchProcsMu.Lock()
	defer n.batchProcsMu.Unlock()
	if n.batchDisabled == nil {
		n.batchDisabled = map[string]struct{}{}
	}
	n.batchDisabled[processID] = struct{}{}
	log.Printf("node %s: batch-parallel execution DISABLED for %q", n.ID, processID)
}

// batchEnabled reports whether a process is batch-enabled on this node.
// Batch is ON by default (batchDefaultOn); explicit per-process opt-outs
// (--no-batch / HB_NO_BATCH) win, and an explicit enable of a named process
// still wins over a "*" opt-out.
func (n *Node) batchEnabled(processID string) bool {
	n.batchProcsMu.RLock()
	defer n.batchProcsMu.RUnlock()
	if _, off := n.batchDisabled[processID]; off {
		return false
	}
	if _, offAll := n.batchDisabled["*"]; offAll {
		// "*" opted out: only explicitly enabled processes run batched.
		if _, ok := n.batchProcs["*"]; ok {
			return true
		}
		_, ok := n.batchProcs[processID]
		return ok
	}
	if n.lite {
		// LITE profile: batch is OFF unless explicitly enabled per process
		// (same semantics as a "*" opt-out — the minimal node keeps the
		// sequential single-writer path only).
		if _, ok := n.batchProcs["*"]; ok {
			return true
		}
		_, ok := n.batchProcs[processID]
		return ok
	}
	if batchDefaultOn {
		return true
	}
	if _, ok := n.batchProcs["*"]; ok {
		return true
	}
	_, ok := n.batchProcs[processID]
	return ok
}

// batchInFlightWindow bounds how many reserved-but-uncommitted slots a
// process may accumulate before the batch coordinator stops reserving: a
// bigger window means the applied frontier is stalled (dead grants, voids
// still landing) and a new reservation would only dig the hole deeper —
// the requeue amplification spiral observed live.
const batchInFlightWindow = 32

// batchLaggardWindow is how far behind the most-current mother a member may
// be and still receive batch shards. A laggard's block can never complete
// its own prefix (it lacks it), stalling every later block behind it —
// the shard-RPC-timeout spiral. Laggards still receive every log by gossip
// and rejoin the executor set once within the window.
const batchLaggardWindow = 16

// batchMotherInput carries the scheduling inputs for one eligible mother so
// the coordinator can both plan the batch and publish the same numbers via
// /batch/scheduling.
type batchMotherInput struct {
	stats       motherStats
	bond        *big.Int
	stakeFactor float64
	weight      float64
}

// BatchMotherSchedule is the per-mother view in GET /batch/scheduling.
type BatchMotherSchedule struct {
	Mother       string  `json:"mother"`
	Bond         string  `json:"bond"` // exact base units, decimal
	BondHB       string  `json:"bond_hb"`
	StakeFactor  float64 `json:"stake_factor"`
	CPUs         float64 `json:"cpus"`
	ActiveShards int64   `json:"active_shards"`
	Weight       float64 `json:"weight"`
	Share        float64 `json:"share"`
	Messages     int     `json:"messages"`
}

// BatchSchedule is the LAST batch plan this node coordinated for a process:
// the bond distribution, each mother's capacity/stake/weight, its share of
// the batch weight, and how many messages the plan assigned to it. It is an
// operational report — assignment policy is still decided only by the
// coordinator.
type BatchSchedule struct {
	ProcessID      string                `json:"process"`
	At             time.Time             `json:"at"`
	Messages       int                   `json:"messages"`
	TotalWeight    float64               `json:"total_weight"`
	BondMin        string                `json:"bond_min"`
	BondMax        string                `json:"bond_max"`
	BondAvgHB      string                `json:"bond_avg_hb"`
	StakeFactorAvg float64               `json:"stake_factor_avg"`
	Mothers        []BatchMotherSchedule `json:"mothers"`
}

// BatchScheduling returns the last coordinated batch plan for a process.
func (n *Node) BatchScheduling(processID string) (BatchSchedule, bool) {
	n.batchScheduleMu.Lock()
	defer n.batchScheduleMu.Unlock()
	s, ok := n.batchSchedules[processID]
	return s, ok
}

// BatchSchedulingAll returns snapshots for every process this node has
// coordinated at least one batch for. Copies so callers cannot mutate the
// map under the lock.
func (n *Node) BatchSchedulingAll() map[string]BatchSchedule {
	n.batchScheduleMu.Lock()
	defer n.batchScheduleMu.Unlock()
	out := make(map[string]BatchSchedule, len(n.batchSchedules))
	for k, v := range n.batchSchedules {
		out[k] = v
	}
	return out
}

func round4(v float64) float64 { return math.Round(v*10000) / 10000 }

// recordBatchSchedule stores the plan's inputs and assignment counts. Called
// after the slot range and shard layout are built, before dispatch, so the
// report always describes a batch that was actually attempted.
func (n *Node) recordBatchSchedule(processID string, plan scp.BatchPlan, inputs map[string]batchMotherInput, messages int) {
	sched := BatchSchedule{
		ProcessID: processID,
		At:        time.Now(),
		Messages:  messages,
	}
	counts := make(map[string]int, len(inputs))
	for _, m := range plan.MotherByMsg {
		counts[m]++
	}
	mothers := make([]string, 0, len(inputs))
	for m := range inputs {
		mothers = append(mothers, m)
	}
	sort.Strings(mothers)
	var totalWeight, factorSum float64
	bondSum := new(big.Int)
	var bondMin, bondMax *big.Int
	for _, m := range mothers {
		in := inputs[m]
		if in.bond == nil {
			in.bond = new(big.Int)
		}
		totalWeight += in.weight
		bondSum.Add(bondSum, in.bond)
		factorSum += in.stakeFactor
		if bondMin == nil || in.bond.Cmp(bondMin) < 0 {
			bondMin = new(big.Int).Set(in.bond)
		}
		if bondMax == nil || in.bond.Cmp(bondMax) > 0 {
			bondMax = new(big.Int).Set(in.bond)
		}
	}
	if bondMin == nil {
		bondMin = new(big.Int)
	}
	if bondMax == nil {
		bondMax = new(big.Int)
	}
	sched.BondMin = bondMin.String()
	sched.BondMax = bondMax.String()
	sched.TotalWeight = round4(totalWeight)
	sched.Mothers = make([]BatchMotherSchedule, 0, len(mothers))
	for _, m := range mothers {
		in := inputs[m]
		share := 0.0
		if totalWeight > 0 {
			share = in.weight / totalWeight
		}
		sched.Mothers = append(sched.Mothers, BatchMotherSchedule{
			Mother:       m,
			Bond:         in.bond.String(),
			BondHB:       formatHBBig(in.bond),
			StakeFactor:  round4(in.stakeFactor),
			CPUs:         in.stats.CPUs,
			ActiveShards: in.stats.ActiveShards,
			Weight:       round4(in.weight),
			Share:        round4(share),
			Messages:     counts[m],
		})
	}
	if n := len(mothers); n > 0 {
		avg := new(big.Int).Quo(bondSum, big.NewInt(int64(n)))
		sched.BondAvgHB = formatHBBig(avg)
		sched.StakeFactorAvg = round4(factorSum / float64(n))
	}
	n.batchScheduleMu.Lock()
	if n.batchSchedules == nil {
		n.batchSchedules = map[string]BatchSchedule{}
	}
	n.batchSchedules[processID] = sched
	n.batchScheduleMu.Unlock()
}

// handleBatchScheduling serves GET /batch/scheduling[?process=pid]: the last
// batch plan's bond distribution and capacity/stake/weight numbers. Read-only,
// no signature; the same information the coordinator used for assignment.
func (n *Node) handleBatchScheduling(w http.ResponseWriter, r *http.Request) {
	pid := r.URL.Query().Get("process")
	w.Header().Set("Content-Type", "application/json")
	if pid != "" {
		s, ok := n.BatchScheduling(pid)
		if !ok {
			http.Error(w, "no batch schedule for process", http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(s) //nolint:errcheck
		return
	}
	_ = json.NewEncoder(w).Encode(struct {
		Processes map[string]BatchSchedule `json:"processes"`
	}{Processes: n.BatchSchedulingAll()}) //nolint:errcheck
}

// batchShardMothers returns the eligible mothers plus their scheduling inputs.
// shard assignment plus their compute weights.
//
// Eligibility: a member whose applied frontier is within batchLaggardWindow
// of the most-current member. A laggard assigned a block can never complete
// its own prefix, stalling every later block behind it. Unreachable members
// are NOT assigned work (their shard RPC would fail and burn/requeue slots);
// they still receive every log by gossip and rejoin when reachable. Fail-open:
// when no member answers, the full set is returned with equal weights.
//
// Weight: the node's CPU budget divided by (1 + active batch shards), so a
// busy mother receives proportionally fewer messages. For a GPU-declared
// process, GPU memory (1 GiB ≈ 1 CPU-equivalent) raises a GPU-capable mother's
// weight.
func (n *Node) batchShardMothers(ctx context.Context, processID string, mothers []string, gpuProcess bool) ([]string, map[string]batchMotherInput) {
	if len(mothers) == 0 {
		return nil, nil
	}
	type answer struct {
		entry string
		stats motherStats
		ok    bool
	}
	answers := make([]answer, 0, len(mothers))
	if len(mothers) == 1 {
		entry := mothers[0]
		if n.isSelfMotherEntry(entry) {
			answers = append(answers, answer{entry: entry, stats: n.selfMotherStats(processID), ok: true})
		} else if u := n.resolveMotherEntry(entry); u != "" {
			pctx, cancel := context.WithTimeout(ctx, meshSlotProbeTimeout)
			st, err := n.fetchMotherStats(pctx, u, processID)
			cancel()
			answers = append(answers, answer{entry: entry, stats: st, ok: err == nil})
		} else {
			answers = append(answers, answer{entry: entry})
		}
		bond := n.motherBond(entry)
		w := batchWeight(answers[0].stats, gpuProcess, bond)
		return []string{entry}, map[string]batchMotherInput{
			entry: {stats: answers[0].stats, bond: bond, stakeFactor: stakeFactor(bond), weight: w},
		}
	}

	pctx, cancel := context.WithTimeout(ctx, meshSlotProbeTimeout)
	defer cancel()
	ch := make(chan answer, len(mothers))
	for _, m := range mothers {
		go func(entry string) {
			if n.isSelfMotherEntry(entry) {
				ch <- answer{entry: entry, stats: n.selfMotherStats(processID), ok: true}
				return
			}
			u := n.resolveMotherEntry(entry)
			if u == "" {
				ch <- answer{entry: entry}
				return
			}
			st, err := n.fetchMotherStats(pctx, u, processID)
			ch <- answer{entry: entry, stats: st, ok: err == nil}
		}(m)
	}
	var maxApplied uint64
	got := make(map[string]answer, len(mothers))
	for range mothers {
		a := <-ch
		got[a.entry] = a
		if a.ok && a.stats.Applied > maxApplied {
			maxApplied = a.stats.Applied
		}
	}
	// Build in the caller's mother order for deterministic plans.
	eligible := make([]string, 0, len(mothers))
	inputs := make(map[string]batchMotherInput, len(mothers))
	reachable := 0
	for _, a := range got {
		if a.ok {
			reachable++
		}
	}
	if reachable > 0 {
		for _, m := range mothers {
			a, ok := got[m]
			if !ok || !a.ok {
				continue
			}
			// maxApplied==0 means every reachable member is at the same
			// start (a fresh process); nobody is a laggard.
			if maxApplied > 0 && a.stats.Applied+batchLaggardWindow < maxApplied {
				continue
			}
			bond := n.motherBond(m)
			eligible = append(eligible, m)
			inputs[m] = batchMotherInput{
				stats:       a.stats,
				bond:        bond,
				stakeFactor: stakeFactor(bond),
				weight:      batchWeight(a.stats, gpuProcess, bond),
			}
		}
	}
	if len(eligible) == 0 {
		// Fail-open: nobody answered (or everyone lagged). Assign across the
		// full set with equal weights; shard failures are accounted for.
		eligible = append(eligible, mothers...)
		for _, m := range eligible {
			st := got[m].stats
			bond := n.motherBond(m)
			inputs[m] = batchMotherInput{
				stats:       st,
				bond:        bond,
				stakeFactor: stakeFactor(bond),
				weight:      1,
			}
		}
	}
	return eligible, inputs
}

// stakeWeightCap bounds how much a large bond can multiply a mother's share.
// Stake is a commitment signal, not a throughput signal: without a cap a
// high-bond/low-CPU node would receive most shards and become the batch
// bottleneck. A 64x bond already reaches the cap.
const stakeWeightCap = 8.0

// formatHBBig renders a base-unit amount as a whole-HB decimal string without
// narrowing to uint64 (a 100,000 HB bond is 1e23).
func formatHBBig(v *big.Int) string {
	if v == nil {
		return "0"
	}
	r := new(big.Rat).SetFrac(v, big.NewInt(1_000_000_000_000_000_000))
	s := r.FloatString(6)
	s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	if s == "" {
		s = "0"
	}
	return s + " HB"
}

// stakeFactor maps a bonded amount to a concave multiplier:
//
//	0 / below BondMinimum -> 1 (CPU base share)
//	BondMinimum            -> 1
//	2x BondMinimum         -> ~1.41
//	4x BondMinimum         -> 2
//	16x BondMinimum        -> 4
//	64x+ BondMinimum       -> 8 (cap)
//
// Concave and capped on purpose: increasing stake raises the share, but the
// CPU term and the active-shard load still decide who can actually execute.
// Bond amounts are big.Int (a 100,000 HB minimum is 1e23), so the ratio is
// computed in big.Float and can reach the 8x cap.
func stakeFactor(bond *big.Int) float64 {
	if bond == nil || bond.Sign() <= 0 || bond.Cmp(scp.BondMinimum) < 0 {
		return 1
	}
	ratio, _ := new(big.Float).Quo(
		new(big.Float).SetInt(bond),
		new(big.Float).SetInt(scp.BondMinimum),
	).Float64()
	return stakeFactorRatio(ratio)
}

// stakeFactorRatio is the unclamped-bond form: sqrt(ratio), clamped to
// [1, stakeWeightCap]. Split out so the cap is testable without a bond value
// the current uint64 stake vault cannot represent.
func stakeFactorRatio(ratio float64) float64 {
	if ratio <= 1 {
		return 1
	}
	f := math.Sqrt(ratio)
	if f < 1 {
		f = 1
	}
	if f > stakeWeightCap {
		f = stakeWeightCap
	}
	return f
}

// motherBond reads a mother's bonded amount from THIS coordinator's replicated
// stake-vault state. It is a chain fact, not a self-report: an operator cannot
// inflate its share by claiming a bond it does not hold. Zero is returned when
// the stake vault is not replicated yet or a URL-form entry has no learned
// key binding; the caller then uses the base (CPU-only) weight.
func (n *Node) motherBond(entry string) *big.Int {
	if !n.Engine.StakeViewReady() {
		return new(big.Int)
	}
	if n.isSelfMotherEntry(entry) {
		return n.Engine.BondOf(n.Keys.Address())
	}
	key, _ := n.canonicalMother(entry)
	if key == "" {
		return new(big.Int)
	}
	raw, err := hex.DecodeString(key)
	if err != nil || len(raw) != 32 {
		return new(big.Int)
	}
	var addr hash.H256
	copy(addr[:], raw)
	return n.Engine.BondOf(addr)
}

// batchWeight converts a mother's capacity/load/stake into a relative
// assignment weight. Non-positive or missing capacities fall back to 1 so a
// node that does not advertise the new /applied fields still participates
// equally. The stake factor is capped by stakeFactor.
func batchWeight(st motherStats, gpuProcess bool, bond *big.Int) float64 {
	w := st.CPUs
	switch {
	case w <= 0:
		// Old node without the capacity fields: do not starve it. Equal
		// weight keeps it participating alongside advertised capacities.
		w = 1
	case w < 0.5:
		w = 0.5
	}
	if gpuProcess && st.GPUMem > 0 {
		if gw := float64(st.GPUMem) / (1 << 30); gw > w {
			w = gw
		}
	}
	w *= stakeFactor(bond)
	w = w / (1 + float64(st.ActiveShards))
	if w <= 0 {
		return 1
	}
	return w
}

// tryBatchDrain runs the batch-coordinator path for one process. Called from
// the drain goroutine when the process is batch-enabled, the queue is deep,
// and this node is the acting primary. Returns true when it handled the
// process; false = "not this tick, fall through to the sequential path".
//
// Concurrency: Begin() holds the mempool's in-flight guard for the whole
// batch — no sequential drainer (and no second batch) can touch the process
// until Done() immediately before consume. The drain cycle starts the next
// batch right after this returns.
func (n *Node) tryBatchDrain(ctx context.Context, processID string) bool {
	head, err := n.Mempool.Begin(processID)
	if err != nil {
		return false // lost the process to another drainer / batch in flight
	}
	// The batch owns the process until consume. The mempool in-flight guard
	// stays held through the WHOLE commit (not just the build): releasing it
	// at dispatch let the next tick Begin the next queued entry — which was
	// one of THIS batch's still-queued messages — and dispatch it twice. It
	// is released immediately BEFORE consume below, so a requeued head is
	// re-submitted after Done clears its in-flight id.
	// bail re-queues the popped head and releases the in-flight guard so the
	// sequential path (this tick's fall-through) can process it. Done() must
	// run FIRST: Begin keeps the entry's msgIndex until Done (crash
	// durability), so Mempool.Restore's O(1) dedupe would see the entry
	// "already present" and silently drop it — every bail LOST the head.
	// That latent bug surfaced the moment batch became the default: the
	// same-key conflict test lost its second message to a refused batch.
	bail := func() {
		n.Mempool.Done(processID)
		if _, serr := n.Mempool.Submit(head.Msg, head.Fee); serr != nil {
			log.Printf("node %s: batch %s: re-queue head %x: %v", n.ID, processID, head.Msg.ID, serr)
		}
	}
	// This process has a batch committing from dispatch until consume below.
	batchBusy.Store(processID, struct{}{})
	defer batchBusy.Delete(processID)

	// The batch: the popped head + up to batchMaxSize-1 queued entries
	// (fee-ordered copies — the queue still holds them until Drop).
	batch := make([]mempool.Entry, 0, batchMaxSize)
	batch = append(batch, *head)
	for _, e := range n.Mempool.PendingEntries(processID) {
		if len(batch) >= batchMaxSize {
			break
		}
		batch = append(batch, e)
	}
	if len(batch) < 2 {
		bail()
		return false
	}
	msgs := make([]types.Message, len(batch))
	fees := make([]uint64, len(batch))
	for i, e := range batch {
		msgs[i], fees[i] = e.Msg, e.Fee
	}

	// Write-batch balance pre-check: compute the actual liability under the
	// process's FeePolicy and check each real payer wallet. OwnerPays checks
	// the process wallet; SenderPays checks each sender; Split checks the
	// process share and each sender's complement. The read reserve floor
	// protects reads, not commit fees, and is deliberately NOT applied here.
	if proc, ok := n.Engine.GetProcess(processID); ok {
		if _, known := n.Engine.ProcessWalletCanPay(processID, 0); known {
			ownerNeed := new(big.Int)
			senderNeed := map[hash.H256]*big.Int{}
			for i, msg := range msgs {
				fee := fees[i]
				switch proc.FeePolicy {
				case types.FeePolicySenderPays:
					if senderNeed[msg.From] == nil {
						senderNeed[msg.From] = new(big.Int)
					}
					senderNeed[msg.From].Add(senderNeed[msg.From], new(big.Int).SetUint64(fee))
				case types.FeePolicySplit:
					ownerShare := fee * uint64(proc.FeeSplit) / 100
					ownerNeed.Add(ownerNeed, new(big.Int).SetUint64(ownerShare))
					if senderNeed[msg.From] == nil {
						senderNeed[msg.From] = new(big.Int)
					}
					senderNeed[msg.From].Add(senderNeed[msg.From], new(big.Int).SetUint64(fee-ownerShare))
				default: // OwnerPays
					ownerNeed.Add(ownerNeed, new(big.Int).SetUint64(fee))
				}
			}
			if ownerNeed.Sign() > 0 {
				if okPay, known := n.Engine.ProcessWalletCanPay(processID, ownerNeed.Uint64()); known && !okPay {
					log.Printf("node %s: batch %s: process wallet cannot cover owner share %s — requeue", n.ID, processID, ownerNeed.String())
					bail()
					return false
				}
			}
			for sender, need := range senderNeed {
				if n.Engine.HBBalance(sender).Cmp(need) < 0 {
					log.Printf("node %s: batch %s: sender %x cannot cover %s — requeue", n.ID, processID, sender[:8], need.String())
					bail()
					return false
				}
			}
		}
	}

	// Engine-managed messages have NO VM action (settles, bills, topups,
	// owner commands — scp.IsEngineManaged): SendMessageAtSlot, the batch's
	// commit entry, executes straight through the target's VM and would
	// commit each of them as a deterministic FAILED log — the settlement or
	// charge is silently lost while the slot burns. The batch must decline;
	// bail() re-queues the head and the sequential path (SendMessage, which
	// routes every engine branch) drains until the management message has
	// passed, after which batching resumes.
	//
	// INTER-PROCESS messages are declined for the same reason one level up:
	// their attestation is bound to the parent log, and a batch may delegate
	// the shard to a mother that has not applied that parent yet. The batch
	// commit entry would then record a deterministic FAILED log and the
	// emission is lost. The sequential path keeps the message pending until
	// the parent is visible and retries. (Escrow/Credit-Notice is the live
	// case this protects.)
	for _, msg := range msgs {
		if scp.IsEngineManaged(msg) {
			bail()
			return false
		}
		if msg.FromProcess != "" || msg.ParentTxID != (hash.H256{}) {
			log.Printf("node %s: batch %s: inter-process message %x — sequential path", n.ID, processID, msg.ID[:8])
			bail()
			return false
		}
	}

	// Declared write footprints (route + per-slot registration).
	declareds := make([][]string, len(msgs))
	for i, msg := range msgs {
		declareds[i] = n.Engine.DeclareKeys(msg)
	}

	// Shard executor set + weights, computed ONCE per batch so the slot block
	// reorder and the shard routing agree on the same mapping. The set is the
	// process's designated mothers (explicit pinned list first — the ring
	// returns empty without a hash ring), filtered to reachable members that
	// are within the laggard window. A laggard assigned a block can never
	// complete its own prefix, stalling every sibling behind it; an
	// unreachable member would only burn/requeue the shard's slots. Both still
	// receive every log by gossip and rejoin when they catch up.
	proc, hasProc := n.Engine.GetProcess(processID)
	var motherSet []string
	if hasProc {
		motherSet = proc.Mothers
	}
	if len(motherSet) == 0 {
		motherSet = n.AssignRoles(processID, 0).Mothers
	}
	gpuProcess := hasProc && (proc.Compute == "gpu" || proc.Compute == "hybrid")
	shardMothers, motherInputs := n.batchShardMothers(ctx, processID, motherSet, gpuProcess)
	shardWeights := make(map[string]float64, len(motherInputs))
	for m, in := range motherInputs {
		shardWeights[m] = in.weight
	}
	// Tie-break preference: keep the coordinator first among equal-weight
	// mothers. PlanBatch preserves this order, so an equal-capacity mesh does
	// not route the hot group over the network for no throughput gain.
	for i, m := range shardMothers {
		if n.isSelfMotherEntry(m) {
			if i > 0 {
				shardMothers = append([]string{m}, append(shardMothers[:i], shardMothers[i+1:]...)...)
			}
			break
		}
	}
	plan := scp.PlanBatch(msgs, declareds, shardMothers, shardWeights)
	if len(plan.Order) != len(msgs) {
		log.Printf("node %s: batch %s: no routable mother set — falling through", n.ID, processID)
		bail()
		return false
	}

	// CONTIGUOUS SLOT BLOCKS (throughput): reorder the batch by assigned
	// mother BEFORE the range reservation, so each shard's reserved slots form
	// a CONSECUTIVE block. Interleaved slots forced every shard to wait out
	// its siblings' in-between commits one slot at a time (~a gossip hop per
	// slot — the ~2s batch cadence that made batching SLOWER than the
	// sequential path); with blocks, each mother commits its block locally
	// back-to-back and only block boundaries need cross-shard prefix waits.
	// Every downstream step (reservation, shard building, failure accounting,
	// consume) uses the same reordered arrays.
	{
		order := plan.Order
		nm := make([]types.Message, len(msgs))
		nf := make([]uint64, len(fees))
		nd := make([][]string, len(declareds))
		nb := make([]mempool.Entry, len(batch))
		for i, j := range order {
			nm[i], nf[i], nd[i], nb[i] = msgs[j], fees[j], declareds[j], batch[j]
		}
		msgs, fees, declareds, batch = nm, nf, nd, nb
	}

	// 1. SPLIT-BRAIN GATE: no slot-RANGE reservation while a majority of the
	// designated mother set is unreachable — a partitioned coordinator must
	// not delegate shards carrying slot numbers the majority island is also
	// handing out (same rule as the single-slot gates; the batch path
	// reservres dozens at once, so the stakes are higher). The mempool hold
	// restores the entries; they drain after heal.
	var gateMothers []string
	if p, ok := n.Engine.GetProcess(processID); ok {
		gateMothers = p.Mothers
	}
	if len(gateMothers) == 0 {
		gateMothers = n.AssignRoles(processID, 0).Mothers
	}
	if len(gateMothers) > 1 {
		qctx, qcancel := context.WithTimeout(ctx, 2*time.Second)
		quorum := n.motherQuorumReached(qctx, gateMothers, processID)
		qcancel()
		if !quorum {
			log.Printf("node %s: batch %s: mother quorum lost (partitioned minority) — holding batch drain", n.ID, processID)
			bail()
			return false
		}
	}
	// 1a. IN-FLIGHT WINDOW GATE: never stack a new reservation on top of
	// unresolved ones. When prior batches/grants are still in flight (or
	// their voids are still landing), granted far exceeds applied and the
	// applied frontier is stalled — a new reservation only digs the hole
	// deeper (the requeue amplification observed live: 46→97-tx batches,
	// 120s shard timeouts, the whole process wedged). Wait for the frontier
	// to catch up; the sequential path and the void ladder drain the
	// backlog while this node sits out.
	if g, a := n.Engine.GrantedSlot(processID), n.Engine.AppliedSlot(processID); g > a && g-a > batchInFlightWindow {
		log.Printf("node %s: batch %s: %d slots in flight (granted=%d applied=%d) — frontier catching up, not reserving", n.ID, processID, g-a, g, a)
		bail()
		return false
	}
	// 1b. Reserve the slot range — all-or-nothing against grants OUTSIDE the
	// batch. Repeated keys inside the range are legal: the planner put every
	// message sharing a key on the same shard/mother, where they execute in
	// slot order, and the in-flight refcount holds the key until the last of
	// them commits or voids.
	start, err := n.Engine.RequestSlotRange(processID, msgs, declareds)
	if err != nil {
		log.Printf("node %s: batch %s: slot range refused: %v", n.ID, processID, err)
		bail()
		return false
	}
	for i := range msgs {
		batchReserved.Store(processID+"@"+strconv.FormatUint(start+uint64(i), 10), struct{}{})
	}

	// 2. Build shards from the SAME plan the slot order used: every conflict
	// group is wholly on one mother, and a mother's slots are contiguous.
	mothers := shardMothers
	shards := scp.BuildShardsPlanned(msgs, declareds, plan, start)
	if len(shards) == 0 {
		// Defensive: the plan was validated before reserving, so this cannot
		// happen. If it ever does, the void ladder recovers the reserved
		// slots; never consume the entries (the zero-shard drop bug).
		log.Printf("node %s: batch %s: planned layout produced no shards — falling through", n.ID, processID)
		bail()
		return false
	}
	n.recordBatchSchedule(processID, plan, motherInputs, len(msgs))
	// Layout diagnostics: a duplicate message in the batch or a slot owned by
	// two shards would let two mothers commit different logs at one reserved
	// slot — the fork this batch path must never produce. Log the layout so
	// any future fork is attributable at a glance.
	seenMsg := map[hash.H256]struct{}{}
	for i, m := range msgs {
		if _, dup := seenMsg[m.ID]; dup {
			log.Printf("node %s: batch %s: DUPLICATE msg %x at index %d", n.ID, processID, m.ID[:8], i)
		}
		seenMsg[m.ID] = struct{}{}
	}
	seenSlot := map[uint64]string{}
	for _, sh := range shards {
		for _, sl := range sh.Slots {
			if prev, dup := seenSlot[sl]; dup {
				log.Printf("node %s: batch %s: SLOT %d ASSIGNED TWICE (shards %s and %s)", n.ID, processID, sl, prev, sh.Mother)
			}
			seenSlot[sl] = sh.Mother
		}
		log.Printf("node %s: batch %s: shard → %s: %d msgs slots %v", n.ID, processID, sh.Mother, len(sh.Msgs), sh.Slots)
	}

	// 3. Delegate remote shards and execute the local shard — CONCURRENTLY:
	// every mother commits its own slots at the same time; the catch-up
	// ladder interleaves them into the canonical schedule.
	localIdx := -1
	type shardOutcome struct {
		res *scp.ShardResult
		rpc bool // RPC succeeded (result meaningful)
	}
	outcomes := make([]*shardOutcome, len(shards))
	var wg sync.WaitGroup
	for i := range shards {
		sh := &shards[i]
		if n.isSelfMotherEntry(sh.Mother) {
			localIdx = i
			continue
		}
		wg.Add(1)
		go func(i int, sh *scp.BatchShard) {
			defer wg.Done()
			res, err := n.dispatchShard(ctx, sh, processID, nil)
			if err != nil {
				log.Printf("node %s: batch %s: shard to %s failed: %v", n.ID, processID, sh.Mother, err)
				outcomes[i] = &shardOutcome{rpc: false}
				return
			}
			outcomes[i] = &shardOutcome{res: res, rpc: true}
		}(i, sh)
	}
	if localIdx >= 0 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			n.batchActiveShards.Add(1)
			defer n.batchActiveShards.Add(-1)
			outcomes[i] = &shardOutcome{res: n.executeShardLocal(ctx, &shards[i], processID), rpc: true}
		}(localIdx)
	}
	// Every shard is dispatched; wait for the batch to commit. The mempool
	// in-flight guard is still held (see the defer after Begin), so this
	// process cannot start another batch or fall through to the sequential
	// path until the batch is consumed below.
	wg.Wait()

	// Batch slots committed or rolled back — the aura exemption is over.
	for i := range msgs {
		batchReserved.Delete(processID + "@" + strconv.FormatUint(start+uint64(i), 10))
	}

	// 4. Failure accounting. Committed slots stay; slots that FAILED get
	// voided (dead-grant ladder: the void gossips, the schedule advances,
	// held grants on executors clear); slots with UNKNOWN outcome (RPC
	// died mid-shard) are left to the recovery ladders — gossip delivers
	// whatever committed, and the void loop burns grants that never
	// committed. All messages whose slot did not commit are requeued:
	// IsMsgCommitted dedupe makes a requeue of an actually-committed tx a
	// harmless no-op.
	failedMsg := map[hash.H256]bool{}
	for i := range shards {
		out := outcomes[i]
		sh := &shards[i]
		switch {
		case out == nil || !out.rpc:
			// Unknown outcome (RPC died mid-shard). Requeue the messages
			// (dedupe protects), and VOID the reserved slots UNLESS the
			// mesh shows them already committed: a dead grant blocks the
			// whole schedule until the slow void loop burns it, stalling
			// every later slot behind a hole (observed live: mulr stalled
			// at "prefix [238,323) never completed"). Checking the mesh's
			// max applied slot first keeps the void race-safe: if the
			// executor committed before dying, the gossip has (or will)
			// reach someone and we skip the void — catch-up fetches it.
			for _, m := range sh.Msgs {
				failedMsg[m.ID] = true
			}
			maxApplied, _, merr := n.meshApplied(ctx, mothers, processID)
			for _, slot := range sh.Slots {
				if merr != nil || maxApplied <= slot {
					n.emitVoid(ctx, processID, slot, hash.H256{})
				}
			}
		case len(out.res.FailedSlots) > 0:
			for _, fs := range out.res.FailedSlots {
				n.emitVoid(ctx, processID, fs.Slot, hash.H256{})
				if fs.Slot >= start && fs.Slot < start+uint64(len(msgs)) {
					failedMsg[msgs[fs.Slot-start].ID] = true
				}
			}
		}
	}

	// 5. Consume: drop committed entries; requeue failed/unknown ones. Done
	// runs FIRST: Begin kept the head's msgIndex until then, so a requeued
	// head must be re-submitted after the in-flight id is cleared (otherwise
	// Submit's O(1) dedupe sees it as "already present" and drops it).
	n.Mempool.Done(processID)
	for _, e := range batch {
		if failedMsg[e.Msg.ID] {
			// EXACTLY-ONCE BEFORE REQUEUE (§18.54): `IsMsgCommitted` is a
			// LOCAL ledger fact. A shard whose RPC died mid-commit may have
			// committed on the executor, whose log has not reached this
			// coordinator yet — requeueing it here would grant it a FRESH
			// slot and execute it a second time (the double-apply of
			// §18.46: the same transfer moving its units twice). Ask the
			// mother set instead: one reachable member's ledger settles it.
			// Fail-open, like every mesh probe — an unreachable mesh
			// requeues as before, and the commit-time msg-id gate still
			// refuses the second application on whatever replica executes.
			if _, committed := n.meshMsgCommitted(ctx, processID, e.Msg.ID); committed {
				log.Printf("node %s: batch %s: %x already committed on the mesh — dropping the requeue (exactly-once)", n.ID, processID, e.Msg.ID[:4])
				n.Mempool.Drop(e.Msg.ID)
				continue
			}
			if _, err := n.Mempool.Submit(e.Msg, e.Fee); err != nil {
				log.Printf("node %s: batch requeue %x: %v", n.ID, e.Msg.ID, err)
			}
			continue
		}
		n.Mempool.Drop(e.Msg.ID)
	}
	// (The mempool guard was released immediately above, after the batch had
	// committed; the next batch starts from the drain cycle, not a concurrent
	// tick — batchBusy still covers this function.)
	log.Printf("node %s: BATCH %s: %d txs across %d shards (slots %d..%d), %d requeued",
		n.ID, processID, len(msgs), len(shards), start, start+uint64(len(msgs))-1, len(failedMsg))
	return true
}

// dispatchShard POSTs a shard to its executor mother and returns its result.
// The snapshot parameter is reserved for future optimistic execution
// (executors currently execute against their own committed state — disjoint
// keys + the freshness ladder make that correct).
func (n *Node) dispatchShard(ctx context.Context, sh *scp.BatchShard, processID string, snapshot map[string][]byte) (*scp.ShardResult, error) {
	_ = snapshot
	payload := scp.ShardPayload{
		ProcessID: processID,
		Msgs:      sh.Msgs,
		Slots:     sh.Slots,
		Declared:  sh.Declared,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	ctxT, cancel := context.WithTimeout(ctx, batchExecuteTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctxT, http.MethodPost, sh.Mother+"/batch/execute", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	// /batch/execute commits a shard on the executor: signed peer identity
	// required (§18.40).
	n.SignPeerRequest(req, raw)
	client := n.netClient()
	client.Timeout = batchExecuteTimeout
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, string(body))
	}
	var out scp.ShardResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// handleBatchExecute is the executor side: POST /batch/execute. A designated
// mother receives a shard, adopts the coordinator's grants, COMMITS each
// message at its reserved slot (SendMessageAtSlot — this node IS that
// slot's single writer), and replies with its signed logs. The commits
// gossip mesh-wide like any other; the coordinator's reply just saves it a
// round of discovery.
func (n *Node) handleBatchExecute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var payload scp.ShardPayload
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&payload); err != nil {
		http.Error(w, "bad payload: "+err.Error(), http.StatusBadRequest)
		return
	}
	if payload.ProcessID == "" || len(payload.Msgs) == 0 ||
		len(payload.Msgs) != len(payload.Slots) || len(payload.Msgs) > batchMaxShardSize {
		http.Error(w, "shard shape mismatch", http.StatusBadRequest)
		return
	}
	// Executor must be a designated mother of the process — checked
	// against the process's OWN pinned mother set (alias-aware), not the
	// ring (a ringless node would misjudge every request).
	var mothers []string
	if p, ok := n.Engine.GetProcess(payload.ProcessID); ok {
		mothers = p.Mothers
	}
	if len(mothers) == 0 {
		mothers = n.AssignRoles(payload.ProcessID, 0).Mothers
	}
	isMother := false
	for _, m := range mothers {
		if n.isSelfMotherEntry(m) {
			isMother = true
			break
		}
	}
	if !isMother && len(mothers) > 0 {
		http.Error(w, "not a designated mother", http.StatusForbidden)
		return
	}
	log.Printf("node %s: shard recv %s: %d msgs slots %v", n.ID, payload.ProcessID, len(payload.Msgs), payload.Slots)
	n.batchActiveShards.Add(1)
	defer n.batchActiveShards.Add(-1)
	res := n.executeShardLocal(r.Context(), &scp.BatchShard{
		Msgs:     payload.Msgs,
		Slots:    payload.Slots,
		Declared: payload.Declared,
	}, payload.ProcessID)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res) //nolint:errcheck // best-effort reply
}

// executeShardLocal executes (and COMMITS) one shard — remote request or
// coordinator-local: adopt grants, then commit each message at its reserved
// slot, waiting out sibling shards' interleaved commits.
func (n *Node) executeShardLocal(ctx context.Context, sh *scp.BatchShard, processID string) *scp.ShardResult {
	res := &scp.ShardResult{}
	for i, msg := range sh.Msgs {
		slot := sh.Slots[i]
		// ADOPTED-GRANT SANITY (always-on, local, free): the batch exemption
		// skips the commit-time aura PROBE (network), but it must never skip
		// the in-memory ledger check. A slot this executor is about to fill
		// can already be known-taken HERE: the frontier moved past it (a void
		// advanced the schedule, or a sibling committed it), or the grant
		// ledger holds a DIFFERENT message for it. Committing then would put
		// a second live log at one slot — the remaining fork class (observed:
		// batch-void churn re-filled a slot under the mesh-probe's 20 s
		// gate). Skip; catch-up carries the winner's log. The check runs
		// BEFORE RecordObservedGrant so it sees the pre-adoption ledger.
		if !n.Engine.ConfirmSlot(processID, slot, msg.ID) {
			committed := n.Engine.IsMsgCommitted(msg.ID)
			log.Printf("node %s: shard exec %s@%d skipped: slot already filled or claimed (msg committed=%v)", n.ID, processID, slot, committed)
			if !committed {
				// Do NOT let the coordinator consume this as "committed": the
				// slot was lost to a void/frontier move or another grant. Report
				// it so the coordinator voids/requeues the message; silent
				// omission lost transactions from same-key batches.
				res.FailedSlots = append(res.FailedSlots, scp.FailedSlot{
					Slot:  slot,
					MsgID: fmt.Sprintf("%x", msg.ID[:]),
					Error: "slot already filled or claimed",
				})
			}
			continue
		}
		// Mark the adopted slot as batch-coordinated: the PreCommitHook
		// skips the (redundant, burst-fragile) aura probe for it. The
		// commit-time fork gate + freshness check still apply.
		batchReserved.Store(processID+"@"+strconv.FormatUint(slot, 10), struct{}{})
		defer batchReserved.Delete(processID + "@" + strconv.FormatUint(slot, 10))
		// Adopt the coordinator's grant (idempotent): advances our grant
		// counter past the batch and records the message for recovery.
		n.Engine.RecordObservedGrant(processID, slot, msg)
		logr, err := n.commitAtSlotWithCatchup(ctx, msg, slot)
		if err != nil {
			log.Printf("node %s: shard exec %s@%d failed: %v", n.ID, msg.ProcessID, slot, err)
			res.FailedSlots = append(res.FailedSlots, scp.FailedSlot{
				Slot:  slot,
				MsgID: fmt.Sprintf("%x", msg.ID[:]),
			})
			continue
		}
		if logr != nil {
			res.Logs = append(res.Logs, logr)
		} else {
			log.Printf("node %s: shard exec %s@%d returned nil log (msg committed=%v applied=%d)",
				n.ID, processID, slot, n.Engine.IsMsgCommitted(msg.ID), n.Engine.AppliedSlot(processID))
		}
	}
	return res
}

// meshSlotFilled reports whether any reachable mother has applied PAST the
// slot for the process — proof the slot already holds a committed log (the
// per-process schedule is contiguous, so a frontier beyond N means N is
// filled somewhere). Unreachable members are skipped (cannot contradict),
// so an all-unreachable mesh answers "not filled" and the commit proceeds
// exactly as before.
func (n *Node) meshSlotFilled(ctx context.Context, processID string, slot uint64) bool {
	if n.Engine.AppliedSlot(processID) > slot {
		return true
	}
	mothers := n.AssignRoles(processID, 0).Mothers
	if len(mothers) == 0 {
		if p, ok := n.Engine.GetProcess(processID); ok {
			mothers = p.Mothers
		}
	}
	// Hard-bound the probe: the guard runs inside the shard commit path and
	// must never add more than a fraction of a commit to it. A mother too
	// slow to answer is treated as "cannot contradict" (fail-open), exactly
	// like the confirm probe.
	pctx, cancel := context.WithTimeout(ctx, meshSlotProbeTimeout)
	defer cancel()
	ch := make(chan bool, len(mothers))
	probes := 0
	for _, m := range mothers {
		if n.isSelfMotherEntry(m) {
			continue
		}
		u := n.resolveMotherEntry(m)
		if u == "" {
			continue
		}
		probes++
		go func(mother string) {
			st, err := n.fetchMotherStats(pctx, mother, processID)
			select {
			case ch <- err == nil && st.Applied > slot:
			default:
			}
		}(u)
	}
	for i := 0; i < probes; i++ {
		if <-ch {
			return true // first proof wins — do not wait on the rest
		}
	}
	return false
}

// meshSlotProbeTimeout bounds one meshSlotFilled probe round.
const meshSlotProbeTimeout = 300 * time.Millisecond

// commitAtSlotWithCatchup commits at a pre-reserved slot, waiting out the
// interleaved commits of SIBLING shards (each mother commits concurrently;
// a later slot must wait for its canonical prefix). Mirrors the
// executeMessage PrefixGapError ladder: catch up, re-check, retry at the
// SAME held slot — disjoint keys make the re-execution against fresher
// state byte-identical, and the freshness check proves it per commit.
func (n *Node) commitAtSlotWithCatchup(ctx context.Context, msg types.Message, slot uint64) (*types.ExecutionLog, error) {
	first := time.Now()
	for attempt := 0; attempt < 8; attempt++ {
		// EXACTLY-ONCE GUARD (delayed shard commit): a shard can stall for
		// MINUTES (IO stalls of 7s+, prefix waits) while the coordinator's
		// stale-grant recovery fills the reserved slot with a
		// state-equivalent log. Committing the delayed copy then would put
		// TWO live logs at one slot — the live fork this ladder must never
		// produce (observed: a 3-minute-stalled shard committed its copy
		// seconds after the recovery filled the slot). The probe runs ONLY
		// for genuinely delayed commits (past the 20s mark — recovery can
		// only fire after the 30s void timeout, so nothing can have filled
		// the slot before that): under deep-queue churn, ordinary retries
		// are frequent and a per-retry probe was itself a throughput drag.
		if attempt > 0 && time.Since(first) > 20*time.Second && n.meshSlotFilled(ctx, msg.ProcessID, slot) {
			if n.Engine.IsMsgCommitted(msg.ID) {
				return nil, nil // our message already landed (same effect)
			}
			log.Printf("node %s: shard exec %s@%d skipped: slot already filled on the mesh (exactly-once)", n.ID, msg.ProcessID, slot)
			return nil, nil // slot covered; the coordinator drops the entry
		}
		logr, err := n.Engine.SendMessageAtSlot(ctx, msg, n.Keys, slot)
		if err == nil {
			return logr, nil
		}
		var pg *scp.PrefixGapError
		if !errors.As(err, &pg) {
			return nil, err
		}
		if err := n.catchUpPrefix(ctx, pg.Process, pg.To); err != nil {
			return nil, err
		}
		// A sibling may have committed THIS exact message while we caught
		// up (shouldn't happen with disjoint shards, but exactly-once wins).
		if n.Engine.IsMsgCommitted(msg.ID) {
			return nil, nil
		}
		if n.Engine.AppliedSlot(pg.Process) > pg.To {
			// Our slot was superseded while waiting (voided by the
			// coordinator's failure handling) — do not commit into a dead
			// slot; the coordinator requeues.
			return nil, fmt.Errorf("batch slot %d superseded while waiting", slot)
		}
	}
	return nil, fmt.Errorf("%w: batch slot %d never settled", ErrPrefixUnsettled, slot)
}
