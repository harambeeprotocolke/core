// Package mempool implements Harambee's priority mempool (Phase 0): a
// per-process queue of pending messages ordered by fee (highest first, FIFO
// on ties), with an in-flight guard ensuring a node executes at most one
// message per process at a time — the deterministic per-process ordering the
// SCP pipeline needs. It is the node's proposal buffer, feeding SendMessage.
package mempool

import (
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/types"
)

// Admission errors returned by Validate policies so callers can distinguish
// why a message was rejected. The node's policy returns these (wrapped).
var (
	// ErrBadMessageID: the declared message id does not match its content.
	ErrBadMessageID = errors.New("mempool: message id does not match content")
	// ErrBadSender: the declared From address does not match the embedded
	// public key.
	ErrBadSender = errors.New("mempool: sender address does not match public key")
	// ErrBadSignature: the message signature does not verify.
	ErrBadSignature = errors.New("mempool: message signature invalid")
	// ErrTimestampSkew: the message timestamp is outside the allowed window.
	ErrTimestampSkew = errors.New("mempool: timestamp outside allowed skew")
	// ErrMessageTooLarge: the payload exceeds the maximum message size.
	ErrMessageTooLarge = errors.New("mempool: message exceeds maximum size")
	// ErrFeeTooLow: the fee is below the required minimum.
	ErrFeeTooLow = errors.New("mempool: fee below minimum")
	// ErrUnknownProcess: the message targets a process this node does not run.
	ErrUnknownProcess = errors.New("mempool: unknown process")
	// ErrBadPriority: the declared priority band is invalid.
	ErrBadPriority = errors.New("mempool: invalid priority band")
	// ErrFeeBelowBanded: the fee is below the banded minimum for the
	// message's declared priority on its target process (SDD §11.2).
	ErrFeeBelowBanded = errors.New("mempool: fee below banded minimum")
	// ErrIdentityRequired: the target process requires an identity wallet
	// and the message carries none (or an unacceptable one) — SDD §9.4.
	ErrIdentityRequired = errors.New("mempool: process requires an identity wallet")
	// ErrInsufficientHB: the sender does not hold enough HB in the genesis
	// ledger to cover the declared fee (SDD §22 balance gate) — the fee can
	// never settle, so it is refused at admission, never queued.
	ErrInsufficientHB = errors.New("mempool: insufficient HB balance for fee")
	// ErrMalformedData: the message payload is malformed for its target
	// process's runtime and could never execute. Refusing it at the door is
	// the dead-grant prevention of slot-first ordering (SDD §9.2): a granted
	// slot whose log never commits would stall the process, so a message
	// that cannot execute must never hold a slot.
	ErrMalformedData = errors.New("mempool: message data malformed for target process")
	// ErrBadIPC rejects an inter-process message whose attestation fails
	// (SDD §17 admission): the parent log is missing, did not emit exactly
	// this message, or the routed content does not hash to the declared id —
	// a forged From or a tampered payload.
	ErrBadIPC = errors.New("mempool: inter-process message attestation invalid")
	// ErrNamePaymentRequired: an HNS purchase (register/renew) arrived with
	// no usable pay= while this node quotes a positive price for the
	// requested duration. Node-level name pricing (SDD §21): the quote is
	// local to the node, so this gate runs where a message is first admitted
	// and never at apply.
	ErrNamePaymentRequired = errors.New("mempool: name purchase requires a payment to this node")
	// ErrNamePaymentNotFound: pay= names no committed, successful transfer
	// message on this node — check /tx/status, then retry.
	ErrNamePaymentNotFound = errors.New("mempool: payment is not a committed transfer")
	// ErrNamePaymentWrongPayee: the named transfer does not pay THIS node's
	// wallet, or was not sent by the purchase's own sender (you pay the node
	// whose gate you are passing, from your own wallet).
	ErrNamePaymentWrongPayee = errors.New("mempool: payment does not pay this node from this sender")
	// ErrNamePaymentTooSmall: the transfer covers less than this node's quote
	// for the requested duration (a bid at or above the ask is accepted; there
	// is no auction).
	ErrNamePaymentTooSmall = errors.New("mempool: payment below the quoted price")
	// ErrNamePaymentSpent: pay= already bought a name. The registry records
	// every payment it consumes, so one payment buys one name — enforced by
	// the module at exec as a chain fact; this gate only saves a slot.
	ErrNamePaymentSpent = errors.New("mempool: payment has already been used")
	// ErrGatewayStakeRequired: a gateway registration names an address that
	// has not bonded scp.GatewayStakeMinimum (10,000 HB) in the stake vault.
	// A gateway is a paid duty, not a free one: registration is refused until
	// the stake is locked, and the error says how much is missing.
	ErrGatewayStakeRequired = errors.New("mempool: gateway registration requires a 10,000 HB stake")
	// ErrGatewayStakeBadAddress: the registered address is not a canonical
	// 32-byte key (64 hex characters), so no bond can exist for it.
	ErrGatewayStakeBadAddress = errors.New("mempool: gateway address must be 64 hex characters")
	// ErrGatewayStakeWrongSender: a signed registration must come FROM the
	// address it registers — otherwise any wallet could claim a stranger's
	// staked address as its own gateway.
	ErrGatewayStakeWrongSender = errors.New("mempool: a gateway may only register its own address")
	// ErrFull: the pool is at its cap (budget-derived, never hardcoded).
	// The sender should retry later or with a higher fee; nodes map this to
	// HTTP 429 (+ Retry-After). An incoming message that pays MORE than the
	// queue's lowest-fee entry is accepted by fee-market replacement instead
	// of being refused.
	ErrFull = errors.New("mempool: pool full")
)

// Entry is one pending message with its priority.
type Entry struct {
	// Msg is the message to execute.
	Msg types.Message
	// Fee is the proposer priority: higher fee executes first.
	Fee uint64
	// Seq is the arrival order, the FIFO tie-break for equal fees.
	Seq uint64
}

// Options configures a Mempool.
type Options struct {
	// IsCommitted, when set, rejects messages already committed on this node
	// (cross-node dedupe via the gossip/sync log stream).
	IsCommitted func(hash.H256) bool
	// Validate, when set, is the admission policy: it runs before a message
	// is enqueued and must return nil for the message to be accepted. A wrong
	// transaction is rejected at the door and never enters the pool.
	Validate func(msg types.Message, fee uint64) error
	// Persist, when set, durably records a pending entry (keyed by message
	// id) so a crash does not lose an accepted-but-unexecuted transaction
	// (I-MEMPOOL-1). Submit FAILS when the persist hook errors: a tx that
	// cannot be made durable is not accepted. nil keeps the pool in-memory.
	Persist func(processID string, e *Entry) error
	// Remove drops the durable record for a message id when the entry leaves
	// the pool FOR GOOD — after execution completes (Done: committed,
	// dropped, or re-queued) or when it is dropped as a duplicate. It is
	// deliberately NOT removed when the entry is popped for execution
	// (Begin): a node SIGKILLed mid-execution must rehydrate the entry
	// after restart and re-execute it, or the tx is lost forever (the
	// mother's dead-grant ladder cannot help — its grant ledger is
	// in-memory and dies with the mother). nil keeps the pool in-memory.
	Remove func(processID string, msgID hash.H256) error
	// MaxPerProcess and MaxTotal bound the pool (0 = unbounded). The node
	// derives them from the detected resource budget (sysres), so a small
	// box sheds load instead of ballooning and a big machine is never
	// artificially throttled.
	MaxPerProcess int
	MaxTotal      int
}

// Mempool is a set of per-process priority queues, safe for concurrent use.
// Per-process shards reduce lock contention: different processes can be
// submitted/dropped concurrently without contending on a single global lock.
type Mempool struct {
	mu          sync.Mutex
	queues      map[string][]*Entry
	seq         uint64
	inFlight    map[string]hash.H256
	isCommitted func(hash.H256) bool
	validate    func(msg types.Message, fee uint64) error
	persist     func(processID string, e *Entry) error
	remove      func(processID string, msgID hash.H256) error

	// O(1) indexes (Fix #2-5 for 10ms/5ms targets):
	msgIndex     map[hash.H256]string // Fix #3: msgID → processID for O(1) Drop
	processSet   map[string]struct{}  // Fix #2: O(1) ProcessIDs (no sort needed)
	totalPending int64                // Fix #5: cached total, O(1) Len()

	// Budget-derived caps (0 = unbounded).
	maxPerProcess int
	maxTotal      int

	// Per-process shards for reduced lock contention.
	shardsMu sync.Mutex
	shards   map[string]*mempoolShard
}

// mempoolShard is a per-process mempool shard. Each shard has its own lock,
// so operations on different processes proceed in parallel.
type mempoolShard struct {
	mu       sync.Mutex
	queue    []*Entry
	seq      uint64
	inFlight hash.H256
}

// New creates a mempool. The options callbacks may all be nil.
func New(opts Options) *Mempool {
	return &Mempool{
		queues:        map[string][]*Entry{},
		inFlight:      map[string]hash.H256{},
		isCommitted:   opts.IsCommitted,
		validate:      opts.Validate,
		persist:       opts.Persist,
		remove:        opts.Remove,
		msgIndex:      map[hash.H256]string{},
		processSet:    map[string]struct{}{},
		shards:        map[string]*mempoolShard{},
		maxPerProcess: opts.MaxPerProcess,
		maxTotal:      opts.MaxTotal,
	}
}

// shard returns the per-process mempool shard, creating it if needed.
func (m *Mempool) shard(processID string) *mempoolShard {
	m.shardsMu.Lock()
	defer m.shardsMu.Unlock()
	if s, ok := m.shards[processID]; ok {
		return s
	}
	s := &mempoolShard{}
	m.shards[processID] = s
	return s
}

// SubmitShard submits a message to a per-process shard, reducing lock
// contention for multi-process workloads.
func (m *Mempool) SubmitShard(msg types.Message, fee uint64) (bool, error) {
	if m.validate != nil {
		if err := m.validate(msg, fee); err != nil {
			return false, err
		}
	}
	s := m.shard(msg.ProcessID)
	s.mu.Lock()
	defer s.mu.Unlock()
	// Check for duplicates within the shard.
	for _, e := range s.queue {
		if e.Msg.ID == msg.ID {
			return false, nil
		}
	}
	m.seq++
	e := &Entry{Msg: msg, Fee: fee, Seq: m.seq}
	if m.persist != nil {
		if err := m.persist(msg.ProcessID, e); err != nil {
			return false, fmt.Errorf("mempool: persist pending %x: %w", msg.ID, err)
		}
	}
	// Insert keeping the queue ordered: fee descending, then arrival ascending.
	i := sort.Search(len(s.queue), func(i int) bool {
		if s.queue[i].Fee != fee {
			return s.queue[i].Fee < fee
		}
		return s.queue[i].Seq > m.seq
	})
	s.queue = append(s.queue, nil)
	copy(s.queue[i+1:], s.queue[i:])
	s.queue[i] = e
	m.mu.Lock()
	m.msgIndex[msg.ID] = msg.ProcessID
	m.processSet[msg.ProcessID] = struct{}{}
	m.totalPending++
	m.mu.Unlock()
	return true, nil
}

// Submit enqueues a message with its fee. Admission runs first: if the
// configured Validate policy rejects the message, it never touches the queue.
// Otherwise it returns false (without enqueueing) if the message is already
// pending or already committed. When a Persist hook is configured, the entry
// is durably recorded BEFORE it is accepted — a tx that cannot be persisted
// is refused (I-MEMPOOL-1).
func (m *Mempool) Submit(msg types.Message, fee uint64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// O(1) duplicate check FIRST: a re-submitted message id is rejected
	// without re-running the expensive admission policy — signature
	// verification is ECDSA (~tens of µs), and a 429-retry storm was
	// re-verifying the same message on every retry. Verify-once per id.
	if _, exists := m.msgIndex[msg.ID]; exists {
		return false, nil
	}
	if m.validate != nil {
		if err := m.validate(msg, fee); err != nil {
			return false, err
		}
	}
	for _, e := range m.queues[msg.ProcessID] {
		if e.Msg.ID == msg.ID {
			return false, nil
		}
	}
	if m.isCommitted != nil && m.isCommitted(msg.ID) {
		return false, nil
	}
	// CAPS (budget-derived, never hardcoded): a full pool sheds load instead
	// of ballooning. Per-process FIRST: an incoming message that pays MORE
	// than the queue's lowest-fee entry replaces it (fee market), which also
	// frees a global slot; otherwise ErrFull. Then the global cap — a hard
	// refusal, since the per-process caps are the primary bound and hitting
	// the total means the whole node is saturated.
	if m.maxPerProcess > 0 {
		if q := m.queues[msg.ProcessID]; len(q) >= m.maxPerProcess {
			low := q[len(q)-1] // fee-descending order: last = lowest fee
			if fee <= low.Fee {
				return false, ErrFull
			}
			m.evictLocked(msg.ProcessID, low)
		}
	}
	if m.maxTotal > 0 && m.totalPending >= int64(m.maxTotal) {
		return false, ErrFull
	}
	m.seq++
	e := &Entry{Msg: msg, Fee: fee, Seq: m.seq}
	if m.persist != nil {
		if err := m.persist(msg.ProcessID, e); err != nil {
			return false, fmt.Errorf("mempool: persist pending %x: %w", msg.ID, err)
		}
	}
	q := m.queues[msg.ProcessID]
	// Insert keeping the queue ordered: fee descending, then arrival (Seq)
	// ascending — the first element is always the highest priority.
	i := sort.Search(len(q), func(i int) bool {
		if q[i].Fee != fee {
			return q[i].Fee < fee
		}
		return q[i].Seq > m.seq
	})
	q = append(q, nil)
	copy(q[i+1:], q[i:])
	q[i] = e
	m.queues[msg.ProcessID] = q
	// Update O(1) indexes.
	m.msgIndex[msg.ID] = msg.ProcessID       // Fix #3
	m.processSet[msg.ProcessID] = struct{}{} // Fix #2
	if msg.ProcessID == "chaos" {
		log.Printf("MEMPOOL submit chaos on node mempool: id=%x pending=%d", msg.ID[:4], len(m.queues["chaos"]))
	}
	m.totalPending++ // Fix #5
	return true, nil
}

// evictLocked removes one entry from its queue and every index (the durable
// record is dropped — the entry leaves for good). Used by the budget cap's
// fee-market replacement. Caller must hold m.mu.
func (m *Mempool) evictLocked(processID string, e *Entry) {
	q := m.queues[processID]
	for i, cur := range q {
		if cur == e {
			m.queues[processID] = append(q[:i], q[i+1:]...)
			break
		}
	}
	if len(m.queues[processID]) == 0 {
		delete(m.queues, processID)
		delete(m.processSet, processID)
	}
	delete(m.msgIndex, e.Msg.ID)
	m.totalPending--
	if m.remove != nil {
		_ = m.remove(processID, e.Msg.ID)
	}
}

// Restore re-enqueues a previously persisted entry after a restart. It skips
// admission (the entry was validated when first accepted) and the persist
// hook (the record is already on disk), assigning a fresh arrival sequence.
// Callers hydrate the pool from the durable store before the proposer starts.
func (m *Mempool) Restore(processID string, e *Entry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// O(1) dedup via msgIndex.
	if _, exists := m.msgIndex[e.Msg.ID]; exists {
		return // already restored
	}
	m.seq++
	e.Seq = m.seq
	q := m.queues[processID]
	i := sort.Search(len(q), func(i int) bool {
		if q[i].Fee != e.Fee {
			return q[i].Fee < e.Fee
		}
		return q[i].Seq > e.Seq
	})
	q = append(q, nil)
	copy(q[i+1:], q[i:])
	q[i] = e
	m.queues[processID] = q
	m.msgIndex[e.Msg.ID] = processID     // Fix #3
	m.processSet[processID] = struct{}{} // Fix #2
	m.totalPending++                     // Fix #5
}

// ProcessIDs returns the process ids with pending messages, sorted for
// deterministic proposer iteration. Uses the O(1) processSet index.
func (m *Mempool) ProcessIDs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	ids := make([]string, 0, len(m.processSet))
	for id := range m.processSet {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Pending reports how many messages are queued for a process.
func (m *Mempool) Pending(processID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.queues[processID])
}

// Len reports the total number of pending messages across all processes.
// O(1) — uses cached counter.
func (m *Mempool) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return int(m.totalPending)
}

// ProcessLen returns the number of pending transactions for a specific process.
// Used by the auto-scaler to decide when to add/remove mothers.
func (m *Mempool) ProcessLen(processID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.queues[processID])
}

// InFlight reports whether a message is currently executing for a process.
func (m *Mempool) InFlight(processID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.inFlight[processID]
	return ok
}

// Peek returns the highest-priority pending entry for a process without
// removing it.
func (m *Mempool) Peek(processID string) (*Entry, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	q := m.queues[processID]
	if len(q) == 0 {
		return nil, false
	}
	return q[0], true
}

// Begin pops the highest-priority entry for a process and marks it in-flight.
// It fails if the process is already executing a message — the in-flight
// guard that keeps per-process execution strictly sequential. The durable
// record is deliberately KEPT: a node SIGKILLed mid-execution rehydrates
// the entry after restart and re-executes it, instead of losing an
// accepted-but-unexecuted transaction forever. The record is removed in
// Done, once the execution outcome is known (I-MEMPOOL-1 crash durability).
func (m *Mempool) Begin(processID string) (*Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.inFlight[processID]; ok {
		return nil, fmt.Errorf("mempool: process %q already in flight", processID)
	}
	q := m.queues[processID]
	if len(q) == 0 {
		return nil, fmt.Errorf("mempool: no pending messages for %q", processID)
	}
	e := q[0]
	m.queues[processID] = q[1:]
	if len(m.queues[processID]) == 0 {
		delete(m.queues, processID)
		delete(m.processSet, processID) // Fix #2: keep processSet in sync
	}
	m.inFlight[processID] = e.Msg.ID
	m.totalPending-- // Fix #5: decrement on begin
	return e, nil
}

// Done clears the in-flight marker for a process after execution completes
// (success or failure) and drops the durable record — the execution outcome
// is known, so the record is no longer needed: the log committed (the ledger
// is durable), the message was re-queued (Submit re-persists it), or it was
// dropped as a deterministic reject. Keeping the record until now (instead
// of removing it in Begin) is what makes a mid-execution crash recoverable.
func (m *Mempool) Done(processID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id, ok := m.inFlight[processID]; ok {
		delete(m.msgIndex, id) // Fix #3: clean up msg index
		if m.remove != nil {
			_ = m.remove(processID, id) // best-effort: a stale record is overwritten on resubmit
		}
	}
	delete(m.inFlight, processID)
}

// DropAll removes every pending entry for a process — used after a
// successful hand-off to the acting mother (single-writer gate): the txs no
// longer belong to this node's queue.
func (m *Mempool) DropAll(processID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	q := m.queues[processID]
	dropped := len(q)
	for _, e := range q {
		delete(m.msgIndex, e.Msg.ID)
	}
	delete(m.queues, processID)
	delete(m.processSet, processID)
	m.totalPending -= int64(dropped)
	return dropped
}

// Drop removes a message by id from whatever queue holds it (e.g. it was
// committed by a peer while queued). O(1) via msgIndex — replaces O(P×Q).
func (m *Mempool) Drop(msgID hash.H256) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	pid, ok := m.msgIndex[msgID]
	if !ok {
		return false
	}
	q := m.queues[pid]
	for i, e := range q {
		if e.Msg.ID == msgID {
			m.queues[pid] = append(q[:i], q[i+1:]...)
			if len(m.queues[pid]) == 0 {
				delete(m.queues, pid)
				delete(m.processSet, pid) // Fix #2
			}
			delete(m.msgIndex, msgID) // Fix #3: clean up index
			m.totalPending--          // Fix #5
			if m.remove != nil {
				_ = m.remove(pid, msgID) // best-effort, like Begin
			}
			return true
		}
	}
	return false
}

// PendingEntries returns all pending entries for a process, in fee-priority
// order. Used by the graceful shutdown transfer to push uncommitted txs to a
// secondary mother before this node goes down (SDD §9.2 failover).
func (m *Mempool) PendingEntries(processID string) []Entry {
	m.mu.Lock()
	defer m.mu.Unlock()
	q := m.queues[processID]
	out := make([]Entry, len(q))
	for i, e := range q {
		out[i] = *e
	}
	return out
}

// AllPending returns all pending entries across all processes.
// Used by the startup peer pull to discover txs this node should execute
// as the new acting primary (SDD §9.2 failover recovery).
func (m *Mempool) AllPending() map[string][]Entry {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string][]Entry, len(m.queues))
	for pid, q := range m.queues {
		entries := make([]Entry, len(q))
		for i, e := range q {
			entries[i] = *e
		}
		out[pid] = entries
	}
	return out
}

// SlotAssignment represents a pre-assigned slot for a message.
// The mempool assigns slots at batch collection time (I-MSA-1: deterministic).
type SlotAssignment struct {
	Msg  types.Message
	Slot uint64
	Fee  uint64
}

// AssignSlots collects up to max messages for a process and assigns
// sequential slots (0, 1, 2, ...). The slots are attached to messages
// before distribution to mothers. This moves slot assignment from the
// SCP engine to the mempool, making the mempool the slot authority.
//
// Invariants:
//
//	I-MSA-1: Slot assignment is deterministic (same batch = same slots)
//	I-MSA-2: No two txs in same batch get same slot
//	I-MSA-3: Slot assignment happens BEFORE execution, not during
func (m *Mempool) AssignSlots(processID string, startSlot uint64, max int) []SlotAssignment {
	m.mu.Lock()
	defer m.mu.Unlock()
	q := m.queues[processID]
	if len(q) == 0 {
		return nil
	}
	n := max
	if n > len(q) {
		n = len(q)
	}
	// Collect top-N entries (already sorted by fee descending, then arrival).
	batch := q[:n]
	m.queues[processID] = q[n:]
	if len(m.queues[processID]) == 0 {
		delete(m.queues, processID)
		delete(m.processSet, processID) // Fix #2: keep processSet in sync
	}

	// Assign sequential slots.
	result := make([]SlotAssignment, n)
	for i, e := range batch {
		result[i] = SlotAssignment{
			Msg:  e.Msg,
			Slot: startSlot + uint64(i),
			Fee:  e.Fee,
		}
		// Mark in-flight so no other drain picks this up.
		m.inFlight[processID] = e.Msg.ID
		m.totalPending-- // Fix #5: decrement on assign
	}
	return result
}
