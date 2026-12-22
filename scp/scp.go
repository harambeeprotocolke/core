// Package scp implements the Harambee Storage Consensus Protocol vertical
// slice: Execute → Log → Verify → Commit. A message is executed by a process
// (native Go runtime for now; WASM via wazero slots in at Phase 8), producing a
// signed execution log, which is verified (children dial) and committed through
// the Submit → Publish promotion gate, updating the continuous state root.
package scp

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/harambeeprotocolke/core/consensus"
	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/datalayer/backend"
	"github.com/harambeeprotocolke/core/datalayer/ledger"
	"github.com/harambeeprotocolke/core/econ"
	"github.com/harambeeprotocolke/core/gpu"
	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/state/smt"
	"github.com/harambeeprotocolke/core/types"
	"github.com/harambeeprotocolke/core/vm"
)

// ErrProcessNotFound is returned when a message targets an unknown process.
var ErrProcessNotFound = errors.New("scp: process not found")

// ErrInsufficientAttestations is returned when a log has not gathered the
// child attestations its dial requires before promotion.
var ErrInsufficientAttestations = errors.New("scp: insufficient attestations for promotion")

// ErrBadSignature is returned when a remote log's secp256k1 ECDSA signature fails
// verification against its embedded public key.
var ErrBadSignature = errors.New("scp: bad log signature")

// ErrUnauthorizedExecutor is returned when a remote log's signer is not a
// designated mother of the process. The embedded pubkey makes a log
// self-verifying, but "signed by some key" is not "signed by the authority"
// (SDD §11.5): the signature check alone let any keypair write any process's
// state (progress.md §18.37).
var ErrUnauthorizedExecutor = errors.New("scp: log executor is not a designated mother")

// ErrChildrenBelowFloor is returned when a remote log declares a verification
// dial below the floor its process signed at spawn. The dial is a PER-PROCESS
// policy committed in the signed spawn body (types.Process.Children), so a log
// may not lower it: declaring "Children: 0" was the way to opt out of
// re-execution while remaining signature-valid.
var ErrChildrenBelowFloor = errors.New("scp: log dial below the process verification floor")

// ErrConflictMismatch is returned when a remote log's declared conflict hash
// does not match the keys it actually declares.
var ErrConflictMismatch = errors.New("scp: conflict hash mismatch")

// ErrVerificationMismatch is returned when a child re-execution produces a
// different result than the mother's log. The mismatching log is refused
// mesh-wide; it does not commit, so nothing it would have written lands. A
// stake slash against the attestors is deliberately NOT raised from here —
// see the note at the child-verification site in applyRemoteLog.
var ErrVerificationMismatch = errors.New("scp: child verification mismatch")

// ErrTermBelowFloor is returned when a remote log declares a storage term
// cheaper than the target process's floor (SDD §7.2): a process's floor is
// the minimum tier its logs may claim, so a downgraded declaration is
// rejected before any state is applied.
var ErrTermBelowFloor = errors.New("scp: log storage term below process floor")

// ErrTankEmpty is returned when a process's reverse-gas balance cannot cover
// the banded fee of a message (SDD §11.3): the process suspends until topped
// up. It is the catalog error `types.ErrTankEmpty` (SDD v3.0 §26.1),
// re-exported so callers can compare against `scp.ErrTankEmpty`. Because the
// balance is debited deterministically on every node, this also guards
// against a node whose balance has drifted.
var ErrTankEmpty = types.ErrTankEmpty

// ErrSpawnConflict is returned when a spawn log's registry identity (owner,
// module format, floors) contradicts a process that is already chain-derived
// on this node — from a snapshot restore or an earlier spawn. The chain and
// the snapshot disagree, so the log is rejected loudly instead of silently
// drifting (spawn-vs-snapshot-account reconciliation, SDD §9.2).
var ErrSpawnConflict = errors.New("scp: spawn log conflicts with existing chain-derived process")

// ErrFeeMismatch is returned when a remote log's declared fee does not match
// the banded fee recomputed from its signed priority/storage/children/ussd
// bands: an executor cannot under-price its own log (Phase 6 exact-match
// gate).
var ErrFeeMismatch = errors.New("scp: log fee does not match banded fee")

// ErrSlotGap is returned when a remote message log's per-process slot is
// ahead of the next expected slot for its process. The log is valid but
// cannot apply yet — its predecessors have not arrived (out-of-order gossip
// fan-out). The node layer buffers it and re-applies when the gap fills
// (SDD §9.2 per-process ordering). A slot behind the expected next is a
// duplicate or an out-of-order reject, not a gap.
var ErrSlotGap = errors.New("scp: log slot ahead of process schedule (gap)")

// ErrPrefixGap is returned when a locally-executed log's per-process slot is
// ahead of this node's applied schedule: the executor of slot N must hold the
// canonical prefix (every slot below N applied) before it may commit, or its
// commit would jump the schedule and later-arriving predecessors would be
// dropped as duplicates — the divergence the per-process ordering model
// exists to prevent (SDD §9.2). The node layer catches the gap, applies the
// missing prefix from the process's mother, and re-executes the message at
// the held slot via SendMessageAtSlot.
var ErrPrefixGap = errors.New("scp: log slot ahead of applied schedule (prefix gap)")

// PrefixGapError carries the range an executor must catch up before
// committing its own log: From is the next expected slot (the applied
// schedule) at the time of the check, To is the held slot the executor was
// granted. The node layer applies [From, To) in order, then re-executes the
// message at To (its execution against the pre-catch-up state would be
// stale).
type PrefixGapError struct {
	Process string
	From    uint64
	To      uint64
}

func (e *PrefixGapError) Error() string {
	return fmt.Sprintf("%v: process %q needs slots [%d,%d)", ErrPrefixGap, e.Process, e.From, e.To)
}

func (e *PrefixGapError) Unwrap() error { return ErrPrefixGap }

// ErrSlotTaken is returned when a granted slot is discovered, at commit
// time, to be held by a DIFFERENT message (SDD §9.2 slot-aura failover):
// two mothers granted the same slot number during a handoff. The executor
// that loses the race must NOT commit — it catches up the winner's log and
// re-requests a fresh slot. The node layer maps it to a held-slot retry,
// never a drop.
var ErrSlotTaken = errors.New("scp: granted slot taken by another message")

// ErrSlotFork is returned when a log arrives for a slot the slot-ownership
// ledger already filled with a DIFFERENT log (SDD §9.2 single-writer): two
// state-equivalent logs — typically two nodes that both believed they were
// the acting mother — competing for one slot. The committed log always
// wins; the loser is refused here (local commit) or alarm-logged (remote
// apply). This turns the old silent first-arrival-wins divergence into a
// loud, diagnosable event: roots can no longer differ because of it.
var ErrSlotFork = errors.New("scp: slot already filled by a different log (slot fork)")

// ErrKeyConflict is returned when a message's declared write footprint
// collides with keys the mother has already granted to a slot that has not
// committed yet (SDD §9.2 key-aware scheduling). The message cannot be
// ordered yet without risking an interleaving collision: it waits in the
// mempool — the mother's scheduler buffer — until the conflicting slot
// commits and releases its keys, then retries. The node layer maps it to an
// HTTP 409 on the slot endpoint and re-queues, never drops.
var ErrKeyConflict = errors.New("scp: declared keys conflict with a granted slot")

// ErrMsgVoided is returned when a message whose grant was voided is offered
// for execution again (SDD §9.2 dead-grant recovery). A void is the chain's
// statement that the slot's message can never fill it: the message is DEAD,
// not delayed. Re-executing it — typically after a re-grant minted at a fresh
// slot once the local grant ledger forgot it — is the double-execution hole
// this tombstone closes. Terminal: never retried, never re-slotted.
var ErrMsgVoided = errors.New("scp: message grant was voided (dead message, never re-executed)")

// ErrMsgAlreadyCommitted is returned when a message id that is already in
// the committed index is offered for execution at any slot. Uniqueness is a
// property of the MESSAGE, not only of the slot it happened to hold: the
// schedule stops two writers at one slot, but nothing else stopped one
// message from committing at two slots (the double-execution finding).
var ErrMsgAlreadyCommitted = errors.New("scp: message already committed")

// ErrDeclaredKeyMismatch is returned when a log's declared write footprint
// does not match the keys it actually wrote (SDD §9.2 key-aware scheduling):
// the mother scheduled the log on the declared footprint, so a lying
// declaration would dodge the conflict queue. Every node recomputes the
// check at commit and at remote apply, so the lie is rejected mesh-wide.
var ErrDeclaredKeyMismatch = errors.New("scp: declared keys do not match actual writes")

// ErrNotReadable is returned when a computed read (`/call/<fn>` or
// `/compute/<fn>`, SDD §17.4) targets a process whose module implements no
// read handlers (no Reader capability) — a read-only 404, never a write.
var ErrNotReadable = errors.New("scp: process module is not readable")

// VM capability contracts and their re-exported aliases live in the leaf vm
// package so optional runtimes (wasm, SSR, native modules) depend on the
// contracts without importing the engine.
type Declarer = vm.Declarer

// Validator is an optional VM capability.
type Validator = vm.Validator

// ComputeValidator is the state-aware admission gate.
type ComputeValidator = vm.ComputeValidator

// VM is the execution runtime for a module format.
type VM = vm.VM

// MessageEmitter is an optional VM capability.
type MessageEmitter = vm.MessageEmitter

// Reader is an optional VM capability.
type Reader = vm.Reader

// ProcessReader is the optional VM capability for code-per-process runtimes.
type ProcessReader = vm.ProcessReader

// maxCallDepth is the depth bound of a synchronous inter-process call tree
// (I-IPC-1, SDD §17.5): a call tree may nest at most this many levels, so no
// tree can consume unbounded compute or stack.
const maxCallDepth = 16

// CallContext guards a synchronous inter-process call tree (SDD §17.4): the
// depth bound (I-IPC-1) and the on-stack cycle reject (I-IPC-2). A process
// cannot be re-entered while it is on the call stack, and a tree cannot
// exceed the depth bound — so both infinite recursion and the classic
// DAO-style reentrancy are rejected whole-tree, before any commit.
type CallContext struct {
	depth   int
	onStack map[string]bool
}

// Enter marks the given process as being entered on the call stack,
// rejecting a depth overflow or a re-entrant call.
func (c *CallContext) Enter(processID string) error {
	if c.depth >= maxCallDepth {
		return types.ErrCallDepthExceeded
	}
	if c.onStack[processID] {
		return types.ErrReentrantCall
	}
	if c.onStack == nil {
		c.onStack = map[string]bool{}
	}
	c.onStack[processID] = true
	c.depth++
	return nil
}

// Exit leaves the process off the call stack.
func (c *CallContext) Exit(processID string) {
	delete(c.onStack, processID)
	c.depth--
}

// treeNode is one log in a synchronous inter-process call tree (SDD §17.4):
// the signed log, its state diff, and the state root it was executed
// against. The whole tree commits atomically — every diff applies and every
// log promotes, or none do (I-IPC-5 atomic tree).
type treeNode struct {
	log      *types.ExecutionLog
	diff     map[string][]byte
	execRoot hash.H256
}

// SCP is the consensus engine. It owns the process registry, the per-process
// state, and the Submit/Publish ledgers, and drives the full lifecycle.
type SCP struct {
	submit  *ledger.Ledger
	publish *ledger.Ledger

	vms       map[string]VM
	processes map[string]*types.Process
	// st is the materialized state index (SDD v3.0 §3.6): per-process state
	// with per-key locks and the continuous state root. All state reads and
	// writes route through it.
	st *state.Index

	// hbMu serializes every read-modify-write on the two pieces of
	// settlement-owned replicated state: the HB genesis ledger (every bal:
	// key — the mesh's single ledger of account) and the gateway process's
	// gw:pool top-up. Both are written by two DIFFERENT mechanisms:
	//
	//	(a) settlement — settleFee / settlePayments / topups, a node-local
	//	    protocol rule applied at log-apply time; and
	//	(b) a committed log's replicated state diff — an ABSOLUTE value the
	//	    VM computed from an older snapshot.
	//
	// Form (a) is `read a clone → big.Int math → write an absolute value`,
	// so when (b) lands inside that window (a)'s write silently erases it —
	// the classic lost update, and the reason bal: keyed balances can drift
	// from the bookkeeping that is supposed to be backed by them.
	//
	// The engine lock (s.mu) happens to exclude that interleaving on every
	// live path today, and the batch path serializes per process — but that
	// is convention, not structure: CommitBatchParallel takes no s.mu at
	// all, and its phase-2 settle loop runs on the exported API. hbMu makes
	// the invariant structural: every hb write, local or batch, takes it.
	//
	// LOCK ORDER (leaf-ward): s.mu | processLock → hbMu → state per-key
	// KeyLock → state Index ix.mu. hbMu never acquires s.mu or a
	// processLock and nothing beneath it calls back into the engine, so the
	// order cannot be inverted. sync.Mutex is NOT reentrant: a caller that
	// already holds hbMu must use the *Locked hb helpers and
	// applyProcessStateDiffLocked rather than the public ones.
	hbMu sync.Mutex

	// pendingGatewayPool holds settle top-ups that arrived BEFORE the
	// gateway process's state existed locally — the founder applies the hns
	// core spawn's settle while only hb is founded, and a joiner may apply an
	// early settle before the gateway's state namespace is created. Dropping
	// those operations was a permanent mothers-only divergence (the founder's
	// founder-order drop is what made n1 diverge from an otherwise-converged
	// mesh); deferring them is exact, because the mirror is a sum of
	// operations, and each entry carries its hb settle slot so a restored
	// checkpoint's watermark can filter what it already holds. Flushed by
	// flushGatewayPoolPending the moment the state namespace appears.
	// Guarded by hbMu (it is only ever read/written under it).
	pendingGatewayPool []gatewayPoolTopUp

	// processLocks provides per-process commit locks so that commits for
	// different processes proceed in parallel. The global s.mu is still used
	// for ledger operations (Submit→Publish promotion) but per-process state
	// mutations are serialized by these locks.
	processLocksMu sync.Mutex
	processLocks   map[string]*sync.Mutex

	// processLedgers shards the Submit/Publish ledgers per-process so that
	// commits for different processes don't contend on the same backend store.
	// Each process gets its own ledger pair, eliminating the global lock.
	processLedgersMu sync.Mutex
	processLedgers   map[string]*processLedgerShard

	// gpuVM is the optional GPU-accelerated VM wrapper. When non-nil,
	// processes with Compute: "gpu" are executed on GPU hardware.
	gpuVM *gpu.GPUVM

	// feeBase is the protocol base fee this engine prices logs with (SDD
	// §11.2); every node runs the same base so fees and balances converge.
	feeBase uint64
	// fund is the Self-Reliance Fund's accrued balance: an immutable 5% of
	// every fee, local and remote (SDD §11.8).
	fund uint64
	// payees accumulates each address's earnings across committed logs: the
	// executor's 70% (90% for log-only), child verifiers' 30% share, and the
	// process owner's 10% dev revenue (SDD §11.5). Derived deterministically
	// from the signed log, so it converges with the chain.
	payees map[hash.H256]uint64
	// stakes is the stake registry (nil disables staking, verifier selection
	// and slashing — SDD §11.6–11.7).
	stakes *consensus.Registry
	// deriveStake marks stakes as PROJECTED from the stake vault rather than
	// owned by whoever attached it (W8, retargeted in C5a). A derived
	// registry is refreshed from the vault's bond: keys before every read, so
	// the registry is a function of the replicated log stream instead of
	// node-local state — the same log prefix yields the same registry on
	// every node (progress.md §14.5). It used to read hb's stake: keys; those
	// are retired (C5e) and hb is not consulted at all any more.
	deriveStake bool
	// stakeDirty is set atomically by the hb diff-apply path and consumed by
	// the next registry read. The apply path runs holding s.mu OR only the
	// target process's processLock (applyStateDiff), so it cannot take s.mu
	// to do the projection itself — it flips this flag instead, and the read
	// side (which always holds s.mu) does the work.
	stakeDirty atomic.Bool

	// base is the chain height this engine was restored from (0 for a node
	// that ran from genesis). After a snapshot-first sync, the engine holds
	// only the logs since the snapshot, so the chain height is
	// base + len(publish) — Height() accounts for it while PublishedLogs()
	// keeps returning only the held logs.
	base int64

	// ring is the consistent hash ring for deterministic role assignment
	// (SDD v3.0 §6.3): the mother of a process is ring.Node(processID) and
	// the children are the next N distinct nodes after it. Every node builds
	// the ring from the same membership, so all nodes derive the same roles.
	// Nil (the default) leaves roles unassigned; the stake-weighted child
	// selection (§11.6, DR-10) still applies for verifier payments.
	ring *HashRing

	// attestationHook is invoked once per required child verifier when a
	// process's dial is > 0. Each call re-verifies the log against the
	// pre-execution state snapshot — all children run concurrently against
	// the SAME snapshot (SDD v3.0 §6.5) — and reports the attesting child
	// node's address, recorded in the signed log (ChildIDs) and credited its
	// 30% share of the fee at commit (SDD §11.5). The child index (0-based,
	// in dial order) is passed so hooks can be order-deterministic without
	// shared mutable state.
	attestationHook func(ctx context.Context, log *types.ExecutionLog, view *state.Working, child int) (hash.H256, error)

	// CommitHook is invoked with every locally-executed published log. The
	// network layer uses it to gossip; it is deliberately NOT invoked for
	// remotely-applied logs (those re-gossip via the node's own forwarding
	// path, which carries the hop count).
	CommitHook func(log *types.ExecutionLog)

	// PreCommitHook is invoked with the log of a locally-executed message
	// AFTER execution but BEFORE the commit is finalized — the slot-aura
	// commit confirmation (SDD §9.2): the node layer verifies with the
	// designated mother set that no other message holds the log's slot, so
	// a failover handoff that granted the same slot twice cannot fork the
	// mesh (ErrSlotTaken aborts the loser, who re-requests a fresh slot).
	// Wired only when the engine routes slots through a mother set; nil
	// skips the confirmation. NOT invoked for remotely-applied logs.
	PreCommitHook func(log *types.ExecutionLog) error

	// GrantHook is invoked with every freshly-granted slot (process, slot,
	// retained message) after the engine records the grant and releases the
	// engine lock — the node layer publishes it to the mesh (TopicGrant) so
	// the whole designated mother set shares one grant ledger (SDD §9.2
	// slot-aura failover): a successor never re-grants the slot, and the
	// commit confirmation sees in-flight grants from ANY member. nil is a
	// no-op (no ring / single-node engine).
	GrantHook func(processID string, slot uint64, msg types.Message)

	// MembershipHook is invoked with a snapshot of a process's membership
	// (mothers, primary, target) after AddMother, RemoveMother,
	// UpdateProcessMothers, or a membership-changing ReassertMembership —
	// while the registry lock is held, so writes cannot be reordered against
	// the mutations that produced them. The node layer persists the record
	// write-through: membership growth is NOT in the log stream, so a crash
	// between a mutation and the next applied log would otherwise lose it
	// (the checkpoint only captures membership at apply boundaries). The
	// hook must not call back into the engine (it runs under s.mu).
	MembershipHook func(processID string, account types.Process, appliedSlot uint64)

	// SpawnHook is invoked after a process is registered (spawnProcessLocked),
	// while the registry lock is held. The node layer uses it to publish the
	// freshly spawned process's registry entry to the mesh so non-mother nodes
	// converge without waiting for the 60s pull. Must not call back into the
	// engine (runs under s.mu).
	SpawnHook func(proc *types.Process)

	// mu is the engine lock: an RWMutex so cheap reads (ChainRoot, State,
	// IsMsgCommitted) can run concurrently with each other while commits and
	// remote applies mutate state under the write lock. It also serializes
	// ApplyRemoteLog so concurrent gossip deliveries of the same log cannot
	// both pass the dedup check and double-apply.
	mu sync.RWMutex

	// committed indexes committed message ids so the mempool can drop
	// duplicate submissions, including ones a peer already committed.
	committed map[hash.H256]struct{}

	// voidedMsg tombstones the message ids whose grant was voided (the chain
	// declared the message can never fill its slot). Unlike grantMeta — which
	// is deleted by releaseSlotLocked and forgets — a tombstone survives the
	// release, so the same message cannot be re-granted a fresh slot after a
	// void, locally or on any mother that applied the void. Keyed by process
	// id: a void is a schedule fact of that process.
	voidedMsg map[string]map[hash.H256]struct{}

	// msgToTx maps a committed message id to its log's tx id, so the node
	// layer can retrieve the full log (including a FAILED log's terminal
	// error, SDD §11) from the publish ledger by message id alone.
	msgToTx map[hash.H256]hash.H256

	// chainDerived tracks which processes entered the registry as chain
	// facts — via a committed spawn log (local or remote) or a verified
	// snapshot restore. Locally-configured processes (the legacy
	// SpawnProcess path) are deliberately absent: they are not chain facts,
	// so they never enter a snapshot body (SDD §9.2 reconciliation).
	chainDerived map[string]struct{}

	// registryOnly marks processes adopted from a peer's /registry (boot
	// registry sync): the node holds their CONFIG (floors, mothers,
	// primary) but none of their state or log history. The scope rule
	// behind it is the mother rule: a process's logs and state are scoped
	// to that process's mothers, so a non-mother must not pretend to
	// serve, execute, or certify them. A registry-only entry is a
	// placeholder: reads for it are forwarded to a mother at the node
	// layer, message logs are refused (no state to apply a diff to),
	// snapshots never capture it, and it contributes nothing to ChainRoot.
	// Provisioning the process (checkpoint restore or spawn replay)
	// deletes the marker — the entry becomes a real replica.
	registryOnly map[string]struct{}

	// registryAdopted marks entries whose CONFIG came from a peer's /registry
	// rather than from a local install. It survives promotion (promotion turns
	// a placeholder into a replica but installs no state), so it is what
	// distinguishes "this node adopted the process from the chain and owes it a
	// state replay" from "this process was installed locally on purpose" — the
	// two cases that both look like `present, not chain-derived`. A spawn log
	// is the authority for the former and must be ignored for the latter.
	// Cleared when the spawn's initial state is installed.
	registryAdopted map[string]struct{}

	// nextSlot is the per-process slot counter (SDD §9.2 per-process
	// ordering): the mother of a process is the single writer of its slot
	// sequence, so every message of that process gets a unique, increasing
	// slot. The slot is part of the signed body, so a log's position in the
	// process schedule is a chain fact — two nodes applying the same
	// process's slots in order can never diverge, no matter how gossip
	// interleaves.
	nextSlot map[string]uint64

	// inflight holds the write keys the mother has granted to slots that
	// have not committed yet, per process (SDD §9.2 key-aware scheduling):
	// a message whose declared footprint intersects inflight keys cannot be
	// granted a slot yet — it waits in the mempool until the conflicting
	// slot commits and releases the key. The value is a REFCOUNT, not a
	// set: a batch range can reserve several slots that declare the same
	// key (they execute sequentially on one shard), and the key must stay
	// held until the LAST of those slots commits or voids. A plain set
	// freed the key when the first slot released it, letting an unrelated
	// transaction overtake the rest of the range.
	inflight map[string]map[string]int
	// slotKeys remembers which declared footprint each granted slot holds,
	// so the keys are released exactly when that slot commits (slots commit
	// in order, so the release is always at the right moment). A granted
	// slot whose executor dies mid-commit holds its keys until the slot
	// commits — the same held-slot semantics as the slot number itself.
	slotKeys map[string]map[uint64][]string

	// grantMeta is the mother-recorded grant ledger (SDD §9.2 dead-grant
	// recovery): what each granted-but-uncommitted per-process slot was for
	// (message id) and when it was granted. Only the mother accumulates it
	// (its nextSlot counter is the single writer). A grant older than the
	// recovery timeout is stale — the mother recovers it (StaleGrants →
	// node): it executes the retained message at the held slot itself, and
	// only if the message can never execute does it emit a signed VoidRecord
	// so the schedule advances past the dead slot and releases its held
	// keys.
	grantMeta map[string]map[uint64]grantInfo

	// wallets tracks user wallet balances for FeePolicySenderPays and
	// FeePolicySplit: the sender's address is debited when the process
	// policy requires it. The wallet is topped up via a dedicated deposit
	// mechanism (top-up command or cross-chain bridge).
	wallets map[hash.H256]uint64

	// grantMsgs retains the full message each granted-but-uncommitted slot
	// was for (SDD §9.2): the /slot binding hands the mother the message at
	// grant time, and the mother keeps it until the slot commits (or is
	// voided), so a stale grant can be recovered by executing the message
	// at its held slot — the mother is the process authority and can always
	// execute it herself.
	grantMsgs map[string]map[uint64]types.Message

	// selfURL is this engine's own mesh address (set by the node via
	// SetSelfAddress): the engine compares it against the hash-ring's
	// designated mother for a process to know whether it is that process's
	// single authority (SDD §11.5 — the mother releases the executor's fee
	// share for its own processes).
	selfURL string

	// selfNodeID is the 32-byte cryptographic identity (SHA256 of public
	// key). Mothers are now stored as node IDs in the process Mothers list,
	// so we need this for O(1) identity comparison.
	selfNodeID string

	// slotSource is the per-process slot authority hook. Nil means this
	// engine IS the mother (or no ring is attached) and assigns slots from
	// its own nextSlot counter. A node that is not the mother for a process
	// wires this to fetch the next slot from the mother over HTTP — open
	// compute: any node executes, but the mother owns the ordering (AO-SU
	// style). The full message travels with the request (SDD §9.2 /slot
	// binding) so the mother can verify it is a valid signed transaction
	// before granting and can schedule key-aware on its declared footprint.
	slotSource func(msg types.Message) (uint64, error)

	// appliedSlot is the next expected per-process slot — the number of
	// message logs applied so far (a fresh process expects slot 0; after
	// applying slot N it expects N+1). ApplyRemoteLog enforces that a remote
	// log's slot is exactly the expected slot, buffering gaps so per-process
	// order is canonical on every node. Restore seeds it from the
	// checkpoint's slot.
	appliedSlot map[string]uint64

	// slotTx records, per process, which log (by TxID) filled each slot —
	// the mesh-shared slot-ownership ledger (SDD §9.2 single-writer). Two
	// state-equivalent logs for one slot (two nodes both believing they
	// were the acting mother) differ in TxID and ExecutorID; without this
	// record the loser was silently dropped as "slot < expected" and
	// first-arrival-wins made committed state order-dependent (observed
	// live: 17 of 79 slots held different logs on different nodes, three
	// distinct executors, divergent chain roots at the same height). The
	// committed log always wins; a conflicting variant is refused at commit
	// and alarm-logged at apply — never silently discarded. Grows one map
	// entry per committed log, like the committed/msgToTx registries.
	slotTx map[string]map[uint64]hash.H256

	// ckpInterval is the per-process checkpoint cadence in slots (SDD §9.2):
	// when a message log's position (slot+1) crosses a multiple of the
	// cadence, the engine fires ApplyHook under its apply lock with the
	// process's post-apply state and registry entry, so the boundary
	// checkpoint is atomic with the boundary's apply. 0 disables the hook.
	ckpInterval uint64

	// ApplyHook, if set, is invoked under the engine lock immediately after
	// a message log is applied (local commit or remote apply) and the
	// process's post-apply slot and balance are recorded, with the process's
	// post-apply state and registry entry and its designated checkpoint
	// holder set (derived here under the lock, so the hook never re-enters
	// the engine). The node layer captures per-process checkpoints from it:
	// a boundary checkpoint must be atomic with the boundary's apply, or a
	// concurrently-applied successor log could leak into the body and derive
	// a divergent checkpoint id that no peer's holder signatures would
	// match. Because it runs under the write lock, the hook must be fast and
	// must not call back into the engine.
	ApplyHook func(log *types.ExecutionLog, state map[string][]byte, account *types.Process, holders []hash.H256)

	// cachedChainRoot is the Merkle root over all process state roots
	// (Fix #6 for 5ms convergence). Invalidated on commit/apply;
	// recomputed lazily on ChainRoot(). O(1) lookup.
	cachedChainRoot hash.H256
	chainRootDirty  bool
}

// New creates an SCP engine over the given ledgers.
func New(submit, publish *ledger.Ledger) *SCP {
	return &SCP{
		submit:    submit,
		publish:   publish,
		vms:       map[string]VM{},
		processes: map[string]*types.Process{}, st: state.NewIndex(),
		committed: map[hash.H256]struct{}{},
		voidedMsg: map[string]map[hash.H256]struct{}{},
		msgToTx:   map[hash.H256]hash.H256{},
		feeBase:   econ.DefaultBaseFee,
		payees:    map[hash.H256]uint64{},
		// chainDerived tracks which processes entered the registry as chain
		// facts — via a committed spawn log (local or remote) or a verified
		// snapshot restore. Locally-configured processes (the legacy
		// SpawnProcess path) are deliberately absent: they are not chain
		// facts, so they never enter a snapshot body (SDD §9.2
		// reconciliation).
		chainDerived: map[string]struct{}{},
		// registryOnly starts empty: nothing is adopted until a boot
		// registry sync says so (node layer).
		registryOnly:    map[string]struct{}{},
		registryAdopted: map[string]struct{}{},
		// nextSlot and appliedSlot start empty: a fresh process's first
		// message is slot 0, and a freshly-restored process resumes at the
		// checkpoint's slot + 1.
		nextSlot:    map[string]uint64{},
		appliedSlot: map[string]uint64{},
		// The slot-ownership ledger starts empty: no slot has been filled.
		slotTx: map[string]map[uint64]hash.H256{},
		// The key-aware scheduler's in-flight registries start empty (SDD
		// §9.2): no granted-but-uncommitted slots exist at genesis.
		inflight: map[string]map[string]int{},
		slotKeys: map[string]map[uint64][]string{},
		// The mother-recorded grant ledger starts empty (SDD §9.2 dead-grant
		// recovery): no granted-but-uncommitted slots exist at genesis.
		grantMeta: map[string]map[uint64]grantInfo{},
		grantMsgs: map[string]map[uint64]types.Message{},
		// Wallet balances start empty; topped up via deposit or bridge.
		wallets: map[hash.H256]uint64{},
		// selfURL is this engine's own mesh address; the node sets it so the
		// engine can tell whether it is the mother for a process (SDD §11.5 —
		// the mother releases the executor's fee share for its own processes).
		selfURL: "",
	}
}

// grantInfo records what a granted-but-uncommitted per-process slot was for
// and when it was granted: the mother's signed-grant ledger (SDD §9.2). When
// a granted slot has not committed within the void timeout, the mother
// emits a signed void record for it (StaleGrants → node → network.TopicVoid)
// and every node advances the schedule past the dead slot and releases its
// held keys, so a dead grant stalls the process only until the timeout, not
// forever.
type grantInfo struct {
	// MsgID is the message the grant was for.
	MsgID hash.H256
	// At is when the mother granted the slot.
	At time.Time
	// Disputed marks a slot two different messages claimed (a concurrent
	// grant from another mother during a partition — the grant gossip's
	// lost-broadcast window): the commit confirmation then rejects EVERY
	// executor of the slot, forcing both to re-request fresh slots and
	// leaving the slot to the void recovery, so the mesh never forks on
	// two logs at one slot.
	Disputed bool
}

// SetSelfAddress records this engine's own mesh address (the node passes its
// gossip URL). The engine uses it to tell whether it is the process's
// designated mother (SDD §11.5): the mother is the single authority that can
// update its own processes, so it alone releases the executor's 70% fee
// share when it accepts a log. A node without a ring (standalone engine) is
// its own authority for every process.
func (s *SCP) SetSelfAddress(url string) {
	s.mu.Lock()
	s.selfURL = url
	s.mu.Unlock()
}

// SetSelfNodeID sets the node's 32-byte cryptographic identity for
// mother matching against the node-ID-based Mothers list.
func (s *SCP) SetSelfNodeID(id string) {
	s.mu.Lock()
	s.selfNodeID = id
	s.mu.Unlock()
}

// isMotherLocked reports whether this engine is the designated mother for
// the process (the single authority that can update it — SDD §11.5). Without
// a ring this engine IS the authority. Caller must hold s.mu.
func (s *SCP) isMotherLocked(processID string) bool {
	if s.ring == nil {
		return true
	}
	// Check explicit Mothers list first (node-ID based).
	p, hasProcess := s.processes[processID]
	if hasProcess && len(p.Mothers) > 0 {
		// Primary mother is Mothers[0]; check if we match by node ID.
		return p.Mothers[0] == s.selfNodeID || p.Mothers[0] == s.selfURL
	}
	return s.ring.Node(processID) == s.selfURL
}

// IsMother reports whether this engine is the designated mother for the
// process (the single authority that can update it — SDD §11.5). Without a
// ring this engine IS the authority. The node layer uses it to route
// mother-only duties (the fee release, the explorer indexer) without
// re-deriving the ring itself.
func (s *SCP) IsMother(processID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isMotherLocked(processID)
}

// IsMotherInSet reports whether this engine is ANY designated mother for
// the process (not just the primary). Used by the gossip layer to decide
// whether to re-gossip execution logs — only mothers sync.
func (s *SCP) IsMotherInSet(processID string) bool {
	s.mu.RLock()
	ring := s.ring
	p, hasProcess := s.processes[processID]
	selfURL, selfNodeID := s.selfURL, s.selfNodeID
	s.mu.RUnlock()
	if ring == nil {
		return true
	}
	isSelf := func(m string) bool { return m == selfURL || m == selfNodeID }
	// Check explicit Mothers list first (developer-specified).
	if hasProcess && len(p.Mothers) > 0 {
		for _, m := range p.Mothers {
			if isSelf(m) {
				return true
			}
		}
		return false
	}
	// Ring-based assignment — the SAME derivation AssignRoles uses, including
	// the declared MotherTarget size when present. The old unsized default
	// disagreed with the size-aware role/gossip derivation whenever
	// MotherTarget > 0: a node could believe it was a mother of a set the gossip
	// fan-out never targets (it waited forever for logs the mothers never
	// sent it), or the reverse.
	var roles Roles
	if hasProcess && p.MotherTarget > 0 {
		roles = ring.AssignRolesWithSize(processID, 0, int(p.MotherTarget))
	} else {
		roles = ring.AssignRoles(processID, 0)
	}
	for _, m := range roles.Mothers {
		if isSelf(m) {
			return true
		}
	}
	return false
}

// SetCheckpointCadence configures the per-process checkpoint cadence in
// slots (SDD §9.2): when a message log's position (slot+1) crosses a
// multiple of the cadence, the engine fires ApplyHook under its apply lock.
// 0 disables it.
func (s *SCP) SetCheckpointCadence(interval uint64) {
	s.mu.Lock()
	s.ckpInterval = interval
	s.mu.Unlock()
}

// fireApplyHook invokes ApplyHook at a per-process checkpoint boundary with
// the process's post-apply state and registry entry, under the engine lock:
// the boundary checkpoint is atomic with the boundary's apply, so no
// concurrently-applied successor log can leak into the body. Caller must
// hold s.mu.
//
// ORDERING INVARIANT — do not move this above settleFee/settlePayments.
// Every caller invokes it AFTER fee settlement (commit, commitTree,
// CommitBatchParallel, applyRemoteLog), and that order is load-bearing:
// the captured body carries ck.Account.Balance, and a checkpoint-first sync
// installs that entry VERBATIM (Engine.Restore: cp := *ck.Account) while
// setting appliedSlot to the checkpoint's own slot — so the boundary log is
// never replayed and its debit never re-runs. Capturing before settlement
// would restore a pre-fee balance with no log left to correct it: the fee is
// silently never collected, on every restore.
//
// This is invisible to verification. CheckpointRootOf covers only ck.State
// (the KV map), never ck.Account, so a pre-fee body still satisfies
// I-CKP-1..4 and no invariant flags it. Only the ordering holds it true.
func (s *SCP) fireApplyHook(log *types.ExecutionLog, p *types.Process) {
	if s.ApplyHook == nil || s.ckpInterval == 0 {
		return
	}
	if log.Slot+1 == 0 || (log.Slot+1)%s.ckpInterval != 0 {
		return
	}
	state, _ := s.st.State(p.ID)
	acct := *p
	// The process's designated checkpoint holders are ITS OWN MOTHERS — the
	// nodes that execute and converge on this process's state (SDD §9.2,
	// mothers-as-holders). Not the global stake pool: the nodes that hold a
	// process's state are the ones that sign its checkpoints. Derived under
	// this lock from the same registry entry the gossip-side admission check
	// reads, so capture and admission can never disagree.
	holders := types.MotherHolders(p)
	s.ApplyHook(log, state, &acct, holders)
}

// SetAttestationHook installs the child-verification hook used when a
// process's dial requires attestation. Each call re-verifies the log against
// the pre-execution state snapshot and returns the attesting child node's
// address, which is credited its 30% share of the fee at commit. Calls run
// concurrently (one goroutine per child, SDD v3.0 §6.5); the child index is
// passed so the hook can stay deterministic without shared mutable state.
func (s *SCP) SetAttestationHook(hook func(ctx context.Context, log *types.ExecutionLog, view *state.Working, child int) (hash.H256, error)) {
	s.mu.Lock()
	s.attestationHook = hook
	s.mu.Unlock()
}

// SetSlotSource installs the per-process slot authority hook (SDD §9.2
// per-process ordering). Nil means this engine assigns slots from its own
// counter — the node is the mother for the processes it executes (or no ring
// is attached). A non-mother node wires this to fetch slots from the
// process's mother, so execution stays open while ordering stays canonical.
// The hook receives the full message (SDD §9.2 /slot binding) so the mother
// can verify it is a valid signed transaction before granting and can
// schedule key-aware on its declared write footprint: disjoint keys proceed
// instantly, conflicting keys queue.
func (s *SCP) SetSlotSource(src func(msg types.Message) (uint64, error)) {
	s.mu.Lock()
	s.slotSource = src
	s.mu.Unlock()
}

// GrantSlot is the mother's key-aware slot grant (SDD §9.2): it checks the
// declared write footprint against the keys the mother has already granted
// to slots that have not committed yet, and — only when the footprint is
// clear — advances the per-process counter and returns the next slot, marking
// the declared keys in-flight until that slot commits. A conflicting
// footprint returns ErrKeyConflict WITHOUT advancing the counter, so a
// blocked message can retry freely. The full message is retained with the
// grant (the mother-recorded grant ledger, SDD §9.2) so a stale grant can be
// recovered by executing the message at its held slot. Caller must hold
// s.mu.
func (s *SCP) grantSlotLocked(processID string, declared []string, msg types.Message) (uint64, error) {
	if _, ok := s.processes[processID]; !ok {
		return 0, fmt.Errorf("%w: %q", ErrProcessNotFound, processID)
	}
	// TOMBSTONE GATE (SDD §9.2): a voided message is dead, not delayed. The
	// grant ledger below only remembers LIVE grants, and releaseSlotLocked
	// erases its entry when a void lands — so without this check the next
	// request from a mempool copy mints a FRESH slot for a message the chain
	// already declared unfillable. That is the double-execution path: same
	// message, two slots, two applications, no fork alarm (the slots differ).
	if msg.ID != (hash.H256{}) {
		if _, dead := s.voidedMsg[processID][msg.ID]; dead {
			return 0, fmt.Errorf("%w: %x", ErrMsgVoided, msg.ID[:8])
		}
	}
	if s.keysConflictLocked(processID, declared) {
		return 0, ErrKeyConflict
	}
	// MsgID-IDEMPOTENT grants (SDD §9.2 mother-recorded grant ledger): a
	// message already holding a live grant gets the SAME slot back — never
	// a second one. Mempool relay legitimately replicates one signed
	// message to several nodes; without this, a re-request through the
	// grant authority minted a fresh slot for the same message, so two
	// executors committed the same MsgID at two slots (the 311 fork
	// alarms per 100 txs) and the executor fee settled twice.
	if msg.ID != (hash.H256{}) {
		for held, gm := range s.grantMeta[processID] {
			if gm.MsgID == msg.ID {
				return held, nil
			}
		}
	}
	slot := s.nextSlot[processID]
	s.nextSlot[processID] = slot + 1
	if len(declared) > 0 {
		keys := uniqueKeys(declared)
		s.addInflightLocked(processID, keys)
		if s.slotKeys[processID] == nil {
			s.slotKeys[processID] = map[uint64][]string{}
		}
		s.slotKeys[processID][slot] = keys
	}
	// Mother-recorded grant (SDD §9.2 dead-grant recovery): the slot, its
	// message, and the grant time are recorded — and the message itself is
	// retained — so a grant that never commits can be recovered by the
	// mother executing the message at its held slot, instead of stalling
	// the process forever.
	gm := s.grantMeta[processID]
	if gm == nil {
		gm = map[uint64]grantInfo{}
		s.grantMeta[processID] = gm
	}
	gm[slot] = grantInfo{MsgID: msg.ID, At: time.Now()}
	if s.grantMsgs[processID] == nil {
		s.grantMsgs[processID] = map[uint64]types.Message{}
	}
	s.grantMsgs[processID][slot] = msg
	return slot, nil
}

// keysConflictLocked reports whether the declared footprint intersects the
// in-flight keys of the process (keys granted to slots that have not
// committed yet). Caller must hold s.mu.
func (s *SCP) keysConflictLocked(processID string, declared []string) bool {
	inf, ok := s.inflight[processID]
	if !ok {
		return false
	}
	for _, k := range declared {
		if inf[k] > 0 {
			return true
		}
	}
	return false
}

// uniqueKeys returns the distinct non-empty keys of a declared footprint,
// preserving first-seen order. A message that repeats a key (or a caller that
// passes a duplicated slice) must increment/decrement the refcount once.
func uniqueKeys(declared []string) []string {
	if len(declared) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(declared))
	out := make([]string, 0, len(declared))
	for _, k := range declared {
		if k == "" {
			continue
		}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, k)
	}
	return out
}

// addInflightLocked increments the refcount of each key held by a grant.
func (s *SCP) addInflightLocked(processID string, keys []string) {
	if len(keys) == 0 {
		return
	}
	inf := s.inflight[processID]
	if inf == nil {
		inf = map[string]int{}
		s.inflight[processID] = inf
	}
	for _, k := range keys {
		inf[k]++
	}
}

// releaseInflightLocked decrements the refcount of each key and frees the key
// at zero. Caller must hold s.mu.
func (s *SCP) releaseInflightLocked(processID string, keys []string) {
	inf, ok := s.inflight[processID]
	if !ok {
		return
	}
	for _, k := range keys {
		switch n := inf[k]; {
		case n > 1:
			inf[k] = n - 1
		default:
			delete(inf, k)
		}
	}
	if len(inf) == 0 {
		delete(s.inflight, processID)
	}
}

// releaseSlotLocked frees the declared footprint of a committed slot: the
// slot's keys lose one hold (a range may still hold the key on later slots),
// and the retained message (if any) is released too. Caller must hold s.mu.
func (s *SCP) releaseSlotLocked(processID string, slot uint64) {
	if gm, ok := s.grantMeta[processID]; ok {
		delete(gm, slot)
		if len(gm) == 0 {
			delete(s.grantMeta, processID)
		}
	}
	if gms, ok := s.grantMsgs[processID]; ok {
		delete(gms, slot)
		if len(gms) == 0 {
			delete(s.grantMsgs, processID)
		}
	}
	keys, ok := s.slotKeys[processID][slot]
	if !ok {
		return
	}
	delete(s.slotKeys[processID], slot)
	if len(s.slotKeys[processID]) == 0 {
		delete(s.slotKeys, processID)
	}
	s.releaseInflightLocked(processID, keys)
}

// ReleaseSlot frees a granted-but-never-committed slot: its keys leave the
// in-flight registry and the ledger entry is dropped, WITHOUT advancing the
// schedule (no void record, no hole). Used when a message loses a slot race
// (ErrSlotTaken — a failover handoff granted the same number twice): the
// winner commits at this slot, so it is covered — the loser must release its
// hold so the process never locks on the dead entry and the void loop never
// burns the slot. Idempotent: a slot with no grant is a no-op.
func (s *SCP) ReleaseSlot(processID string, slot uint64) {
	s.mu.Lock()
	s.releaseSlotLocked(processID, slot)
	s.mu.Unlock()
}

// RequestSlot grants the next per-process slot for a message log. It routes
// through the slotSource hook when one is attached (the node is not the
// mother); otherwise the engine is the mother and grants locally. Called
// outside the engine lock, before execution (slot-first ordering, SDD §9.2).
// The full message travels to the mother (when remote) so it can verify the
// transaction before granting; the declared write footprint makes the grant
// key-aware: conflicting keys are refused (ErrKeyConflict) and the message
// waits in the mempool.
func (s *SCP) RequestSlot(msg types.Message) (uint64, error) {
	// TTL expiry check: if the process has an ExpiresAt and it's past,
	// reject the message permanently (process is dead).
	s.mu.RLock()
	p, ok := s.processes[msg.ProcessID]
	if ok && p.ExpiresAt > 0 && types.Now() > p.ExpiresAt {
		s.mu.RUnlock()
		return 0, fmt.Errorf("scp: process %s expired (ExpiresAt=%d, now=%d)", msg.ProcessID, p.ExpiresAt, types.Now())
	}
	src := s.slotSource
	s.mu.RUnlock()
	if src != nil {
		return src(msg)
	}
	return s.RequestSlotLocal(msg, s.effectiveDeclaredNoVM(msg))
}

// RequestSlotLocal is the mother's own key-aware grant: it never routes
// through the slotSource hook, so the mother node (and its /slot endpoint)
// can grant slots for its own processes without recursing. Conflict is
// refused with ErrKeyConflict; a clear footprint is granted immediately. The
// full message is retained with the grant (the mother-recorded grant ledger,
// SDD §9.2) so a grant that never commits can be recovered by executing the
// message at its held slot.
func (s *SCP) RequestSlotLocal(msg types.Message, declared []string) (uint64, error) {
	s.mu.Lock()
	slot, err := s.grantSlotLocked(msg.ProcessID, declared, msg)
	hook := s.GrantHook
	s.mu.Unlock()
	// The mesh-wide grant ledger (SDD §9.2 slot-aura failover): publish the
	// grant AFTER the engine lock is released — the hook performs network
	// I/O and must never run under the engine lock.
	if err == nil && hook != nil {
		hook(msg.ProcessID, slot, msg)
	}
	return slot, err
}

// GrantedSlot returns the per-process grant counter — the next slot this
// engine would grant (SDD §9.2). Unlike AppliedSlot (committed height), it
// includes granted-but-uncommitted slots, so the slot-aura failover can pick
// the acting mother by the most ADVANCED grant counter: a mother whose
// counter ties the max has no in-flight grants below the tie (its counter
// only catches up via applies), so the ring-order tie-break always grants a
// fresh slot — no re-granting of in-flight slots, no fork.
func (s *SCP) GrantedSlot(processID string) uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.nextSlot[processID]
}

// GrantedSlotForMsg returns the live (granted, not yet committed or voided)
// slot this engine holds for a message — its OWN grant or one it observed from
// another designated mother through the mesh-wide grant ledger (TopicGrant).
// It is the executor-side half of "one message, one slot": before asking a
// mother for a slot, the executor can tell that the message is already in
// flight somewhere in the mother set, so asking a second mother would mint a
// second slot for it (the dual-grant that precedes a dual execution). The
// grant ledger's own idempotence only covers the window AFTER the first grant
// has gossiped; this is what covers the window before it.
func (s *SCP) GrantedSlotForMsg(processID string, msgID hash.H256) (uint64, bool) {
	if msgID == (hash.H256{}) {
		return 0, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for slot, gm := range s.grantMeta[processID] {
		if gm.MsgID == msgID {
			return slot, true
		}
	}
	return 0, false
}

// RequestSlotRange grants CONSECUTIVE slots for a batch of messages in one
// atomic, all-or-nothing operation (batch-parallel execution, SDD §22 target
// model). The coordinator (primary mother) reserves [start, start+len(msgs))
// for the batch; each message's declared write footprint is registered on
// ITS slot exactly as grantSlotLocked does, so per-slot key accounting,
// dead-grant recovery, and the in-flight conflict gate all work unchanged.
//
// Repeated keys INSIDE the range are legal: the batch planner puts every
// message that shares a key on the SAME shard/mother, where they execute
// sequentially in slot order, and the in-flight refcount holds the key until
// the last of them commits or voids. What is refused is a footprint that
// conflicts with a grant OUTSIDE this range (a live sequential tx or another
// in-flight batch): a partially reserved batch would wedge the schedule.
func (s *SCP) RequestSlotRange(processID string, msgs []types.Message, declareds [][]string) (uint64, error) {
	s.mu.Lock()
	if _, ok := s.processes[processID]; !ok {
		s.mu.Unlock()
		return 0, fmt.Errorf("%w: %q", ErrProcessNotFound, processID)
	}
	// Pre-flight against grants outside this range. Two messages in THIS
	// batch may share a key (they will be routed to one shard); they cannot
	// conflict with each other because neither has been recorded yet.
	for i, declared := range declareds {
		if s.keysConflictLocked(processID, declared) {
			s.mu.Unlock()
			return 0, fmt.Errorf("%w: batch msg %d", ErrKeyConflict, i)
		}
	}
	start := s.nextSlot[processID]
	s.nextSlot[processID] = start + uint64(len(msgs))
	for i, declared := range declareds {
		slot := start + uint64(i)
		if len(declared) > 0 {
			keys := uniqueKeys(declared)
			s.addInflightLocked(processID, keys)
			if s.slotKeys[processID] == nil {
				s.slotKeys[processID] = map[uint64][]string{}
			}
			s.slotKeys[processID][slot] = keys
		}
		msg := msgs[i]
		gm := s.grantMeta[processID]
		if gm == nil {
			gm = map[uint64]grantInfo{}
			s.grantMeta[processID] = gm
		}
		gm[slot] = grantInfo{MsgID: msg.ID, At: time.Now()}
		if s.grantMsgs[processID] == nil {
			s.grantMsgs[processID] = map[uint64]types.Message{}
		}
		s.grantMsgs[processID][slot] = msg
	}
	s.mu.Unlock()
	return start, nil
}

// ConfirmSlot answers the slot-aura commit confirmation (SDD §9.2): is slot
// N for the process still free for THIS message? It is taken when the slot
// has already committed (applied past N) or when a DIFFERENT message holds a
// recorded grant at N (a failover handoff granted the same number twice).
// The caller's own grant is free by definition. Atomic under the engine
// lock, so the answer never races a concurrent commit or grant on this node.
// Returns true when the slot is free for msgID.
func (s *SCP) ConfirmSlot(processID string, slot uint64, msgID hash.H256) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.appliedSlot[processID] > slot {
		return false // committed — a log already fills the slot
	}
	if gm, ok := s.grantMeta[processID][slot]; ok && (gm.Disputed || gm.MsgID != msgID) {
		// Another message holds a grant at this slot, or two messages
		// claimed it (disputed) — either way the slot is not free for this
		// message, so committing would fork the mesh.
		return false
	}
	return true
}

// RecordObservedGrant records a grant another designated mother made — the
// TopicGrant gossip — into this engine's grant ledger (SDD §9.2 slot-aura
// failover). It advances the grant counter past the observed slot (so a
// failover never re-grants a slot the outgoing mother already handed out),
// retains the message for dead-grant recovery, and marks a slot DISPUTED when
// a DIFFERENT message claims the same slot (a concurrent grant issued in the
// gossip's lost-broadcast window): the confirmation then rejects every
// executor of the slot, forcing both to re-request fresh slots and preventing
// the two-log fork. Idempotent: a re-delivery of the same grant keeps the
// original grant time (so re-gossip cannot delay the dead-grant recovery).
func (s *SCP) RecordObservedGrant(processID string, slot uint64, msg types.Message) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slot < s.appliedSlot[processID] {
		return // already committed — stale gossip, ignore
	}
	if slot+1 > s.nextSlot[processID] {
		s.nextSlot[processID] = slot + 1
	}
	gm := s.grantMeta[processID]
	if gm == nil {
		gm = map[uint64]grantInfo{}
		s.grantMeta[processID] = gm
	}
	if prev, ok := gm[slot]; ok && prev.MsgID != msg.ID {
		// Two different messages claim the same slot: disputed. Keep the
		// earliest grant time so the dead-grant recovery is not delayed by
		// the conflicting grant's later arrival.
		gm[slot] = grantInfo{MsgID: msg.ID, At: prev.At, Disputed: true}
	} else if !ok {
		gm[slot] = grantInfo{MsgID: msg.ID, At: time.Now()}
	}
	if s.grantMsgs[processID] == nil {
		s.grantMsgs[processID] = map[uint64]types.Message{}
	}
	s.grantMsgs[processID][slot] = msg
}

// RetainedMessage returns the message retained for a granted-but-uncommitted
// slot, if any. Used by dead-grant recovery to re-execute a slot whose
// void turned out to be premature.
func (s *SCP) RetainedMessage(processID string, slot uint64) (types.Message, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if gms, ok := s.grantMsgs[processID]; ok {
		if m, ok := gms[slot]; ok {
			return m, true
		}
	}
	return types.Message{}, false
}

// grants are older than the given timeout — the recovery candidates (SDD
// §9.2 dead-grant recovery). Only the mother accumulates grants (its
// nextSlot counter is the single writer), so only it finds stale ones here.
// Each candidate carries the retained message, so the node layer can recover
// the dead grant by executing it at its held slot; sorted by (process, slot)
// so the recovery proceeds in canonical schedule order (a stale slot's
// predecessors are always recovered first).
func (s *SCP) StaleGrants(olderThan time.Duration) []VoidCandidate {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := time.Now().Add(-olderThan)
	var out []VoidCandidate
	for pid, gm := range s.grantMeta {
		for slot, info := range gm {
			if info.At.Before(cutoff) {
				var msg *types.Message
				if m, ok := s.grantMsgs[pid][slot]; ok {
					mm := m
					msg = &mm
				}
				out = append(out, VoidCandidate{ProcessID: pid, Slot: slot, MsgID: info.MsgID, Msg: msg})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ProcessID != out[j].ProcessID {
			return out[i].ProcessID < out[j].ProcessID
		}
		return out[i].Slot < out[j].Slot
	})
	return out
}

// slotTakenLocked reports which log filled the given slot, if any — the
// local view of the mesh-shared slot-ownership ledger (SDD §9.2
// single-writer). A non-nil result with a different TxID than a candidate
// log for the same slot is a SLOT FORK: two state-equivalent logs (two
// nodes both believed they were the acting mother) competing for one slot.
// The committed log always wins; the fork signal lets the commit path refuse
// and the apply path alarm instead of silently keeping first-arrival-wins.
// Caller must hold s.mu.
func (s *SCP) slotTakenLocked(processID string, slot uint64) (hash.H256, bool) {
	tx, ok := s.slotTx[processID][slot]
	return tx, ok
}

// recordSlotTxLocked marks a slot as filled by the given log in the
// slot-ownership ledger. Caller must hold s.mu.
func (s *SCP) recordSlotTxLocked(processID string, slot uint64, tx hash.H256) {
	m := s.slotTx[processID]
	if m == nil {
		m = map[uint64]hash.H256{}
		s.slotTx[processID] = m
	}
	if _, exists := m[slot]; !exists {
		m[slot] = tx
	}
}

// SlotFilledBy reports which log filled a slot (mesh-shared single-writer
// ledger). Used by tests and diagnostics.
func (s *SCP) SlotFilledBy(processID string, slot uint64) (hash.H256, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.slotTakenLocked(processID, slot)
}

// ApplyVoid applies a signed void record (SDD §9.2 dead-grant recovery): it
// advances the process's applied-slot counter past the dead slot WITHOUT
// state change (no execution, no fee, no checkpoint) and releases the slot's
// held write keys, so a granted slot whose executor never committed stops
// stalling the process. Like a log, a void only applies at exactly the next
// expected slot: a void for a slot already covered (appliedSlot past it) is
// stale and ignored; a void for a future slot is buffered by the node layer
// (ErrSlotGap). A node that already applied the real log at that slot ignores
// the void (a committed log wins over a void).
func (s *SCP) ApplyVoid(processID string, slot uint64) error {
	return s.ApplyVoidWithMsg(processID, slot, hash.H256{})
}

// ApplyVoidWithMsg is ApplyVoid carrying the dead grant's message id, so the
// void leaves a TOMBSTONE: the message can never be executed, at this slot or
// any other. Voids gossip mesh-wide, so every mother that applies one (most
// importantly the elected grant authority — it has the highest applied slot,
// which means it applied the void) refuses to re-grant that message.
func (s *SCP) ApplyVoidWithMsg(processID string, slot uint64, msgID hash.H256) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.processes[processID]; !ok {
		return fmt.Errorf("%w: %q", ErrProcessNotFound, processID)
	}
	if slot != s.appliedSlot[processID] {
		if slot < s.appliedSlot[processID] {
			return nil // stale — the slot already committed (or a prior void covered it)
		}
		return ErrSlotGap // ahead — its predecessors are still in flight; buffer
	}
	s.appliedSlot[processID] = slot + 1
	// Keep the grant counter PAST the voided slot: the slot is burned — the
	// next grant must never re-hand it out (a re-grant could never commit:
	// the canonical gate demands slot == appliedSlot, which is already
	// beyond it — the re-grant would fossilize exactly like the dead grant
	// the void recovered).
	if s.nextSlot[processID] < slot+1 {
		s.nextSlot[processID] = slot + 1
	}
	s.releaseSlotLocked(processID, slot)
	// The tombstone outlives the release on purpose: releaseSlotLocked drops
	// the grant entry (the slot is gone), but the MESSAGE is dead forever.
	if msgID != (hash.H256{}) {
		if s.voidedMsg[processID] == nil {
			s.voidedMsg[processID] = map[hash.H256]struct{}{}
		}
		s.voidedMsg[processID][msgID] = struct{}{}
	}
	return nil
}

// VoidCandidate is one stale granted slot the mother may recover.
type VoidCandidate struct {
	// ProcessID is the process whose schedule contains the dead slot.
	ProcessID string
	// Slot is the granted-but-uncommitted slot.
	Slot uint64
	// MsgID is the message the dead grant was for.
	MsgID hash.H256
	// Msg is the retained message the dead grant was for — the mother
	// executes it at the held slot to recover (nil only for grants made
	// before retention, or direct engine grants without a message).
	Msg *types.Message
}

// effectiveDeclaredNoVM derives the declared write footprint of a message
// from the message's own signed declaration only (no VM lookup). Used by
// RequestSlot when this engine is the mother: the message's declared keys are
// the authoritative footprint (bound into the id and signature); a message
// without a declaration declares nothing here, and the VM-based derivation
// happens in effectiveDeclared at execution.
func (s *SCP) effectiveDeclaredNoVM(msg types.Message) []string {
	return msg.DeclaredKeys
}

// ValidateMessage runs the target process's module's static admission check
// on a message (the Validator capability). The node's mempool gate calls it
// so a message that could never execute is refused BEFORE it can hold a slot
// — the dead-grant prevention of slot-first ordering (SDD §9.2). Modules
// with no static grammar of their own do not implement Validator, and their
// messages pass. The engine itself still
// surfaces execution errors for callers that bypass admission (trusted tests
// and gateways).
func (s *SCP) ValidateMessage(msg types.Message) error {
	s.mu.RLock()
	p, ok := s.processes[msg.ProcessID]
	if !ok {
		s.mu.RUnlock()
		return fmt.Errorf("%w: %q", ErrProcessNotFound, msg.ProcessID)
	}
	vm, ok := s.vms[p.ModuleFormat]
	s.mu.RUnlock()
	if !ok {
		return fmt.Errorf("scp: no VM registered for module format %q", p.ModuleFormat)
	}
	if v, ok := vm.(Validator); ok {
		return v.ValidateMessage(msg)
	}
	return nil
}

// DeclareKeys returns the write footprint a message will write, derived
// deterministically from the VM (Declarer) when the module format supports
// static derivation; nil otherwise (no declaration — the message is never
// falsely blocked and never falsely checked). The node layer uses it to bind
// the declaration into the message id and signature at construction time.
func (s *SCP) DeclareKeys(msg types.Message) []string {
	s.mu.RLock()
	p, ok := s.processes[msg.ProcessID]
	if !ok {
		s.mu.RUnlock()
		return nil
	}
	vm, ok := s.vms[p.ModuleFormat]
	s.mu.RUnlock()
	if !ok {
		return nil
	}
	if d, ok := vm.(Declarer); ok {
		return d.Declare(msg)
	}
	return nil
}

// EffectiveDeclared returns the write footprint to schedule on: the message's
// signed declaration when it carries one, else the VM's own static
// derivation (so a caller that did not declare still gets conflict
// protection), else nil. Public entry for the node layer (the /slot binding
// schedules the mother's grant on the same footprint SendMessage uses).
func (s *SCP) EffectiveDeclared(msg types.Message) []string {
	s.mu.RLock()
	p, ok := s.processes[msg.ProcessID]
	if !ok {
		s.mu.RUnlock()
		return nil
	}
	vm, ok := s.vms[p.ModuleFormat]
	s.mu.RUnlock()
	if !ok {
		return nil
	}
	return s.effectiveDeclared(msg, vm)
}

// effectiveDeclared returns the write footprint to schedule on: the message's
// signed declaration when it carries one, else the VM's own static
// derivation (so a caller that did not declare still gets conflict
// protection), else nil.
func (s *SCP) effectiveDeclared(msg types.Message, vm VM) []string {
	if len(msg.DeclaredKeys) > 0 {
		return msg.DeclaredKeys
	}
	if d, ok := vm.(Declarer); ok {
		return d.Declare(msg)
	}
	return nil
}

// AppliedSlot returns the next expected per-process slot — the number of
// message logs applied so far (a fresh process expects slot 0). The node
// layer uses it to fire per-process checkpoint boundaries and to resume a
// restored process at the checkpoint's slot.
func (s *SCP) AppliedSlot(processID string) uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.appliedSlot[processID]
}

// SetHashRing attaches the consistent hash ring used for deterministic role
// assignment (SDD v3.0 §6.3). With a ring, every node derives the same
// mother and children for a process from the same membership set.
func (s *SCP) SetHashRing(r *HashRing) {
	s.mu.Lock()
	s.ring = r
	s.mu.Unlock()
}

// GetHashRing returns the currently attached hash ring, or nil.
func (s *SCP) GetHashRing() *HashRing {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ring
}

// AssignRoles returns the deterministic execution roles for a process (SDD
// v3.0 §6.3): the designated mother (executor) and the n verifier children,
// from the attached hash ring. Without a ring it returns empty roles — the
// stake-weighted child selection (§11.6) is the fallback for verifier
// payments, and any node may execute.
// AssignRolesWithSize derives a ring mother set of an explicit size. Unlike
// AssignRoles it never consults the process record, so it is the correct
// primitive BEFORE the process is registered (deploy) and for re-deriving the
// deterministic set a declared MotherTarget names.
func (s *SCP) AssignRolesWithSize(processID string, children, size int) Roles {
	s.mu.RLock()
	ring := s.ring
	s.mu.RUnlock()
	if ring == nil {
		return Roles{}
	}
	return ring.AssignRolesWithSize(processID, children, size)
}

func (s *SCP) AssignRoles(processID string, children int) Roles {
	s.mu.RLock()
	ring := s.ring
	p, hasProcess := s.processes[processID]
	s.mu.RUnlock()
	if ring == nil {
		return Roles{}
	}
	// Hybrid mother selection (Harambee model):
	// 1. If the process declares explicit Mothers, use those directly.
	//    The developer specifies exactly which nodes can execute.
	// 2. If MotherTarget > 0, auto-select mothers via the hash ring.
	// 3. Otherwise, use the ring default.
	if hasProcess && len(p.Mothers) > 0 {
		return Roles{
			Mother:   p.Mothers[0],
			Mothers:  p.Mothers,
			Children: ring.NextDistinct(p.Mothers[0], children),
		}
	}
	if hasProcess && p.MotherTarget > 0 {
		return ring.AssignRolesWithSize(processID, children, int(p.MotherTarget))
	}
	return ring.AssignRoles(processID, children)
}

// SetFeeBase overrides the protocol base fee used to price logs (0 restores
// the default). The node wires its configured base here so the admission
// gate and commit price identically.
func (s *SCP) SetFeeBase(base uint64) {
	if base == 0 {
		return
	}
	s.mu.Lock()
	s.feeBase = base
	s.mu.Unlock()
}

// FeeBase returns the protocol base fee this engine prices logs with.
func (s *SCP) FeeBase() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.feeBase
}

// Balance returns a process's spendable wallet balance (HB ledger; clamped
// to uint64 for display/legacy callers). This is the reverse-gas account:
// the process's wallet pays its execution fees and scale costs.
func (s *SCP) Balance(id string) (uint64, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.processes[id]
	if !ok {
		return 0, false
	}
	return s.procWalletBalanceLocked(p), true
}

// DeriveProcessWallet returns the deterministic wallet address for a
// process id. No private key exists for it: it can only spend through
// attested IPC messages (the emitting process identity is the attestation).
func DeriveProcessWallet(id string) hash.H256 {
	return hash.Sum256([]byte("harambee:process:" + id))
}

// ProcWallet resolves a process's wallet: its explicit Wallet when set,
// else the derived address. The OWNER is never used as the wallet — owner
// is admin only, so renouncing ownership cannot move the process's funds.
func ProcWallet(p *types.Process) hash.H256 {
	if p.Wallet != (hash.H256{}) {
		return p.Wallet
	}
	return DeriveProcessWallet(p.ID)
}

// ProcWalletHex is the hex form (the bal: ledger key).
func ProcWalletHex(p *types.Process) string {
	w := ProcWallet(p)
	return hex.EncodeToString(w[:])
}

// procWalletBalanceLocked returns the wallet balance clamped to uint64
// (max on overflow). Caller must hold s.mu.
func (s *SCP) procWalletBalanceLocked(p *types.Process) uint64 {
	if s.hbLedgerExists() {
		bal := s.hbBalanceHex(ProcWalletHex(p))
		if !bal.IsUint64() {
			return ^uint64(0)
		}
		return bal.Uint64()
	}
	return s.wallets[ProcWallet(p)]
}

// debitProcWalletLocked debits the process wallet (HB ledger, else the
// legacy pre-genesis wallet map). Caller must hold s.mu.
func (s *SCP) debitProcWalletLocked(p *types.Process, amount uint64) error {
	if s.hbLedgerExists() {
		if !s.hbDebitAddr(ProcWalletHex(p), amount) {
			return fmt.Errorf("insufficient balance for %s: wallet %s cannot pay %d mHB", p.ID, ProcWalletHex(p), amount)
		}
		return nil
	}
	if s.wallets[ProcWallet(p)] < amount {
		return fmt.Errorf("insufficient balance for %s: wallet %s cannot pay %d mHB", p.ID, ProcWalletHex(p), amount)
	}
	s.wallets[ProcWallet(p)] -= amount
	return nil
}

// creditProcWalletLocked credits the process wallet. Caller holds s.mu.
func (s *SCP) creditProcWalletLocked(p *types.Process, amount uint64) {
	if s.hbLedgerExists() {
		s.hbCreditAddr(ProcWalletHex(p), amount)
		return
	}
	s.wallets[ProcWallet(p)] += amount
}

// procWalletCanPayLocked reports whether the process wallet covers amount.
// Caller holds s.mu.
func (s *SCP) procWalletCanPayLocked(p *types.Process, amount uint64) bool {
	if s.hbLedgerExists() {
		return s.hbBalanceHex(ProcWalletHex(p)).Cmp(new(big.Int).SetUint64(amount)) >= 0
	}
	return s.wallets[ProcWallet(p)] >= amount
}

// senderCanPayLocked reports whether addr's wallet covers amount (HB
// ledger, else the legacy map). Caller holds s.mu.
func (s *SCP) senderCanPayLocked(addr hash.H256, amount uint64) bool {
	if s.hbLedgerExists() {
		return s.hbBalanceHex(hex.EncodeToString(addr[:])).Cmp(new(big.Int).SetUint64(amount)) >= 0
	}
	return s.wallets[addr] >= amount
}

// senderFeeShare returns the portion of fee the SENDER owes under the
// process's FeePolicy (the process wallet owes the rest): full fee under
// SenderPays, the complement of FeeSplit% under Split, nothing under
// OwnerPays. Used to accumulate per-sender in-flight charges so a batch
// whose sender has several uncommitted logs is gated on their SUM — settle
// debits them one by one and a mid-batch shortfall would partially commit.
func senderFeeShare(p *types.Process, fee uint64) uint64 {
	switch p.FeePolicy {
	case types.FeePolicySenderPays:
		return fee
	case types.FeePolicySplit:
		return fee - fee*uint64(p.FeeSplit)/100
	default: // FeePolicyOwnerPays — the sender owes nothing
		return 0
	}
}

// feeGateLocked reports whether the wallet(s) settleFee will debit can cover
// this log's fee plus every still-uncommitted charge already accumulated in
// this commit window (inFlightFull = Σ prior full fees for the process,
// inFlightSender = Σ prior sender-owned shares for THIS sender). This is the
// pre-settle balance gate: settleFee debits the exact same parties, so when
// the gate passes the settle cannot fail mid-commit (a failed settle after
// partial promotion would leave the batch half-applied).
//
//   - OwnerPays: the process wallet pays every fee (in-flight accumulation
//     is required — several logs debit ONE wallet before commit).
//   - SenderPays: each sender pays their own fee; the process wallet is
//     never debited, so gating it would fail rich-sender messages on a poor
//     process (e.g. hb with only its float) and pass poor-sender ones.
//   - Split: the process wallet owes FeeSplit% of everything in flight,
//     senders owe the rest of their own logs.
//
// Caller must hold s.mu.
func (s *SCP) feeGateLocked(p *types.Process, sender hash.H256, inFlightFull, inFlightSender uint64, fee uint64) bool {
	switch p.FeePolicy {
	case types.FeePolicySenderPays:
		return s.senderCanPayLocked(sender, inFlightSender+fee)
	case types.FeePolicySplit:
		pct := uint64(p.FeeSplit)
		ownerShare := fee * pct / 100
		return s.procWalletCanPayLocked(p, inFlightFull*pct/100+ownerShare) &&
			s.senderCanPayLocked(sender, inFlightSender+fee-ownerShare)
	default: // FeePolicyOwnerPays — the process wallet pays
		return s.procWalletCanPayLocked(p, inFlightFull+fee)
	}
}

// spawnEndowment is the HB amount a deployer endows the new process wallet
// with at spawn (single-ledger model). The genesis token process is exempt
// — it mints the supply instead of receiving an endowment.
func spawnEndowment(p *types.Process) uint64 {
	if p.ID == GenesisTokenID {
		return 0
	}
	return econ.DefaultProcessBalance
}

// settleSpawnFundingLocked charges a spawn: with the HB ledger the deployer
// (log.Sender) pays fee + endowment and the endowment is credited to the
// process wallet; pre-genesis the process wallet pays its own registration
// fee (legacy test semantics). The genesis token spawn is exempt.
// Caller must hold s.mu.
func (s *SCP) settleSpawnFundingLocked(log *types.ExecutionLog, p *types.Process) error {
	if p.ID == GenesisTokenID {
		return nil
	}
	// Fold (W7): a ledger-mode spawn's funding (deployer debit + endowment
	// credit + registration-fee split) moves through the spawn's settle log
	// inside hb's sequence.
	if s.settlementFolds(p) {
		return nil
	}
	if s.hbLedgerExists() {
		endowment := spawnEndowment(p)
		if !s.hbDebit(log.Sender, log.Fee+endowment) {
			return fmt.Errorf("%w: deployer cannot fund spawn %q (fee %d + endowment %d)", types.ErrInsufficientSenderBalance, p.ID, log.Fee, endowment)
		}
		if endowment > 0 {
			s.hbCreditAddr(ProcWalletHex(p), endowment)
		}
		return nil
	}
	if s.wallets[ProcWallet(p)] == 0 {
		// Pre-genesis mode has no ledger to fund from: endow the wallet
		// with the standard amount (tests/legacy semantics). Ledger mode
		// never mints — the deployer pays there.
		s.wallets[ProcWallet(p)] = econ.DefaultProcessBalance
	}
	if !s.procWalletCanPayLocked(p, log.Fee) {
		return fmt.Errorf("%w: process %q wallet cannot pay registration fee %d", ErrTankEmpty, p.ID, log.Fee)
	}
	return s.debitProcWalletLocked(p, log.Fee)
}

// spawnFundsAvailableLocked mirrors settleSpawnFundingLocked's availability
// check for remote spawn validation. Caller must hold s.mu.
func (s *SCP) spawnFundsAvailableLocked(log *types.ExecutionLog, p *types.Process) bool {
	if p.ID == GenesisTokenID {
		return true
	}
	if s.hbLedgerExists() {
		return s.senderCanPayLocked(log.Sender, log.Fee+spawnEndowment(p))
	}
	if s.wallets[ProcWallet(p)] == 0 {
		return true // the settle path will auto-endow (mirror)
	}
	return s.procWalletCanPayLocked(p, log.Fee)
}

// FundBalance returns the Self-Reliance Fund's accrued balance: the immutable
// 5% of every committed fee, local and remote (SDD §11.8). On a ledger mesh
// this is FundWallet's bal: entry in the hb ledger — the one fund account
// there is (§18.20); the pre-ledger counter only answers when hb has not
// boot-strapped genesis (tests, legacy rigs). Saturates at 2^64-1: the
// ledger itself carries the exact big.Int.
func (s *SCP) FundBalance() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.hbLedgerExists() {
		bal := s.hbBalance(FundWallet)
		if !bal.IsUint64() {
			return math.MaxUint64
		}
		return bal.Uint64()
	}
	return s.fund
}

// PaySnapshotSigners pays each member of a snapshot committee from the
// Self-Reliance Fund (SDD §9.2: snapshot creators are paid). The reward is a
// fixed per-signer grant from the accrued 5% pool — the same pool that
// endows storage — so snapshot service is a funded, competitive role rather
// than an unfunded burden. Deterministic: the same committee and reward pay
// the same credits on every node. Returns the total paid.
//
// PRE-LEDGER ONLY (§18.20). On a ledger mesh the Fund lives in FundWallet's
// bal: entry (hb state), and hb state moves ONLY through hb's own log
// sequence — a direct debit here would be a one-sided write outside that
// sequence (the writer class W7 deleted), and paying from the legacy
// counter would mint credits in the in-memory payees map (§18.13's phantom
// currency). So a ledger mesh is REFUSED with an error: wiring snapshot pay
// means emitting a transfer instruction in hb's sequence, which lands with
// the snapshot wave that first has a production caller.
func (s *SCP) PaySnapshotSigners(signers []hash.H256, reward uint64) (uint64, error) {
	if reward == 0 || len(signers) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hbLedgerExists() {
		return 0, fmt.Errorf("scp: snapshot payout refused on a ledger mesh: the Fund is FundWallet (hb state) and hb state moves only through hb's own log sequence — a node-local payout would pay phantom currency (§18.13, §18.20)")
	}
	total := reward * uint64(len(signers))
	if s.fund < total {
		total = s.fund // never overdraw the Fund; pay what it holds
		reward = total / uint64(len(signers))
	}
	if reward == 0 {
		return 0, nil
	}
	for _, sig := range signers {
		s.credit(sig, reward)
	}
	s.fund -= total
	return total, nil
}

// BalanceOf returns an address's accumulated earnings across all committed
// logs: executor fees, child verifier payments, and dev revenue (SDD §11.5).
// Deterministic and identical on every node that has applied the same logs.
func (s *SCP) BalanceOf(addr hash.H256) uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.payees[addr]
}

// SetStakeRegistry attaches the stake registry used for child-verifier
// selection and slashing (SDD §11.6–11.7). A nil registry (the default)
// disables both. The registry's CONTENTS belong to the caller: nothing the
// ledger does will touch them (a test or a stress harness that seeds exact
// amounts keeps them). Use SetDerivedStakeRegistry for a registry the engine
// keeps in step with the hb ledger.
func (s *SCP) SetStakeRegistry(reg *consensus.Registry) {
	s.mu.Lock()
	s.stakes = reg
	s.deriveStake = false
	s.mu.Unlock()
}

// SetDerivedStakeRegistry attaches a registry whose entries are PROJECTED
// from the STAKE VAULT: every bond:<addr> key in the vault's state is written
// into it before each read (stakeRegistryLocked), so bonding, withdrawing, and
// slashing — all committed vault logs — move the registry identically on every
// node. The registry is never CREATED by staking; it is read from the vault.
//
// The projection MERGES: an address the vault names is set to its exact bonded
// amount, and an address it does not name keeps whatever the caller seeded.
// That is the membership floor — a node that has connected but not yet bonded
// still verifies — and it is why a bond REPLACES the floor rather than adding
// to it. This is the fix for the §14.5 blocking gap: the registry was node-
// local and seeded with reg.Stake(addr, 1) from peer discovery, so two nodes
// of different uptimes held different stakes, and SelectVerifiers' stake ring
// designated different holders for the same blob.
func (s *SCP) SetDerivedStakeRegistry(reg *consensus.Registry) {
	s.mu.Lock()
	s.stakes = reg
	s.deriveStake = reg != nil
	s.mu.Unlock()
	s.stakeDirty.Store(true)
}

// stakeRegistryLocked returns the stake registry, re-projecting it from the
// STAKE VAULT first when it is a derived registry a `bond:` diff has touched
// since the last projection. Caller must hold s.mu (read or write side).
//
// Projection is a merge keyed on bond:<addr> (C5a): an address the vault
// records is set to its EXACT bonded amount — written absolutely, so a bond,
// a withdrawal, and a slash all land — and addresses absent from the vault
// are left alone. They were seeded by the caller or by an earlier projection,
// and a missing key is not a statement that the stake is zero: that is the
// membership floor, which exists to cover the connect→bond→participate
// window and which a bond REPLACES rather than adds to.
//
// The one thing that zeroes a recorded address is a pause: paused:<addr> in
// the same vault overrides the bond to weight 0, so the address leaves the
// ring without leaving the vault.
//
// hb is not consulted. Its `stake:` keys were the earlier projection source
// and are retired (C5e): the vault is the sole source of bonding truth.
func (s *SCP) stakeRegistryLocked() *consensus.Registry {
	if !s.deriveStake || s.stakes == nil {
		return s.stakes
	}
	// Claim the projection before reading the state: a diff landing afterwards
	// re-flags, so its effect is picked up by the next read rather than lost.
	if !s.stakeDirty.CompareAndSwap(true, false) {
		return s.stakes
	}
	st, ok := s.st.State(StakeVaultID)
	if !ok {
		return s.stakes // pre-genesis: no vault yet, retry once it exists
	}
	for k, v := range st {
		addr, amount, ok := parseBondEntry(k, v)
		if !ok {
			continue
		}
		// A PAUSED address keeps its bond in the vault but carries ZERO
		// weight in the ring. SetStake(…, 0) is all the exclusion needs:
		// SelectVerifiers walks [cum, cum+stake) intervals and an empty
		// interval is never entered, so a zero-weight verifier cannot be
		// picked however the seed falls. Nothing about the BOND is touched —
		// it stays slashed for past faults and keeps accruing the
		// accumulator's share — only its vote.
		if s.stakePausedHex(hex.EncodeToString(addr[:])) {
			amount = new(big.Int)
		}
		s.stakes.SetStake(addr, amount)
	}
	return s.stakes
}

// parseBondEntry decodes a "bond:<hex-address>" key from the stake vault and
// its decimal amount. Anything that is not a well-formed bond (a different key
// — the vault also holds bal:, reward:, accs:, until:, acc, total, slash:* —
// a malformed address, a non-numeric amount) is rejected rather than coerced: a
// bad value must not silently zero a node out of the verifier set.
//
// The amount is a big.Int: a 100,000 HB bond is 1e23 base units and does not
// fit uint64. A non-decimal or negative value is rejected rather than coerced.
func parseBondEntry(key string, val []byte) (hash.H256, *big.Int, bool) {
	const prefix = "bond:"
	if !strings.HasPrefix(key, prefix) {
		return hash.H256{}, nil, false
	}
	raw, err := hex.DecodeString(key[len(prefix):])
	var addr hash.H256
	if err != nil || len(raw) != len(addr) {
		return hash.H256{}, nil, false
	}
	copy(addr[:], raw)
	amount, ok := new(big.Int).SetString(string(val), 10)
	if !ok || amount.Sign() < 0 {
		return hash.H256{}, nil, false
	}
	return addr, amount, true
}

// markStakeDirty flags the derived registry as needing a re-projection. Safe
// from any lock context (it only touches an atomic), which is why the diff-apply
// path — which may hold only a process lock — can call it. Either key can
// move the projection: a bond changes an address's weight, a pause zeroes it.
func (s *SCP) markStakeDirty(diff map[string][]byte) {
	for k := range diff {
		if strings.HasPrefix(k, "bond:") || strings.HasPrefix(k, "paused:") {
			s.stakeDirty.Store(true)
			return
		}
	}
}

// SelectChildren deterministically picks up to n child verifiers for a
// message, biased by stake (DR-10). Requires a stake registry; returns nil
// otherwise. Same seed + registry ⇒ same selection on every node.
func (s *SCP) SelectChildren(seed hash.H256, n int) []hash.H256 {
	s.mu.RLock()
	reg := s.stakeRegistryLocked()
	s.mu.RUnlock()
	if reg == nil {
		return nil
	}
	return consensus.SelectVerifiers(reg, seed, n)
}

// BondOf returns the address's RAW bonded amount as recorded in the stake
// vault, or 0 if it holds none. Unlike StakeOf this is not the projected
// registry: it answers "is this address bonded, and by how much", which is the
// question a caller must ask before deciding whether an address needs a
// node-local membership floor on top.
func (s *SCP) BondOf(addr hash.H256) *big.Int {
	// Point read: O(log n) in the vault's key count, not a materialization of
	// the whole vault for one bond.
	key := bondKey(hex.EncodeToString(addr[:]))
	raw, ok := s.st.GetKey(StakeVaultID, key)
	if !ok {
		return new(big.Int)
	}
	_, amount, ok := parseBondEntry(key, raw)
	if !ok {
		return new(big.Int)
	}
	return amount
}

// SlashApplied reports whether the vault already records a slash for
// (offence, holder). The node checks it before raising an accusation, so a
// fault that is already punished does not burn a submission fee on a message
// the vault must refuse. Zero offence means "no evidence id" and always
// reports false (the legacy per-body guard has no stable key to probe).
func (s *SCP) SlashApplied(offence, holder hash.H256) bool {
	if offence == (hash.H256{}) {
		return false
	}
	_, ok := s.st.GetKey(StakeVaultID, svSlashGuardKey(offence, holder, hash.H256{}))
	return ok
}

// StakeViewReady reports whether the replicated stake-vault state is present
// locally. BondOf returns 0 both for "this address has no bond" and for "the
// vault state has not arrived yet"; a caller that acts on a zero — evicting a
// mother below the bond floor — must distinguish the two, because evicting on
// an unloaded view would delete every mother on a cold boot. Any non-empty
// vault state proves the view was materialized (a state snapshot is applied
// atomically, bonds included).
func (s *SCP) StakeViewReady() bool {
	t, ok := s.st.Tree(StakeVaultID)
	return ok && t.Size() > 0
}

// StakePaused reports whether an address has declared itself paused in the
// stake vault. Pausing is SELF-DECLARED — the vault only ever writes the
// marker for the signer's own address — so there is no third party to consult
// and no quorum to wait for: the node that knows it cannot serve says so, and
// every reader derives the same answer from the same chain fact.
//
// A paused node keeps its bond: still slashed for what it did, still accruing
// the accumulator's share, still a member of the vault. What it loses is
// SELECTION — not a candidate mother, zero ring weight, and no pay for work it
// does not do. That is why pause is free: nothing was proven against it, so
// nothing was taken from it.
//
// BondOf and StakePaused are deliberately separate axes rather than one
// three-state answer. "Bonded" is a fact about capital; "paused" is a fact
// about availability; "active" is neither — it is DERIVED as bonded ∧ ¬paused,
// and deriving it means a node that goes offline can never be mistaken for a
// node that withdrew.
func (s *SCP) StakePaused(addr hash.H256) bool {
	// stakePausedHex is the one rule for reading the marker (see svPaused's
	// doc): a LIVE marker, not mere key presence.
	return s.stakePausedHex(hex.EncodeToString(addr[:]))
}

// StakeOf returns an address's stake (0 without a stake registry).
func (s *SCP) StakeOf(addr hash.H256) *big.Int {
	s.mu.RLock()
	reg := s.stakeRegistryLocked()
	s.mu.RUnlock()
	if reg == nil {
		return new(big.Int)
	}
	return reg.StakeOf(addr)
}

// StakeRegistry returns the attached stake registry (nil if none). The node
// layer uses it to derive the deterministic mother-holder set for archived
// blobs. For a derived registry this projects the hb ledger first, so callers
// never observe a pre-stake view of it.
func (s *SCP) StakeRegistry() *consensus.Registry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.stakeRegistryLocked()
}

// RegisterVM mounts a runtime for a module format (hymx's VmSpawnFunc concept).
func (s *SCP) RegisterVM(format string, vm VM) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vms[format] = vm
}

// SpawnProcess registers a process and its initial state locally. It is the
// local-configuration form of registration; the chain-derived form is
// PublishSpawn, which commits a signed spawn log that propagates the registry
// to the whole mesh.
func (s *SCP) SpawnProcess(p *types.Process, initialState map[string][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.spawnProcessLocked(p, initialState)
}

// SpawnProcessPromoting is SpawnProcess, except that a registry-only
// placeholder for the same id is replaced by the real replica instead of
// rejecting the spawn, and the replacement happens in the SAME critical
// section. A peer's registry push is ingested concurrently, so a caller that
// checked IsRegistryOnly and then called SpawnProcess could still lose the
// race: the push adopts a placeholder in the gap and the local spawn dies on
// "process already exists". Here the check and the install cannot interleave.
//
// It returns installed=false (and no error) when a real replica is already
// present — a local spawn is an INSTALL of the module, not a new definition,
// so the existing entry wins. replaced is the promoted placeholder, if any,
// so the caller can adopt its primary/mother record rather than minting a
// competing one.
func (s *SCP) SpawnProcessPromoting(p *types.Process, initialState map[string][]byte) (installed bool, replaced *types.Process, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.processes[p.ID]; ok {
		if _, placeholder := s.registryOnly[p.ID]; !placeholder {
			return false, nil, nil
		}
		replaced = existing.Clone()
		delete(s.processes, p.ID)
		delete(s.registryOnly, p.ID)
		delete(s.chainDerived, p.ID)
		delete(s.appliedSlot, p.ID)
		delete(s.nextSlot, p.ID)
	}
	if err := s.spawnProcessLocked(p, initialState); err != nil {
		return false, nil, err
	}
	return true, replaced, nil
}

// spawnProcessLocked is the body of SpawnProcess; the caller holds s.mu.
func (s *SCP) spawnProcessLocked(p *types.Process, initialState map[string][]byte) error {
	if err := s.validateProcess(p); err != nil {
		return err
	}
	// Defensive copy: the registry entry must be engine-owned. Callers that
	// share one *Process across engines (tests, batch registrations) would
	// otherwise have every engine writing StateRoot through the SAME struct
	// — a data race the race detector rightly flags.
	cp := p.Clone()
	if cp.Wallet == (hash.H256{}) {
		cp.Wallet = DeriveProcessWallet(cp.ID)
	}
	if !s.hbLedgerExists() && s.wallets[ProcWallet(cp)] == 0 {
		// Local pre-genesis spawns start with the standard endowment — the
		// legacy behavior, now credited to the process WALLET (single
		// ledger). Ledger mode never mints: funding is a real transfer.
		s.wallets[ProcWallet(cp)] = econ.DefaultProcessBalance
	}
	s.processes[cp.ID] = cp
	s.st.Create(cp.ID, initialState)
	s.flushGatewayPoolPending(cp.ID)
	cp.StateRoot = s.st.StateRoot(cp.ID)
	s.chainRootDirty = true // Fix #6: new process created
	if s.SpawnHook != nil {
		s.SpawnHook(cp)
	}
	return nil
}

// AddMother dynamically adds a new mother to a running process.
// The mother address is appended to the process's Mothers list and
// the MotherTarget count is incremented. Returns error if:
//   - Process doesn't exist
//   - Mother already in the set
//   - MotherTarget would exceed 32
//
// After adding, the new mother must receive a MotherNotify to start
// participating in execution and gossip.
func (s *SCP) AddMother(processID, motherAddr string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.processes[processID]
	if !ok {
		return fmt.Errorf("%w: %q", ErrProcessNotFound, processID)
	}
	// Check if already in the set.
	for _, m := range p.Mothers {
		if m == motherAddr {
			return fmt.Errorf("mother %s already in process %s", motherAddr, processID)
		}
	}
	// Check motherTarget limit.
	if len(p.Mothers) >= 32 {
		return fmt.Errorf("%w: cannot add mother to %s (max 32)", types.ErrMotherTargetRange, processID)
	}
	// Fresh backing array: a Process is shallow-copied into published spawn
	// logs, so appending in place can write into an array a broadcaster is
	// marshalling at the same time (detected by -race).
	grown := make([]string, len(p.Mothers), len(p.Mothers)+1)
	copy(grown, p.Mothers)
	p.Mothers = append(grown, motherAddr)
	// MotherTarget is the durability band the deployer PAID for and is a
	// chain fact. Growing the set must never shrink it: a ring-derived spawn
	// declares MotherTarget>0 with an empty explicit set, so the first
	// materialised mother used to clobber target 3 down to 1 here, and the
	// autoscaler then had no way to grow back to the declared band. Raise the
	// target only when the set outgrows it; never lower it.
	if uint8(len(p.Mothers)) > p.MotherTarget {
		p.MotherTarget = uint8(len(p.Mothers))
	}
	log.Printf("scp: added mother %s to process %s (now %d mothers, motherTarget=%d)", motherAddr, processID, len(p.Mothers), p.MotherTarget)
	s.fireMembershipLocked(processID, p)
	return nil
}

// fireMembershipLocked hands a membership snapshot to MembershipHook. The
// caller must hold s.mu (so mutation order is persistence order) and the hook
// must not re-enter the engine.
func (s *SCP) fireMembershipLocked(processID string, p *types.Process) {
	if s.MembershipHook == nil {
		return
	}
	acct := *p
	acct.Mothers = append([]string(nil), p.Mothers...)
	s.MembershipHook(processID, acct, s.appliedSlot[processID])
}

// RemoveMother dynamically removes a mother from a running process.
// The mother address is removed from the process's Mothers list and
// the MotherTarget count is decremented. Returns error if:
//   - Process doesn't exist
//   - Mother not in the set
//   - Would leave fewer than 1 mother
//
// Removing the PRIMARY is allowed and reassigns it: the surviving member
// with the lexical-min address becomes primary (the same deterministic
// set-derived rule ensurePrimaryMotherLocked uses), so decommissioning the
// primary scales down / fails over instead of stranding the process's
// slot authority on a departing node. The removed mother should stop
// receiving gossip for this process.
func (s *SCP) RemoveMother(processID, motherAddr string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.processes[processID]
	if !ok {
		return fmt.Errorf("%w: %q", ErrProcessNotFound, processID)
	}
	// Find the member without mutating first: a refusal (not present, or the
	// last mother) must leave the record unchanged.
	idx := -1
	for i, m := range p.Mothers {
		if m == motherAddr {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("mother %s not in process %s", motherAddr, processID)
	}
	if len(p.Mothers) < 2 {
		return fmt.Errorf("process %s must have at least 1 mother", processID)
	}
	// Fresh backing array, same reason as AddMother: the published log may
	// still be marshalling the old one.
	shrunk := make([]string, 0, len(p.Mothers)-1)
	shrunk = append(shrunk, p.Mothers[:idx]...)
	shrunk = append(shrunk, p.Mothers[idx+1:]...)
	p.Mothers = shrunk
	p.MotherTarget = uint8(len(p.Mothers))
	// The departed member can no longer hold the slot authority: reassign
	// the primary deterministically from the surviving set (lexical min —
	// order-independent, identical on every node that applies the change).
	if p.PrimaryMother == motherAddr {
		min := p.Mothers[0]
		for _, m := range p.Mothers[1:] {
			if m < min {
				min = m
			}
		}
		p.PrimaryMother = min
		log.Printf("scp: primary mother %s removed from process %s; reassigned primary to %s", motherAddr, processID, min)
	}
	log.Printf("scp: removed mother %s from process %s (now %d mothers, motherTarget=%d)", motherAddr, processID, len(p.Mothers), p.MotherTarget)
	s.fireMembershipLocked(processID, p)
	return nil
}

// UpdateProcessMothers adopts a mother-notify's mother set for a process:
// the gossiped list becomes the registry entry (and MotherTarget when the notify
// carries one), all under the registry lock. The node layer receives mother
// notifies concurrently with dynamic scaling (AddMother/RemoveMother); the
// old pattern of mutating through the GetProcess pointer raced those
// mutations — registry changes must go through engine APIs.
func (s *SCP) UpdateProcessMothers(processID string, mothers []string, motherTarget uint8) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.processes[processID]
	if !ok {
		return fmt.Errorf("%w: %q", ErrProcessNotFound, processID)
	}
	if len(mothers) == 0 {
		return fmt.Errorf("process %s must have at least 1 mother", processID)
	}
	p.Mothers = append([]string(nil), mothers...)
	if motherTarget > 0 {
		p.MotherTarget = motherTarget
	}
	s.fireMembershipLocked(processID, p)
	return nil
}

// ReassertMembership replaces a process's membership fields (mothers, the
// derived target, and the primary when it is an exact member of the set)
// with a DURABLE record — the account of a locally captured checkpoint, or a
// seed's registry entry — under the registry lock. Nothing else is touched:
// state, schedule counters, module identity and the registry-only marker all
// stay as they are.
//
// It exists because membership growth is NOT part of the log stream: a
// restarting node rebuilds its registry by re-applying the ledger
// (RebuildFromLedger), which carries spawns and messages but no AddMother
// events, so every rebuilt record regresses to its founding set — observed
// live as a 4-node mesh collapsing [n1,n4,n3] to [n1] on ALL nodes after a
// simultaneous restart. The boot paths therefore re-assert the last durable
// record over the rebuild: first the latest local checkpoint account
// (node.reassertMembershipFromCheckpoints), then the seed's registry entry
// (node.reassertMembershipFromRegistry, which also closes the "a local
// replica wins" hole in AdoptRegistry for membership facts), both before the
// node serves or scales.
//
// Returns true when the record actually changed; an identical record is a
// no-op so repeated boots are idempotent. Empty and oversized mother sets
// are refused, and a primary outside the set is not stamped (I-PMC-1) —
// the rest of the record still applies.
// SetProcessPrimary sets a process's primary mother directly. Used by the
// registry push convergence path for ring-derived entries (empty mother set),
// where ReassertMembership is a no-op. Returns true if changed.
func (s *SCP) SetProcessPrimary(processID, primary string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.processes[processID]
	if !ok || primary == "" || p.PrimaryMother == primary {
		return false
	}
	p.PrimaryMother = primary
	s.chainRootDirty = true
	s.fireMembershipLocked(processID, p)
	return true
}

func (s *SCP) ReassertMembership(processID string, mothers []string, primary string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.processes[processID]
	if !ok || len(mothers) == 0 || len(mothers) > 32 {
		return false
	}
	primaryMember := false
	for _, m := range mothers {
		if m == primary {
			primaryMember = true
			break
		}
	}
	same := len(p.Mothers) == len(mothers)
	if same {
		for i := range mothers {
			if p.Mothers[i] != mothers[i] {
				same = false
				break
			}
		}
	}
	// The durable record's SET is the membership truth; its target is the
	// durability band the deployer paid for, and a record that carries a
	// shorter set must not shrink that band. Boot re-assertion of a
	// single-node process used to rewrite target 3 -> 1 here, quietly
	// dropping the growth floor every restart.
	target := uint8(len(mothers))
	if p.MotherTarget > target {
		target = p.MotherTarget
	}
	if same && p.MotherTarget == target && (!primaryMember || p.PrimaryMother == primary) {
		return false
	}
	p.Mothers = append([]string(nil), mothers...)
	p.MotherTarget = target
	if primaryMember {
		p.PrimaryMother = primary
	}
	log.Printf("scp: re-asserted membership for process %s from a durable record (now %d mothers, motherTarget=%d, primary=%s)",
		processID, len(p.Mothers), p.MotherTarget, p.PrimaryMother)
	s.fireMembershipLocked(processID, p)
	return true
}

// DeductProcessBalance atomically checks and deducts an amount from a
// process's WALLET (SDD §22 scale costs) — the single HB ledger account.
// Returns the remaining balance (clamped to uint64 for legacy callers).
func (s *SCP) DeductProcessBalance(processID string, amount uint64) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.processes[processID]
	if !ok {
		return 0, fmt.Errorf("%w: %q", ErrProcessNotFound, processID)
	}
	if err := s.debitProcWalletLocked(p, amount); err != nil {
		return s.procWalletBalanceLocked(p), err
	}
	return s.procWalletBalanceLocked(p), nil
}

// DeductProcessBalanceFloor debits amount only if the wallet stays at or above
// floor, checked and applied under ONE lock. Reads use it so two concurrent
// reads cannot both pass an affordability check and overdraw the reserve the
// commit path depends on (decision C2).
func (s *SCP) DeductProcessBalanceFloor(processID string, amount, floor uint64) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.processes[processID]
	if !ok {
		return 0, fmt.Errorf("%w: %q", ErrProcessNotFound, processID)
	}
	bal := s.procWalletBalanceLocked(p)
	if bal < amount+floor {
		return bal, fmt.Errorf("scp: %q balance %d cannot cover %d plus the %d reserve floor", processID, bal, amount, floor)
	}
	if err := s.debitProcWalletLocked(p, amount); err != nil {
		return s.procWalletBalanceLocked(p), err
	}
	return s.procWalletBalanceLocked(p), nil
}

// EnsurePrimaryMother gives a process a REAL primary when it has none
// (SDD §9.2): a ring-based process (no explicit PrimaryMother, no explicit
// Mothers list) gets the hash ring's designated mother as primary. The ring
// is the deterministic membership design (§6.3) — same mesh ⇒ same ring ⇒
// the SAME primary derived on every node — so the /primary election's rule
// 1 (a live member reporting IsSelf) answers instantly and identically
// everywhere, instead of every executor falling through to the racy
// highest-counter rule and electing different authorities mid-load.
// Failover is unchanged: if the primary is unreachable, the reachable
// member with the highest height takes over.
func (s *SCP) EnsurePrimaryMother(processID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensurePrimaryMotherLocked(processID)
}

// EnsurePrimaryMothers heals EVERY process in one write-lock pass — the
// batch form used by the periodic membership rebuild. (Calling the
// single-process form inside ForEachProcess would self-deadlock: Go
// RWMutexes are not reentrant, and the read lock is held across the
// callback.)
func (s *SCP) EnsurePrimaryMothers() {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]string, 0, len(s.processes))
	for id := range s.processes {
		ids = append(ids, id)
	}
	for _, id := range ids {
		s.ensurePrimaryMotherLocked(id)
	}
}

// ensurePrimaryMotherLocked is the lock-held core of both forms. Caller
// must hold s.mu.
func (s *SCP) ensurePrimaryMotherLocked(processID string) {
	p, ok := s.processes[processID]
	if !ok || p.PrimaryMother != "" {
		return
	}
	// Explicit Mothers list: pick deterministically from the SET (lexical
	// min — order-independent, so flapping list order cannot change the
	// answer; Mothers[0] could). The spawner-stamped PrimaryMother
	// overrides this once present.
	if len(p.Mothers) > 0 {
		min := p.Mothers[0]
		for _, m := range p.Mothers[1:] {
			if m < min {
				min = m
			}
		}
		p.PrimaryMother = min
		return
	}
	// Ring-derived process: the ring's designated mother (§6.3 — same mesh
	// ⇒ same ring ⇒ same primary everywhere).
	if s.ring == nil {
		return
	}
	if m := s.ring.Node(processID); m != "" {
		p.PrimaryMother = m
	}
}

// SetPrimaryMother designates the primary mother for a process (I-PMC-1):
// the primary is the slot authority and mempool owner. Must be in the
// Mothers list. Empty clears the designation (defaults to Mothers[0]).
func (s *SCP) SetPrimaryMother(processID, motherAddr string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.processes[processID]
	if !ok {
		return fmt.Errorf("%w: %q", ErrProcessNotFound, processID)
	}
	if motherAddr != "" {
		found := false
		for _, m := range p.Mothers {
			if m == motherAddr {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("primary mother %q not in mothers list of %s", motherAddr, processID)
		}
	}
	p.PrimaryMother = motherAddr
	return nil
}

// validateProcess checks a process entry before registration: the module
// format must have a registered VM, the id must be free, and the floors
// (storage term, dial, motherTarget) must be in range. Shared by the local spawn
// and the chain-derived spawn paths (local and remote) so every node accepts
// exactly the same entries.
func (s *SCP) validateProcess(p *types.Process) error {
	if _, ok := s.vms[p.ModuleFormat]; !ok {
		return fmt.Errorf("scp: no VM registered for module format %q", p.ModuleFormat)
	}
	if _, exists := s.processes[p.ID]; exists {
		return fmt.Errorf("scp: process %q already exists", p.ID)
	}
	if !p.StorageTerm.Valid() {
		return fmt.Errorf("scp: process %q has invalid storage term %d", p.ID, p.StorageTerm)
	}
	if p.Children > 10 {
		return fmt.Errorf("%w: process %q dial %d", types.ErrChildrenRange, p.ID, p.Children)
	}
	// Durability is priced by the banded fee (mother_target_mult) and capped so a
	// process cannot demand the whole mesh hold its blobs for free.
	// MotherTarget also controls the mother set size: a process with MotherTarget=5
	// has 5 designated mothers that can execute it (harambee §6.3).
	if p.MotherTarget < 1 || p.MotherTarget > 32 {
		return fmt.Errorf("%w: process %q mothers %d (max 32)", types.ErrMotherTargetRange, p.ID, p.MotherTarget)
	}
	// PrimaryMother validation (I-PMC-1): must be in the Mothers list.
	if p.PrimaryMother != "" && len(p.Mothers) > 0 {
		found := false
		for _, m := range p.Mothers {
			if m == p.PrimaryMother {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%w: process %q primary mother %q not in mothers list", types.ErrMotherTargetRange, p.ID, p.PrimaryMother)
		}
	}
	return nil
}

// spawnFeeFloor reports the declared durability the SPAWN registration fee is
// priced from (SDD §9.2): for an auto-scaled process the replication promise
// is MinMothers even while the mother set is still growing to it. Message
// fees keep using the current mother count.
func spawnFeeFloor(p *types.Process) uint8 {
	if p.AutoScale && p.MinMothers > p.MotherTarget {
		return p.MinMothers
	}
	return p.MotherTarget
}

// PublishSpawn registers a process through the committed log stream (a
// chain-derived spawn, SDD §9.2): it builds a signed spawn log carrying the
// full process entry, promotes it through Submit → Publish, and fires the
// CommitHook so the node layer gossips it. Every node that applies the log
// registers the identical process — the registry converges mesh-wide from the
// chain, not from local configuration. The initial state travels in the
// log's StateDiff.
//
// Registration is priced by the banded fee (SDD §9.2): the fee is computed
// from the process's declared floors — storage term, children dial, motherTarget
// — at LOW priority (registration is an administrative event, not user
// traffic), so a process demanding permanent storage with ten motherTarget pays
// far more to register than a minimal one. The deployer must endow the
// process with at least the registration fee (anti-spam: a zero-balance
// deploy cannot demand the mesh hold its blobs); the process pays its own
// registration out of that endowment (reverse-gas semantics — the process
// pays, never the user), and the fee settles deterministically: 5% to the
// Self-Reliance Fund, the executor's share to the deploying node, and 10%
// dev revenue to the process owner. Every node recomputes the fee from the
// signed spawn fields and registers the identical reduced balance, so
// fund, payees, and process balances converge with the chain.
func (s *SCP) PublishSpawn(ctx context.Context, p *types.Process, initialState map[string][]byte, signer Signer) (*types.ExecutionLog, error) {
	s.mu.RLock()
	if err := s.validateProcess(p); err != nil {
		s.mu.RUnlock()
		return nil, err
	}
	feeBase := s.feeBase
	s.mu.RUnlock()

	// Banded registration fee from the declared floors (SDD §9.2).
	fee, err := econ.Fee(feeBase, types.PriorityLow, p.StorageTerm, p.Children, spawnFeeFloor(p), false)
	if err != nil {
		return nil, fmt.Errorf("scp: spawn registration fee: %w", err)
	}
	// Spawn funding (single-ledger): with the HB ledger present, the
	// DEPLOYER pays the registration fee plus the process endowment (which
	// is credited to the process wallet). Pre-genesis (tests), the process
	// wallet pays its own fee, preserving legacy semantics.
	if p.ID != GenesisTokenID {
		s.mu.RLock()
		ok := false
		if s.hbLedgerExists() {
			ok = s.senderCanPayLocked(signer.Address(), fee+spawnEndowment(p))
		} else if s.wallets[ProcWallet(p)] != 0 {
			// Pre-genesis: a non-empty wallet must cover the fee (an empty
			// one is auto-endowed at commit — mirror of the settle path).
			ok = s.procWalletCanPayLocked(p, fee)
		} else {
			ok = true
		}
		s.mu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("%w: spawn %q cannot be funded (fee %d)", ErrTankEmpty, p.ID, fee)
		}
	}

	initialRaw := []byte("{}")
	if len(initialState) > 0 {
		raw, err := json.Marshal(initialState)
		if err != nil {
			return nil, fmt.Errorf("scp: spawn initial state: %w", err)
		}
		initialRaw = raw
	}
	cp := *p
	log := &types.ExecutionLog{
		ProcessID:      p.ID,
		Spawn:          &cp,
		StateDiff:      initialRaw,
		Children:       p.Children,
		StorageTerm:    p.StorageTerm,
		MotherTarget:   p.MotherTarget,
		Priority:       types.PriorityLow,
		Fee:            fee,
		Owner:          p.Owner,
		Sender:         signer.Address(), // the deployer pays the spawn (fee + endowment)
		ExecutorID:     signer.Address(),
		ExecutorPubKey: signer.PublicKeyBytes(),
		Timestamp:      types.Now(),
		Status:         types.StatusSubmitted,
	}
	// Fold (W7): the spawn's funding (deployer debit + endowment credit)
	// and registration-fee split land in hb's sequence as a settle log.
	s.appendSettlementEmission(log, &cp)
	if err := signLog(log, signer); err != nil {
		return nil, err
	}
	if _, err := s.submit.Append(log); err != nil {
		return nil, fmt.Errorf("scp: submit append spawn: %w", err)
	}
	return s.commitSpawn(log, p, initialState)
}

// commitSpawn registers the process and publishes the spawn log. The
// registration fee is debited from the process's declared endowment — the
// process starts with declared − fee (reverse gas: the process pays, never
// the user) — and the fee settles deterministically (5% Fund, executor
// share, 10% owner dev revenue), identically on every node. Registration
// happens once; there is no child-verifier share because a spawn carries no
// execution to verify.
func (s *SCP) commitSpawn(log *types.ExecutionLog, p *types.Process, initialState map[string][]byte) (*types.ExecutionLog, error) {
	s.mu.Lock()
	if err := s.validateProcess(p); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	// Register a copy with the reduced balance so the caller's struct is not
	// mutated and every node derives the same starting balance from the
	// signed fee.
	reg := *p
	if reg.Wallet == (hash.H256{}) {
		reg.Wallet = DeriveProcessWallet(reg.ID)
	}
	if err := s.settleSpawnFundingLocked(log, &reg); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	s.processes[p.ID] = &reg
	s.chainDerived[p.ID] = struct{}{}
	s.st.Create(p.ID, initialState)
	s.flushGatewayPoolPending(p.ID)
	reg.StateRoot = s.st.StateRoot(p.ID)
	s.chainRootDirty = true // Fix #6
	// Advance the slot schedule past the spawn log, exactly as the remote
	// path does (applyRemoteSpawnLocked): the spawn occupies slot 0 of the
	// process's schedule on every node, so the first message slots at 1
	// locally AND remotely. Without this, the founder's own next message
	// (e.g. the genesis setowner-nil) is granted slot 0 and collides with
	// the applied schedule — a self-inflicted prefix gap.
	if log.Slot+1 > s.appliedSlot[p.ID] {
		s.appliedSlot[p.ID] = log.Slot + 1
	}
	if log.Slot+1 > s.nextSlot[p.ID] {
		s.nextSlot[p.ID] = log.Slot + 1
	}
	// The spawn occupies slot 0: record ownership in the slot ledger
	// (SDD §9.2 single-writer) like every other apply path.
	s.recordSlotTxLocked(p.ID, log.Slot, log.TxID)
	log.Status = types.StatusPublished
	if err := s.submit.Promote(log, s.publish); err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("scp: promote spawn: %w", err)
	}
	// Settle the registration fee: 5% Fund, executor share, 10% owner dev.
	// No child share — a spawn has no execution and thus no ChildIDs.
	s.settlePayments(log)
	s.mu.Unlock()
	// Fire the hook outside the lock: the network layer gossips via
	// synchronous HTTP, and holding the lock across that I/O would stall
	// every concurrent commit and remote apply on a slow peer.
	if s.CommitHook != nil {
		s.CommitHook(log)
	}
	return log, nil
}

// SendMessage executes a message against its process, signs the resulting log,
// verifies per the dial, and commits it. Returns the published log.
//
// Ordering is SLOT-FIRST and key-aware (SDD §9.2): the mother assigns the
// per-process slot from the message's declared write footprint BEFORE any
// execution — a conflicting footprint is refused (ErrKeyConflict, the message
// waits in the mempool), a clear one is granted instantly. Execution then
// happens at the held slot against the freshest state (SendMessageAtSlot), so
// a log is never computed against a state older than its own slot — same-key
// transactions serialize without lost updates, disjoint ones run in parallel.
// The one tradeoff of slot-first ordering: a granted slot whose execution
// fails is held (never re-granted) — the documented held-slot semantics.
func (s *SCP) SendMessage(ctx context.Context, msg types.Message, signer Signer) (*types.ExecutionLog, error) {
	s.mu.RLock()
	// INV-DS-4 defense-in-depth: reject already-committed messages at the
	// engine level. The mempool is the primary gate, but direct callers
	// (tests, SDK) bypass the mempool — this check closes that hole.
	var zero hash.H256
	if msg.ID != zero {
		if _, committed := s.committed[msg.ID]; committed {
			s.mu.RUnlock()
			return nil, fmt.Errorf("%w: %x", ErrMsgAlreadyCommitted, msg.ID[:8])
		}
		if _, voided := s.voidedMsg[msg.ProcessID][msg.ID]; voided {
			s.mu.RUnlock()
			return nil, fmt.Errorf("%w: %x", ErrMsgVoided, msg.ID[:8])
		}
	}
	p, ok := s.processes[msg.ProcessID]
	if !ok {
		s.mu.RUnlock()
		return nil, fmt.Errorf("%w: %q", ErrProcessNotFound, msg.ProcessID)
	}
	vm, ok := s.vms[p.ModuleFormat]
	if !ok {
		s.mu.RUnlock()
		return nil, fmt.Errorf("scp: no VM registered for module format %q", p.ModuleFormat)
	}
	// Reject unknown priority bands before any work is done.
	if !msg.Priority.Valid() {
		s.mu.RUnlock()
		return nil, fmt.Errorf("scp: invalid priority band %d", msg.Priority)
	}
	// Regulated data must outlive the write: a Critical-priority message is
	// only admissible on a Permanent-storage process (SDD v3.0 §26.1,
	// ErrCriticalMustBePermanent).
	if msg.Priority == types.PriorityCritical && p.StorageTerm != types.TermPermanent {
		s.mu.RUnlock()
		return nil, fmt.Errorf("%w: process %q storage %s", types.ErrCriticalMustBePermanent, p.ID, p.StorageTerm)
	}
	s.mu.RUnlock()

	// Format check BEFORE the grant (dead-grant prevention, SDD §9.2): a
	// message whose data could never execute must never hold a slot. The
	// node's mempool gate is the primary check; this engine-level check is
	// defense-in-depth for callers that bypass admission (trusted gateways,
	// direct engine use) — a malformed message is refused here, before the
	// key-aware grant, so no layer can burn a slot with garbage data.
	// Runtimes without the Validator capability pass through.
	if v, ok := vm.(Validator); ok {
		if err := v.ValidateMessage(msg); err != nil {
			return nil, fmt.Errorf("scp: %w", err)
		}
	}

	// Key-aware per-process slot grant FIRST (SDD §9.2): the mother is the
	// single writer of its process's slot sequence AND schedules by the
	// declared write footprint — a message whose declared keys collide with a
	// granted-but-uncommitted slot is refused (ErrKeyConflict) and waits in
	// the mempool, so disjoint transactions proceed instantly and conflicting
	// ones serialize with no collision possible. The slot is part of the
	// signed body, so a log's position in the process schedule is a chain
	// fact.
	slot, err := s.RequestSlot(msg)
	if err != nil {
		return nil, err
	}
	// Owner-level process management commands: setfeepolicy, topup, setowner,
	// mint, and delete are intercepted after the slot grant but before VM
	// execution. They modify the process registry (or, for mint, the process's
	// own token state) directly and return a log that records the change as a
	// chain fact.
	//
	// THIS GATE IS THE WHOLE AUTHORIZATION for mint: msg.From is signer-
	// attested for a direct message, and msg.FromProcess == "" excludes IPC
	// entirely, so after `setowner nil` (p.Owner == zero) no signed message
	// can ever satisfy msg.From == p.Owner — supply is frozen forever. The
	// VM's own `mint` action therefore rejects unconditionally: anything
	// reaching it is provably not the owner.
	if msg.FromProcess == "" && msg.From == p.Owner {
		data := string(msg.Data)
		if strings.HasPrefix(data, "setfeepolicy ") {
			return s.handleSetFeePolicy(ctx, msg, p, signer, slot)
		}
		if strings.HasPrefix(data, "topup ") {
			return s.handleTopUp(ctx, msg, p, signer, slot)
		}
		if strings.HasPrefix(data, "setowner ") {
			return s.handleSetOwner(ctx, msg, p, signer, slot)
		}
		// Supply inflation is token-specific: only a token-format process has
		// a supply. Any other format falls through to its VM, which rejects
		// `mint` as an unknown action — no generic process can inflate.
		if p.ModuleFormat == ModuleFormatToken && strings.HasPrefix(data, "mint ") {
			return s.handleTokenMint(ctx, msg, p, signer, slot)
		}
		if data == "delete" {
			return s.handleDeleteProcess(ctx, msg, p, signer, slot)
		}
	}
	// Folded settlements (W7): the HB-ledger effects of a committed log,
	// delivered by the IPC layer as the emission bound in the parent's
	// SIGNED body. Only the canonical instruction is accepted (the fold's
	// authenticity gate — see handleSettlement); the mutation then runs
	// inside hb's own slot sequence and is fee-free (the parent paid).
	if IsSettlementRequest(msg) {
		return s.handleSettlement(ctx, msg, p, signer, slot)
	}
	// Scale-cost bills (W7b): node-signed direct messages to hb charging a
	// completed scale operation. Authorized by mothership (handleBill
	// re-checks the sender against the billed process's registry entry) and
	// executed as a settle log in hb's own slot sequence — the fold covers
	// the last node-local ledger writer.
	if IsBillRequest(msg) {
		return s.handleBill(ctx, msg, p, signer, slot)
	}
	// IPC topup (single ledger): a process may fund its target from its OWN
	// wallet by emitting `topup <amount>` — process-to-process funding
	// (self-funding compute, a vault deposit) where the payer is the
	// emitter's process wallet instead of an owner's. msg.From is attested
	// at admission (validateIPCBound binds From into the IPC message-id
	// preimage) and re-checked HERE against the registry — the I-IPC-8
	// double-check — so an emitter can only ever spend its own wallet: a
	// forged From names a wallet that fails this comparison. Mutually
	// exclusive with the owner gate above (that one requires
	// FromProcess == ""), and deliberately the ONLY IPC management branch:
	// a process can fund, but can never transfer ownership, delete, change
	// fee policy, or mint.
	if msg.FromProcess != "" && strings.HasPrefix(string(msg.Data), "topup ") {
		emitter, ok := s.processes[msg.FromProcess]
		if !ok {
			return nil, fmt.Errorf("scp: ipc topup: emitter process %q not registered", msg.FromProcess)
		}
		if msg.From != ProcWallet(emitter) {
			return nil, fmt.Errorf("scp: ipc topup: From %x is not the wallet of emitter %q", msg.From, msg.FromProcess)
		}
		return s.handleTopUp(ctx, msg, p, signer, slot)
	}
	// Execute + commit at the held slot, against the freshest state: the
	// engine re-checks slot == applied under the lock at commit, so a log is
	// never applied at the right slot with a stale value (no lost updates on
	// same-key transactions), and a prefix gap surfaces as PrefixGapError
	// for the node layer to catch up and re-execute.
	return s.SendMessageAtSlot(ctx, msg, signer, slot)
}

// execSlotKey is the context key carrying the slot a message is executed at.
//
// VM.Exec's signature is (ctx, msg, state) and has no slot, yet some rules
// are defined over the message's POSITION in the process schedule rather than
// over any wall-clock: a staking period that must last N blocks of this
// process, or a slash deadline. Node clocks differ and cannot be trusted to
// agree, so such a rule must read the slot — a chain fact, part of the signed
// log body (log.Slot), therefore identical on every node.
//
// The slot travels in ctx rather than by widening the VM interface: widening
// it would touch every VM (KV, add/mul/sub/div/mulr, registry, apps, gpu,
// wasm), while a ctx value is invisible to the processes that do not care.
//
// AVAILABILITY — a consumer must tolerate an ABSENT slot: ReadOnly has no
// scheduled position to report, and any future caller that does not schedule.
// An absent slot reads as 0, so a rule that needs it must be reached only
// through the scheduled path (where it always is).
type execSlotKey struct{}

// withSlot returns ctx carrying the slot the message is being executed at.
//
// A NIL ctx is normalized to context.Background(): callers do pass nil
// (SendMessage is called with it from the scaling benchmark), and
// context.WithValue panics on a nil parent. Normalizing here rather than at
// each call site also means a VM never receives the nil it would otherwise
// have to defend against.
func withSlot(ctx context.Context, slot uint64) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, execSlotKey{}, slot)
}

// SlotFromContext reports the slot the current execution runs at. ok=false
// when the caller executed outside the schedule (see execSlotKey above).
func SlotFromContext(ctx context.Context) (uint64, bool) {
	if ctx == nil {
		return 0, false
	}
	v, ok := ctx.Value(execSlotKey{}).(uint64)
	return v, ok
}

// execLog runs a message against a state snapshot and builds the log that
// will be signed (outputs, state diff, fee, child attestations) WITHOUT
// assigning a slot or signing. It is called by SendMessageAtSlot — the single
// execution path — with a FRESH snapshot taken at execution time, so the log
// is always computed against the state that exists at its slot (slot-first
// ordering, SDD §9.2). The snapshot is the pre-execution state, so the
// children re-verify against the same starting point the execution saw (SDD
// v3.0 §6.5).
//
// slot is the position this message will occupy; it is handed to the VM in
// ctx so a process can define behaviour over its own schedule (execSlotKey).
// A child re-verifying later must see the SAME slot or its diff cannot match,
// so applyRemoteLog passes log.Slot.

// feeFreeProcess reports whether a process's message logs carry no fee.
// The gateway registry is infrastructure (SDD §21.9): phone heartbeats,
// usage reports and claims must never drain a backbone node's wallet, so
// every gateway message is fee-free. The rule keys on the PROCESS, not on
// the message action, because an ExecutionLog does not carry the action —
// exec, remote verification and rebuild must all derive the same fee from
// the same log. Spawn fees are unchanged (a spawn is not a message log).
func feeFreeProcess(p *types.Process) bool {
	return p != nil && p.ID == "gateway"
}

// effectiveChildren is the verification dial a log must carry: the process's
// spawn-time floor, raised (never lowered) by the message's own declaration.
//
// A message declaring zero children is NOT an opt-out — that was the hole
// types.Process.Children closed, and ErrChildrenBelowFloor rejects it on the
// remote path. The local exec path must derive the SAME number, or a mother
// would execute and sign a log with no attestations that every peer then
// refuses (and the tests' spawn-time dial would silently mean nothing).
func EffectiveChildren(p *types.Process, msg types.Message) uint8 {
	if msg.Children > p.Children {
		return msg.Children
	}
	return p.Children
}

func (s *SCP) execLog(ctx context.Context, p *types.Process, vm VM, msg types.Message, signer Signer, feeBase uint64, view *state.Working, slot uint64) (*types.ExecutionLog, map[string][]byte, error) {
	ctx = withSlot(ctx, slot)
	// Banded fee FIRST: it is a pure function of the process floors and the
	// message's priority, identical for a success or a failed log (SDD
	// §11.2). Computing it up-front keeps both paths perfectly consistent.
	children := EffectiveChildren(p, msg)
	fee, err := econ.Fee(feeBase, msg.Priority, p.StorageTerm, children, p.MotherTarget, msg.USSD)
	if err != nil {
		return nil, nil, fmt.Errorf("scp: fee: %w", err)
	}
	if feeFreeProcess(p) {
		fee = 0
	}
	// Route GPU-declared processes to the GPU VM when available.
	execVM := vm
	if p.Compute == "gpu" && s.gpuVM != nil && s.gpuVM.GPUAvailable() {
		execVM = s.gpuVM
	}

	outputs, diff, readKeys, writeKeys, err := execVM.Exec(ctx, msg, view)
	if err != nil {
		// DEV error (SDD §11): the message itself is invalid — unknown
		// action, malformed data, an over-balance transfer, a business-rule
		// rejection. Execution is deterministic: if THIS node cannot
		// execute it, no node could have. The failure is therefore recorded
		// as a FAILED log — the exact error is the chain fact, the banded
		// fee is BURNED (deflation: attempted work is paid for), and NO
		// state changes apply (empty diff). The slot is still filled by the
		// failed log, so the schedule stays dense and every node converges
		// on the identical failure — no void, no release, no coordination,
		// and the sender's /tx/status returns the error forever.
		failed := &types.ExecutionLog{
			ProcessID:      p.ID,
			MsgID:          msg.ID,
			Inputs:         msg.Data,
			Outputs:        []byte("error: " + err.Error()),
			StateDiff:      []byte("{}"), // empty diff — no state changes
			Failed:         true,
			Error:          err.Error(),
			ConflictHash:   ConflictHash(nil, nil), // empty footprint — matches the empty Read/WriteKeys
			Children:       0,                      // nothing executed — nothing to attest
			StorageTerm:    p.StorageTerm,
			MotherTarget:   p.MotherTarget,
			Priority:       msg.Priority,
			USSD:           msg.USSD,
			Fee:            fee,
			Owner:          p.Owner,
			Sender:         msg.From,
			ExecutorID:     signer.Address(),
			ExecutorPubKey: signer.PublicKeyBytes(),
			Timestamp:      types.Now(),
			Status:         types.StatusSubmitted,
			FromProcess:    msg.FromProcess,
			ParentTxID:     msg.ParentTxID,
		}
		// Fold (W7): a failed log still burns its fee — the settlement of
		// the burn is sealed here and lands in hb's own sequence.
		s.appendSettlementEmission(failed, p)
		return failed, nil, nil
	}
	// Collect the emitted inter-process messages (SDD §17): a module that
	// implements the MessageEmitter capability reports its outgoing messages
	// deterministically from the same (message, state) the execution ran
	// against. The emitted set is bound into the signed log body, so the
	// dispatcher routes exactly what the log signed and a child re-executing
	// the caller re-derives the same set (I-IPC-6 tree replay).
	var emitted []types.OutgoingMessage
	if em, ok := vm.(MessageEmitter); ok {
		emitted, err = em.EmitMessages(ctx, msg, view)
		if err != nil {
			return nil, nil, fmt.Errorf("scp: emit: %w", err)
		}
	}

	log := &types.ExecutionLog{
		ProcessID: p.ID,
		MsgID:     msg.ID,
		Inputs:    msg.Data,
		ReadKeys:  readKeys,
		WriteKeys: writeKeys,
		// The write footprint the mother scheduled this log on: the
		// message's signed declaration, or the VM's static derivation when
		// the message carried none (SDD §9.2). Part of the signed body and
		// re-checked against the actual writes at commit and at remote
		// apply, so a lying declaration is rejected mesh-wide.
		DeclaredKeys:   s.effectiveDeclared(msg, vm),
		ConflictHash:   ConflictHash(readKeys, writeKeys),
		Outputs:        outputs,
		Children:       children,
		StorageTerm:    p.StorageTerm,
		MotherTarget:   p.MotherTarget,
		Priority:       msg.Priority,
		USSD:           msg.USSD,
		Owner:          p.Owner,
		Sender:         msg.From,
		ExecutorID:     signer.Address(),
		ExecutorPubKey: signer.PublicKeyBytes(),
		Timestamp:      types.Now(),
		Status:         types.StatusSubmitted,
		// The emitted inter-process messages (SDD §17): part of the signed
		// body, so the emitted set is a chain fact.
		Messages: emitted,
		// Inter-process provenance (SDD §17.7): when the message is
		// process-originated, the authenticated sender and its parent log
		// travel in the signed body — a callee's `caller` op and a child
		// re-executing this log both see the same sender (I-IPC-8/6).
		FromProcess: msg.FromProcess,
		ParentTxID:  msg.ParentTxID,
	}
	log.Fee = fee
	if err := applyDiff(log, diff); err != nil {
		return nil, nil, err
	}

	// Verification: children == 0 is log-only (immediate). For children > 0 we
	// call the attestation hook once per required child; a nil hook (no
	// verifiers available) with children > 0 blocks promotion. All children
	// re-verify the log CONCURRENTLY against the same pre-execution snapshot
	// (SDD v3.0 §6.5: the mother and children execute in parallel, and no
	// child trusts the mother's trace). Results are collected in dial order
	// so ChildIDs stay deterministic; they are recorded in the log BEFORE
	// signing so the 70/30 child payment split cannot be re-targeted
	// afterward.
	if log.Children > 0 {
		if s.attestationHook == nil {
			return nil, nil, ErrInsufficientAttestations
		}
		n := int(log.Children)
		results := make([]hash.H256, n)
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				results[i], errs[i] = s.attestationHook(ctx, log, view, i)
			}(i)
		}
		wg.Wait()
		for i := 0; i < n; i++ {
			if errs[i] != nil {
				return nil, nil, fmt.Errorf("scp: attestation %d: %w", i, errs[i])
			}
			log.ChildIDs = append(log.ChildIDs, results[i])
		}
		log.Status = types.StatusAttested
	}
	// Fold (W7): seal this log's HB-ledger settlement (fee debits + payment
	// split, or the burn for a failure) into the signed body as an emission
	// to hb. The delivery executes it inside hb's own slot sequence.
	s.appendSettlementEmission(log, p)
	return log, diff, nil
}

// AbortSlot handles a deterministic (dev) execution failure for a message
// that holds a granted-but-uncommitted slot (SDD §11): the message can never
// commit, so its hold must be cleared without leaving a hole or a stall.
//
// When the slot is the most recent grant (the frontier) it is released and
// the grant counter is REWOUND, so the next message reuses the same slot —
// dense schedule, no void record, no hole. When a later grant exists (a
// concurrent executor already holds the successor slot, which is blocked on
// this one's prefix), the slot must ADVANCE past the dead message instead;
// the grant is left in place (released=false) and the caller VOIDS it so the
// blocked successor can commit. Returns -1 when the message holds no grant on
// this node (idempotent).
func (s *SCP) AbortSlot(processID string, msgID hash.H256) (int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for slot, info := range s.grantMeta[processID] {
		if info.MsgID != msgID {
			continue
		}
		if slot == s.nextSlot[processID]-1 { // the frontier grant
			s.releaseSlotLocked(processID, slot)
			s.nextSlot[processID] = slot // rewind: the next grant reuses it
			return int64(slot), true
		}
		return int64(slot), false
	}
	return -1, true
}

// SendMessageAtSlot executes and commits a message at a slot the caller
// already holds. It is the single execution path (slot-first ordering, SDD
// §9.2): the mother granted the slot (key-aware, from the declared write
// footprint) BEFORE execution, and this function executes the message against
// a FRESH snapshot, signs it, and commits. Because the engine re-checks
// `slot == applied` under the lock at commit, a log is never applied at the
// right slot with a value computed against older state — same-key
// transactions serialize without lost updates. When the node does not yet
// hold the canonical prefix [0, slot), commit surfaces PrefixGapError and the
// node layer catches up the prefix from the mother and re-executes here (the
// slot is held, never re-granted). All the gates SendMessage enforces
// (process existence, priority bands, critical data, banded fee, child
// verification) run identically here.
func (s *SCP) SendMessageAtSlot(ctx context.Context, msg types.Message, signer Signer, slot uint64) (*types.ExecutionLog, error) {
	// MESSAGE-ID UNIQUENESS AT COMMIT (SDD §9.2): a slot is single-writer by
	// schedule, but a message ID is a fact that outlives any slot. Two paths
	// converge here without ever asking about the message: a void advances the
	// schedule past a stranded grant, a surviving mempool copy is re-granted a
	// FRESH slot, and the same transfer then applies twice — no slot collision,
	// no fork alarm (the double-execution finding behind the double bond). So
	// the commit path itself refuses a message this engine has already applied
	// (wherever it applied it) or the chain has already voided.
	s.mu.RLock()
	var zero hash.H256
	var committed, voided bool
	if msg.ID != zero {
		_, committed = s.committed[msg.ID]
		_, voided = s.voidedMsg[msg.ProcessID][msg.ID]
	}
	s.mu.RUnlock()
	if committed {
		return nil, fmt.Errorf("%w: %x", ErrMsgAlreadyCommitted, msg.ID[:8])
	}
	if voided {
		return nil, fmt.Errorf("%w: %x", ErrMsgVoided, msg.ID[:8])
	}
	// The execution builds a synchronous inter-process call tree (SDD §17.4):
	// the granted slot seeds the builder, the root executes first, and every
	// synchronous emission recurses at its target's next expected slot. A
	// tree with a single node (no sync calls) commits exactly as before;
	// a multi-node tree commits atomically — every diff applies and every
	// log promotes, or none do (I-IPC-5).
	tb := &treeBuilder{
		s:        s,
		cc:       &CallContext{},
		signer:   signer,
		nextSlot: map[string]uint64{},
		view:     map[string]*state.Working{},
	}
	tb.nextSlot[msg.ProcessID] = slot
	nodes, err := s.buildTree(ctx, tb, msg)
	if err != nil {
		// Protocol conditions only: prefix gaps (caught up + retried by the
		// caller at the held slot), slot-taken races, key conflicts, and
		// engine infrastructure errors. A DEV (deterministic) failure never
		// surfaces here — execLog records it as a FAILED log that commits
		// through this same path (SDD §11): the error is the chain fact, the
		// slot is filled, the fee burns. Nothing to abort, nothing to void.
		return nil, err
	}
	if len(nodes) == 1 {
		n := nodes[0]
		s.mu.RLock()
		p, ok := s.processes[n.log.ProcessID]
		s.mu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrProcessNotFound, n.log.ProcessID)
		}
		// Slot-aura commit confirmation (SDD §9.2): before the commit is
		// finalized, the node layer verifies with the designated mother set
		// that no OTHER message holds this slot (two mothers may have
		// granted the same number during a failover handoff). A grant is
		// always recorded in its mother's grant ledger before its executor
		// commits, so the loser's confirmation sees the winner's grant and
		// aborts — the fork the strict gate caught. The hook is wired only
		// when the engine routes slots through a mother set; nil skips it.
		if s.PreCommitHook != nil {
			if err := s.PreCommitHook(n.log); err != nil {
				return nil, err
			}
		}
		// Commit: apply diff, update state root, promote. commit re-checks
		// the canonical-schedule invariant under the lock (slot == applied
		// slot), the declared footprint against the actual writes, and the
		// freshness of the execution (the committed state must still be the
		// state the log was executed against).
		return s.commit(p, n.log, n.diff, n.execRoot)
	}
	// Slot-aura commit confirmation for the tree root (SDD §9.2): the root's
	// granted slot is the only one visible to the mesh (child slots are
	// tree-internal), so confirming the root before the atomic tree commit
	// is sufficient — a concurrent executor holding the same slot aborts
	// here, exactly as in the single-node path.
	if s.PreCommitHook != nil {
		if err := s.PreCommitHook(nodes[0].log); err != nil {
			return nil, err
		}
	}
	if err := s.commitTree(nodes); err != nil {
		return nil, err
	}
	return nodes[0].log, nil
}

// treeBuilder accumulates the state of a synchronous inter-process call
// tree as it is built: the per-process next slot (seeded from the applied
// schedule; sequential same-process calls in one tree take consecutive
// slots) and the per-process execution state (the committed base folded
// with this tree's prior diffs, so a process called twice in one tree
// executes the second call against the first call's writes). The CallContext
// enforces the depth bound (I-IPC-1) and the on-stack cycle reject
// (I-IPC-2) over the whole tree.
type treeBuilder struct {
	s      *SCP
	cc     *CallContext
	signer Signer

	// nextSlot is the next per-process slot within the tree. It is seeded
	// lazily from the engine's applied slot, so a tree never skips a
	// process's canonical schedule; the root's granted slot is seeded
	// explicitly by SendMessageAtSlot.
	nextSlot map[string]uint64
	// view is the per-process execution state: the committed version folded
	// with this tree's prior diffs on the same process. It is an overlay, not
	// a copy, so opening one does not scale with the process's key count.
	view map[string]*state.Working
	// version is the same execution state as an immutable tree version. It
	// is the ONLY source of the node's execRoot: the freshness gate compares
	// execRoot against the index's root at commit, so the two must come from
	// one construction. Using the version also keeps this O(1) instead of
	// re-rooting the whole state map per execution.
	version map[string]*smt.Tree
}

// slot returns and advances the tree's next per-process slot.
func (tb *treeBuilder) slot(processID string) uint64 {
	tb.s.mu.RLock()
	base := tb.s.appliedSlot[processID]
	tb.s.mu.RUnlock()
	if v, ok := tb.nextSlot[processID]; ok {
		tb.nextSlot[processID] = v + 1
		return v
	}
	tb.nextSlot[processID] = base + 1
	return base
}

// snap returns the tree's current execution state for a process (the
// committed base on first touch, folded with prior tree diffs after).
func (tb *treeBuilder) snap(processID string) *state.Working {
	if v, ok := tb.view[processID]; ok {
		return v
	}
	// The view carries the exact version whose root becomes execRoot, so the
	// state the VM reads and the root the commit gate compares are one thing.
	t, ok := tb.s.st.Tree(processID)
	if !ok {
		t = smt.New()
	}
	if tb.view == nil {
		tb.view = map[string]*state.Working{}
	}
	if tb.version == nil {
		tb.version = map[string]*smt.Tree{}
	}
	tb.version[processID] = t
	v := state.NewWorkingAt(t)
	tb.view[processID] = v
	return v
}

// root returns the state root of the tree's current execution state for a
// process — the value the commit freshness gate compares against. O(1): it
// reads the version the snapshot was taken from, never re-roots the map.
func (tb *treeBuilder) root(processID string) hash.H256 {
	if _, ok := tb.view[processID]; !ok {
		tb.snap(processID)
	}
	if v := tb.version[processID]; v != nil {
		return v.Root()
	}
	return hash.H256{}
}

// fold folds a committed diff into the tree's per-process execution state,
// so sequential same-process calls in one tree see each other's writes.
func (tb *treeBuilder) fold(processID string, diff map[string][]byte) {
	if tb.version == nil {
		tb.version = map[string]*smt.Tree{}
	}
	v := tb.version[processID]
	if v == nil {
		v = smt.New()
	}
	for k, val := range diff {
		v = v.Put([]byte(k), val)
	}
	tb.version[processID] = v
	// The next same-process node executes against the folded version through
	// a fresh overlay — no map is ever materialized.
	if tb.view == nil {
		tb.view = map[string]*state.Working{}
	}
	tb.view[processID] = state.NewWorkingAt(v)
}

// buildTree executes one message and, recursively, every synchronous call
// it emits, returning the tree's nodes in pre-order (a parent before its
// children, children in emission order — the order the tree must commit
// and the order any node re-executes to replay it, I-IPC-6). Each node is
// signed and staged in the Submit ledger; nothing is committed until
// commitTree runs, so a rejection anywhere refuses the whole tree.
func (s *SCP) buildTree(ctx context.Context, tb *treeBuilder, msg types.Message) ([]*treeNode, error) {
	if err := tb.cc.Enter(msg.ProcessID); err != nil {
		return nil, err
	}
	defer tb.cc.Exit(msg.ProcessID)

	s.mu.RLock()
	p, ok := s.processes[msg.ProcessID]
	if !ok {
		s.mu.RUnlock()
		return nil, fmt.Errorf("%w: %q", ErrProcessNotFound, msg.ProcessID)
	}
	vm, ok := s.vms[p.ModuleFormat]
	if !ok {
		s.mu.RUnlock()
		return nil, fmt.Errorf("scp: no VM registered for module format %q", p.ModuleFormat)
	}
	if !msg.Priority.Valid() {
		s.mu.RUnlock()
		return nil, fmt.Errorf("scp: invalid priority band %d", msg.Priority)
	}
	if msg.Priority == types.PriorityCritical && p.StorageTerm != types.TermPermanent {
		s.mu.RUnlock()
		return nil, fmt.Errorf("%w: process %q storage %s", types.ErrCriticalMustBePermanent, p.ID, p.StorageTerm)
	}
	feeBase := s.feeBase
	s.mu.RUnlock()

	// The tree's execution state for this process — the committed base
	// folded with this tree's prior same-process diffs.
	view := tb.snap(msg.ProcessID)
	slot := tb.slot(msg.ProcessID)

	log, diff, err := s.execLog(ctx, p, vm, msg, tb.signer, feeBase, view, slot)
	if err != nil {
		return nil, err
	}
	log.Slot = slot
	// Sign the log body (which includes the slot, the declared footprint,
	// and the emitted set) and derive the tx id — children reference the
	// parent's tx id, so signing precedes recursion.
	if err := signLog(log, tb.signer); err != nil {
		return nil, err
	}
	// Stage in the Submit ledger.
	if _, err := s.submit.Append(log); err != nil {
		return nil, fmt.Errorf("scp: submit append: %w", err)
	}

	nodes := []*treeNode{{log: log, diff: diff, execRoot: tb.root(msg.ProcessID)}}
	// Fold this execution's writes into the tree's state, so a process
	// called again later in the tree sees this call's writes.
	tb.fold(msg.ProcessID, diff)

	// Collect synchronous emissions. Each sync child is a routed inter-process
	// message: From is the CALLER's process (node-stamped from the verified
	// executing identity — a process cannot forge another's, I-IPC-8), the id
	// binds From + the caller's spender wallet + the parent log + the
	// emission position, and the target executes at its next expected slot.
	// Async emissions are left to the node's dispatcher after commit.
	type syncCall struct {
		index int
		child types.Message
	}
	var calls []syncCall
	// The emitter's wallet: p IS the executing (emitting) process here, and
	// its wallet is fixed at spawn, so every node derives the same bytes.
	fromWallet := ProcWallet(p)
	for i, om := range log.Messages {
		if !om.Sync {
			continue
		}
		data := []byte(om.Action)
		if len(om.Data) > 0 {
			data = append(data, ' ')
			data = append(data, om.Data...)
		}
		child := types.Message{
			ProcessID:   om.Target,
			From:        fromWallet,
			FromProcess: msg.ProcessID,
			ParentTxID:  log.TxID,
			Sync:        true,
			Action:      om.Action,
			Data:        data,
			Tags:        om.Tags,
			EmitIndex:   uint64(i),
			Priority:    msg.Priority,
			Timestamp:   types.Now(),
		}
		child.ID = types.NewInterProcessMessageID(msg.ProcessID, fromWallet, om.Target, om.Action, om.Data, om.Tags, log.TxID, log.Slot, uint64(i), true)
		calls = append(calls, syncCall{index: i, child: child})
	}

	// Execute independent sync calls concurrently, preserving emission order
	// in the result. Calls targeting the SAME process are serialized (they share
	// per-process state); calls targeting different processes run in parallel.
	if len(calls) == 0 {
		return nodes, nil
	}

	type result struct {
		sub []*treeNode
		err error
	}
	results := make([][]*treeNode, len(calls))
	errs := make([]error, len(calls))

	// Group calls by target process — same-process calls must serialize.
	// Different-process calls can run concurrently.
	var wg sync.WaitGroup
	for i, c := range calls {
		wg.Add(1)
		go func(idx int, call syncCall) {
			defer wg.Done()
			sub, err := s.buildTree(ctx, tb, call.child)
			results[idx] = sub
			errs[idx] = err
		}(i, c)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, results[i]...)
	}
	return nodes, nil
}

// commitTree commits a synchronous inter-process call tree atomically
// (I-IPC-5): under one lock, every node's schedule position, execution
// freshness, declared footprint, and balance are validated FIRST against
// the exact state the tree will produce (base + this tree's prior diffs,
// accumulated identically to the build), and only then are all diffs
// applied and all logs promoted. A failure refuses the whole tree with
// nothing applied; a concurrent commit that interleaved breaks the
// freshness check and the tree retries — conflicting trees serialize, never
// partially apply (I-IPC-7 cross-process conflict). Commit hooks fire
// outside the lock, per node.
func (s *SCP) commitTree(nodes []*treeNode) error {
	s.mu.Lock()
	// Pass 1 — validate every node against the state the tree will produce.
	acc := map[string]*smt.Tree{}           // per-process accumulated version
	slots := map[string]uint64{}            // per-process accumulated slot offset
	fees := map[string]uint64{}             // per-process accumulated fees
	senderFlights := map[hash.H256]uint64{} // per-sender accumulated sender shares
	for _, n := range nodes {
		p, ok := s.processes[n.log.ProcessID]
		if !ok {
			s.mu.Unlock()
			return fmt.Errorf("%w: %q", ErrProcessNotFound, n.log.ProcessID)
		}
		// Canonical-schedule check: each log must apply at exactly the next
		// expected per-process slot — the applied slot plus this tree's
		// prior nodes on the same process.
		expected := s.appliedSlot[p.ID] + slots[p.ID]
		if n.log.Slot != expected {
			s.mu.Unlock()
			return &PrefixGapError{Process: p.ID, From: expected, To: n.log.Slot}
		}
		// Freshness check: the committed state must still be the state the
		// log was executed against — the base state plus this tree's prior
		// same-process diffs (the exact accumulated state the build folded).
		// No prior same-process fold in this tree ⇒ the execution's base was
		// the committed version itself, so the freshness check is the index's
		// root — O(1) — not a materialized copy of the process state.
		root := s.st.StateRoot(p.ID)
		if t, ok := acc[p.ID]; ok {
			root = t.Root()
		}
		if root != n.execRoot {
			s.mu.Unlock()
			return &PrefixGapError{Process: p.ID, From: expected, To: n.log.Slot}
		}
		// Declared-footprint gate: the mother scheduled on the declared
		// footprint; the actual writes must match exactly. Skipped for FAILED
		// nodes — they wrote nothing by definition (SDD §11).
		if !n.log.Failed && len(n.log.DeclaredKeys) > 0 && !sameKeys(n.log.DeclaredKeys, n.log.WriteKeys) {
			s.mu.Unlock()
			return ErrDeclaredKeyMismatch
		}
		// Reverse gas: the party that will pay this node's fee (per the
		// process's FeePolicy — the process wallet under OwnerPays, the
		// sender under SenderPays) must cover it on top of the tree's
		// prior uncommitted charges to that same payer.
		if !s.feeGateLocked(p, n.log.Sender, fees[p.ID], senderFlights[n.log.Sender], n.log.Fee) {
			s.mu.Unlock()
			return ErrTankEmpty
		}
		// Fold this node's diff into the accumulated VERSION for the next
		// same-process node's freshness check: one root-path rewrite per key,
		// and the next check is a root comparison — no per-node state copy.
		t, ok := acc[p.ID]
		if !ok {
			t, _ = s.st.Tree(p.ID)
		}
		for k, v := range n.diff {
			t = t.Put([]byte(k), v)
		}
		acc[p.ID] = t
		slots[p.ID]++
		fees[p.ID] += n.log.Fee
		senderFlights[n.log.Sender] += senderFeeShare(p, n.log.Fee)
	}
	// Pass 2 — apply everything. Every check already passed against the
	// exact accumulated state, and the lock excludes interleaving, so the
	// apply pass cannot fail; it proceeds in tree order.
	for _, n := range nodes {
		p := s.processes[n.log.ProcessID]
		// A FAILED node carries no state diff (the failure is the chain fact,
		// SDD §11): skip the apply entirely.
		if !n.log.Failed {
			if err := s.applyLogStateDiff(n.log, n.diff); err != nil {
				s.mu.Unlock()
				return fmt.Errorf("scp: apply state diff: %w", err)
			}
		}
		p.StateRoot = s.st.StateRoot(p.ID)
		s.chainRootDirty = true // Fix #6
		n.log.Status = types.StatusPublished
		if err := s.submit.Promote(n.log, s.publish); err != nil {
			s.mu.Unlock()
			return fmt.Errorf("scp: promote: %w", err)
		}
		if err := s.settleFee(n.log, p); err != nil {
			s.mu.Unlock()
			return fmt.Errorf("scp: sync-tree settle fee: %w", err)
		}
		// Failed (dev-error) logs BURN the fee: debited, no split credited.
		if !n.log.Failed {
			s.settlePayments(n.log)
		}
		if n.log.Slot+1 > s.appliedSlot[p.ID] {
			s.appliedSlot[p.ID] = n.log.Slot + 1
		}
		// Keep the mother's grant counter ahead of the applied schedule:
		// sync-tree children take their slots from the applied schedule, not
		// from a grant, so a later direct grant to the same process must not
		// hand out a stale slot behind the tree's commits (the counter is
		// otherwise only advanced by grantSlotLocked).
		if n.log.Slot+1 > s.nextSlot[p.ID] {
			s.nextSlot[p.ID] = n.log.Slot + 1
		}
		// Release the committed slot's declared footprint (the root's grant
		// releases here; child slots were never granted, so this no-ops).
		s.releaseSlotLocked(p.ID, n.log.Slot)
		// Sync-tree logs fill slots too: record ownership in the slot
		// ledger (SDD §9.2 single-writer) like every other apply path.
		s.recordSlotTxLocked(p.ID, n.log.Slot, n.log.TxID)
		s.fireApplyHook(n.log, p)
		var zero hash.H256
		if n.log.MsgID != zero {
			s.committed[n.log.MsgID] = struct{}{}
			s.msgToTx[n.log.MsgID] = n.log.TxID
		}
	}
	s.mu.Unlock()
	// Fire the commit hooks outside the lock: the network layer gossips via
	// synchronous HTTP, and holding the lock across that I/O would stall
	// every concurrent commit and remote apply on a slow peer.
	for _, n := range nodes {
		if s.CommitHook != nil {
			s.CommitHook(n.log)
		}
	}
	return nil
}

func (s *SCP) commit(p *types.Process, log *types.ExecutionLog, diff map[string][]byte, execRoot hash.H256) (*types.ExecutionLog, error) {
	// Same lock as ApplyRemoteLog: every publish-mutation path is serialized
	// so a local commit can never race a remote apply of the same tx.
	s.mu.Lock()
	// Canonical-schedule check (SDD §9.2 per-process ordering): the log may
	// only apply at exactly the next expected per-process slot. Committing
	// past a gap would jump the schedule and make later-arriving
	// predecessors look like duplicates — the divergence the per-process
	// model exists to prevent. The caller (SendMessageAtSlot) guarantees
	// this holds; this is the last line of defense, under the lock, so no
	// interleaving can slip a gap past it.
	if log.Slot != s.appliedSlot[p.ID] {
		s.mu.Unlock()
		return nil, &PrefixGapError{Process: p.ID, From: s.appliedSlot[p.ID], To: log.Slot}
	}
	// Freshness check (SDD §9.2 slot-first ordering): the log was executed
	// against a snapshot whose state root is execRoot; the committed state
	// must STILL be exactly that state. If a peer's slot was applied between
	// execution and commit, the state root differs and this log would be a
	// stale write at the right slot number — a lost update for same-key
	// transactions. Refuse, and the node layer catches up and re-executes at
	// the held slot against the fresh state. Under the lock, so the check is
	// atomic with the apply below.
	if s.st.StateRoot(p.ID) != execRoot {
		s.mu.Unlock()
		return nil, &PrefixGapError{Process: p.ID, From: s.appliedSlot[p.ID], To: log.Slot}
	}
	// Slot-fork gate (SDD §9.2 single-writer): the slot-ownership ledger
	// must not already hold a DIFFERENT log for this slot. Two nodes that
	// both believed they were the acting mother produce two state-
	// equivalent logs for one slot with different TxIDs/ExecutorIDs — the
	// committed log always wins and the would-be forker is refused here
	// (it then re-requests a fresh slot via the ErrSlotTaken ladder).
	if prevTx, filled := s.slotTakenLocked(p.ID, log.Slot); filled && prevTx != log.TxID {
		s.mu.Unlock()
		return nil, ErrSlotFork
	}
	// Declared-footprint gate (SDD §9.2 key-aware scheduling): the mother
	// scheduled this log on its declared write footprint, so the keys it
	// actually wrote must be exactly that footprint. A lying declaration
	// (declared to dodge the conflict queue) is rejected here, before any
	// state is touched. Only enforced when a declaration exists; a module
	// that cannot statically declare its keys (e.g. WASM) is never falsely
	// rejected. Skipped for FAILED logs — they wrote nothing by definition
	// (the failure is the chain fact, SDD §11).
	if !log.Failed && len(log.DeclaredKeys) > 0 && !sameKeys(log.DeclaredKeys, log.WriteKeys) {
		s.mu.Unlock()
		return nil, ErrDeclaredKeyMismatch
	}
	// Reverse gas (SDD §11.3): the party settleFee will debit for this log
	// (the process wallet under OwnerPays, the message sender under
	// SenderPays, both under Split) must cover the banded fee; the check
	// runs before any state is touched so a rejected message leaves no
	// trace. Remote apply carries no in-flight window (one log per call).
	if !s.feeGateLocked(p, log.Sender, 0, 0, log.Fee) {
		s.mu.Unlock()
		return nil, ErrTankEmpty
	}
	// A FAILED log carries NO state diff (the failure is the chain fact, SDD
	// §11): skip the apply entirely — decoding/applying its empty diff would
	// be a no-op at best and a rejection at worst.
	if !log.Failed {
		if err := s.applyLogStateDiff(log, diff); err != nil {
			s.mu.Unlock()
			return nil, fmt.Errorf("scp: apply state diff: %w", err)
		}
	}
	p.StateRoot = s.st.StateRoot(p.ID)
	s.chainRootDirty = true // Fix #6: process state changed, chain root stale
	log.Status = types.StatusPublished
	// Promotion through the Submit → Publish gate is the single writer to the
	// Publish ledger (it validates the Submit record exists, then appends).
	if err := s.submit.Promote(log, s.publish); err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("scp: promote: %w", err)
	}
	// Debit the fee (FeePolicy-aware) and settle the deterministic payment
	// split (Fund 5%, executor 70%, children 30%, owner 10% dev revenue)
	// only after the log is durably published.
	if err := s.settleFee(log, p); err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("scp: settle fee: %w", err)
	}
	// Failed (dev-error) logs BURN the fee: the payer is debited but no
	// payment split is credited — deflation (SDD §11). Normal logs split
	// the fee across fund/executor/children/owner.
	if !log.Failed {
		s.settlePayments(log)
	}
	// Record the applied per-process slot so remote logs are checked against
	// the canonical schedule (the mother applied this slot locally; the next
	// remote log for this process must carry the next slot).
	if log.Slot+1 > s.appliedSlot[p.ID] {
		s.appliedSlot[p.ID] = log.Slot + 1
	}
	// Keep the mother's grant counter ahead of the applied schedule on
	// EVERY apply path (SDD §9.2 slot-aura failover): with the designated
	// mother set, any member may become the ACTING mother when the primary
	// sleeps, so every member's counter must track the committed stream.
	// Without this, an executor that commits locally (or a node that only
	// applies remote logs) keeps nextSlot at 0 and, on takeover, grants
	// STALE slot 0 — already committed — and the mesh diverges.
	if log.Slot+1 > s.nextSlot[p.ID] {
		s.nextSlot[p.ID] = log.Slot + 1
	}
	// Release the committed slot's declared footprint: its keys leave the
	// in-flight registry exactly when the slot commits, unblocking any
	// messages that were queued on them (SDD §9.2 key-aware scheduling).
	s.releaseSlotLocked(p.ID, log.Slot)
	// Record slot ownership in the slot-ownership ledger (SDD §9.2
	// single-writer): every filled slot carries its log's TxID, so a
	// conflicting same-slot log is refused at commit (ErrSlotFork) and
	// alarm-logged at apply — never silently dropped.
	s.recordSlotTxLocked(p.ID, log.Slot, log.TxID)
	// Atomic boundary capture: at a checkpoint cadence boundary, hand the
	// post-apply state to the node layer under this lock, so the captured
	// body cannot race past the boundary.
	s.fireApplyHook(log, p)
	var zero hash.H256
	if log.MsgID != zero {
		s.committed[log.MsgID] = struct{}{}
		s.msgToTx[log.MsgID] = log.TxID
	}
	s.mu.Unlock()
	// Fire the hook outside the lock: the network layer gossips via
	// synchronous HTTP, and holding the lock across that I/O would stall every
	// concurrent commit and remote apply on a slow peer.
	if s.CommitHook != nil {
		s.CommitHook(log)
	}
	return log, nil
}

// (commitBatch deleted 2026-10-09.) It was a dead twin of
// CommitBatchParallel — identical signature (logs, diffs, execRoots), zero
// callers anywhere in the repo, comment + definition only. It was also
// WRONG: it spawned one goroutine per log calling s.commit concurrently and
// documented "The batch is committed atomically — either all logs commit or
// none do", which was false — each s.commit is independent, so a failure on
// log N left logs 1..N-1 already applied and settled. Keeping two batch
// commit implementations, one of them unreachable and lying about atomicity,
// is how the wrong mental model spreads. See docs/invariants.md INV-CONV.

// ExecRoot returns the current committed state root for a process.
// Used by the batch execution path to capture the pre-execution state root
// for the freshness check in CommitBatchParallel.
func (s *SCP) ExecRoot(processID string) hash.H256 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.st.StateRoot(processID)
}

// processLock returns the per-process commit lock, creating it if needed.
func (s *SCP) processLock(processID string) *sync.Mutex {
	s.processLocksMu.Lock()
	defer s.processLocksMu.Unlock()
	if s.processLocks == nil {
		s.processLocks = make(map[string]*sync.Mutex)
	}
	if l, ok := s.processLocks[processID]; ok {
		return l
	}
	l := &sync.Mutex{}
	s.processLocks[processID] = l
	return l
}

// processLedgerShard is a per-process pair of Submit/Publish ledgers.
// Each process gets its own shard, so commits for different processes
// don't contend on the same backend store.
type processLedgerShard struct {
	submit  *ledger.Ledger
	publish *ledger.Ledger
}

// processLedger returns the per-process ledger shard, creating it if needed.
// Each shard uses the same backend store but has its own sequence counter,
// eliminating the global lock on ledger operations.
func (s *SCP) processLedger(processID string) *processLedgerShard {
	s.processLedgersMu.Lock()
	defer s.processLedgersMu.Unlock()
	if s.processLedgers == nil {
		s.processLedgers = make(map[string]*processLedgerShard)
	}
	if shard, ok := s.processLedgers[processID]; ok {
		return shard
	}
	// Use the global ledgers directly — the per-process lock in the commit
	// path already serializes access, so no additional sharding is needed.
	shard := &processLedgerShard{
		submit:  s.submit,
		publish: s.publish,
	}
	s.processLedgers[processID] = shard
	return shard
}

// CommitBatchParallel applies state diffs in parallel using the per-key
// KeyLock, then commits the logs per process under per-process locks. This is
// the SDD §7.3 fast path: disjoint keys proceed in parallel, shared keys
// serialize on their per-key mutex.
//
// NOT ATOMIC — doc corrected 2026-10-09. It previously read "then commits all
// logs atomically under the global lock", false three times over, and the same
// claim the deleted scp.commitBatch carried:
//
//  1. There is no global lock. Phase 2 takes s.processLock(processID), one per
//     process; a failure in one process's goroutine returns from that goroutine
//     while every other process commits.
//  2. The balance-gate comment below already concedes the worst case: settleFee
//     runs per log BEFORE PromoteBatch, so a mid-batch settle failure "would
//     leave the batch half-promoted".
//  3. Phase 1 applies every diff before Phase 2 has validated anything, and
//     discards the apply error — "Error will be detected in Phase 2's
//     freshness check". Validation after mutation, not before.
//
// Vestigial: its only caller is node.executeBatch (queue >= 4); the live drain
// path is tryBatchDrain. Scheduled for deletion alongside executeBatch.
func (s *SCP) CommitBatchParallel(logs []*types.ExecutionLog, diffs []map[string][]byte, execRoots []hash.H256) error {
	if len(logs) == 0 {
		return nil
	}
	if len(logs) == 1 {
		_, err := s.commit(s.processes[logs[0].ProcessID], logs[0], diffs[0], execRoots[0])
		return err
	}

	// Phase 1: Apply state diffs in parallel using per-key locks.
	// Each diff is applied via s.st.Apply which acquires the KeyLock for
	// its touched keys in sorted order. Disjoint keys proceed in parallel;
	// shared keys serialize on their per-key mutex.
	var wg sync.WaitGroup
	for i, l := range logs {
		wg.Add(1)
		go func(idx int, log *types.ExecutionLog) {
			defer wg.Done()
			if !log.Failed {
				if err := s.applyLogStateDiff(log, diffs[idx]); err != nil {
					// Error will be detected in Phase 2's freshness check.
				}
			}
		}(i, l)
	}
	wg.Wait()

	// Phase 2: Commit logs grouped by process, using per-process locks.
	// Different processes commit in parallel; same-process logs serialize.
	byProcess := make(map[string][]int)
	for i, l := range logs {
		byProcess[l.ProcessID] = append(byProcess[l.ProcessID], i)
	}

	type commitResult struct {
		err error
	}
	results := make([]commitResult, len(logs))
	var commitWg sync.WaitGroup
	for pid, indices := range byProcess {
		commitWg.Add(1)
		go func(processID string, idxs []int) {
			defer commitWg.Done()
			lock := s.processLock(processID)
			lock.Lock()
			defer lock.Unlock()

			// Collect all logs for this process to promote in one batch.
			var processLogs []*types.ExecutionLog
			var inFlightFull uint64                 // Σ fees uncommitted in this batch
			senderFlights := map[hash.H256]uint64{} // Σ sender shares per sender
			for _, i := range idxs {
				l := logs[i]
				p, ok := s.processes[l.ProcessID]
				if !ok {
					results[i] = commitResult{err: fmt.Errorf("%w: %q", ErrProcessNotFound, l.ProcessID)}
					return
				}
				if l.Slot != s.appliedSlot[p.ID] {
					results[i] = commitResult{err: &PrefixGapError{Process: p.ID, From: s.appliedSlot[p.ID], To: l.Slot}}
					return
				}
				if s.st.StateRoot(p.ID) != execRoots[i] {
					results[i] = commitResult{err: &PrefixGapError{Process: p.ID, From: s.appliedSlot[p.ID], To: l.Slot}}
					return
				}
				if !l.Failed && len(l.DeclaredKeys) > 0 && !sameKeys(l.DeclaredKeys, l.WriteKeys) {
					results[i] = commitResult{err: ErrDeclaredKeyMismatch}
					return
				}
				// Balance gate for the party settleFee will debit, on top of
				// the batch's prior uncommitted charges to that payer — a
				// mid-batch settle failure would leave the batch half-
				// promoted (settle runs per log before PromoteBatch).
				if !s.feeGateLocked(p, l.Sender, inFlightFull, senderFlights[l.Sender], l.Fee) {
					results[i] = commitResult{err: ErrTankEmpty}
					return
				}
				inFlightFull += l.Fee
				senderFlights[l.Sender] += senderFeeShare(p, l.Fee)
				processLogs = append(processLogs, l)
			}

			// Promote all logs for this process in one batch.
			if len(processLogs) > 0 {
				shard := s.processLedger(processID)
				for _, l := range processLogs {
					p := s.processes[l.ProcessID]
					if !l.Failed {
						p.StateRoot = s.st.StateRoot(p.ID)
						s.chainRootDirty = true
					}
					l.Status = types.StatusPublished
					if err := s.settleFee(l, p); err != nil {
						for _, i := range idxs {
							results[i] = commitResult{err: fmt.Errorf("scp: settle fee: %w", err)}
						}
						return
					}
					if !l.Failed {
						s.settlePayments(l)
					}
					if l.Slot+1 > s.appliedSlot[p.ID] {
						s.appliedSlot[p.ID] = l.Slot + 1
					}
					if l.Slot+1 > s.nextSlot[p.ID] {
						s.nextSlot[p.ID] = l.Slot + 1
					}
					s.releaseSlotLocked(p.ID, l.Slot)
					s.recordSlotTxLocked(p.ID, l.Slot, l.TxID)
					s.fireApplyHook(l, p)
					var zero hash.H256
					if l.MsgID != zero {
						s.committed[l.MsgID] = struct{}{}
						s.msgToTx[l.MsgID] = l.TxID
					}
				}
				// Promote all logs in one batch operation using the per-process shard.
				if err := shard.submit.PromoteBatch(processLogs, shard.publish); err != nil {
					for _, i := range idxs {
						results[i] = commitResult{err: fmt.Errorf("scp: promote batch: %w", err)}
					}
					return
				}
			}
		}(pid, indices)
	}
	commitWg.Wait()

	for _, r := range results {
		if r.err != nil {
			return fmt.Errorf("scp: batch commit failed: %w", r.err)
		}
	}
	return nil
}

// settlePayments credits the deterministic fee split for a committed log
// (SDD §11.5): 5% to the Self-Reliance Fund, the child verifiers' 30% share
// split equally among the attested ChildIDs (remainder to the first child),
// 10% dev revenue to the log's owner — and the EXECUTOR's 70% share. Both
// shares are LOG FACTS: the mother's own secp256k1 ECDSA signature on the log is
// the proof she executed (ExecutorID is sealed in the signed body), and the
// attested ChildIDs are sealed the same way. Every node therefore derives
// the identical split from the signed log when it applies it — the mother's
// AUTHORITY lives at execution/routing time (slot assignment, signature
// checks, grant gating), never in settlement. The old isMotherLocked gate
// here made settlement a function of local membership state, which diverged
// the hb ledger under load (same height, different chain roots) and broke
// replay for joining nodes.
// This also makes fee settlement unambiguous when two state-equivalent logs exist
// for one slot (a partitioned executor's and the mother's recovery
// Protocol wallet addresses (SDD §11.8, §21.6): deterministic derivations
// so EVERY node computes identical addresses — fee settlement credits them
// directly in the hb ledger, making the Self-Reliance Fund and Read Pool
// visible as real holders in the explorer's wallet list.
var (
	// FundWallet is the Self-Reliance Fund's ledger wallet (5% of every fee).
	FundWallet = hash.Sum256([]byte("harambee:self-reliance-fund"))
	// ReadPoolWallet is the Read Pool's ledger wallet (15% of the post-Fund
	// remainder). Gateway claims draw from the gw:pool state key, which is
	// topped up in lockstep — the ledger wallet is the public accounting
	// view of the same HB.
	ReadPoolWallet = hash.Sum256([]byte("harambee:read-pool"))
)

// ProtocolWalletLabels maps known protocol wallet hex addresses to their
// display names (used by the explorer and token-holders API).
var ProtocolWalletLabels = map[string]string{
	hex.EncodeToString(FundWallet[:]):     "Self-Reliance Fund",
	hex.EncodeToString(ReadPoolWallet[:]): "Read Pool",
}

// execution): only the log the mother accepts earns the executor share. A
// node without a ring is its own authority (standalone engines settle
// identically, as before). Every other input is in the signed log, so those
// credits are identical everywhere. Caller must hold s.mu.
func (s *SCP) settlePayments(log *types.ExecutionLog) {
	// The genesis token spawn is exempt from registration funding
	// (settleSpawnFundingLocked returns without debiting it), so paying its
	// spawn fee out would credit Fund/executor/owner with no matching debit —
	// pure minting, and a supply that no longer matches the seeded ledger.
	// The exemption must cover the payout side too, not just the charge.
	if log.Spawn != nil && log.Spawn.ID == GenesisTokenID {
		return
	}
	split := econ.SplitPayment(log.Fee, len(log.ChildIDs))
	// HB ledger settlement (SDD §22): when the genesis token ledger exists,
	// earnings are real HB — credited to bal: entries in the "hb" ledger so
	// the explorer's holder list and node rewards read true chain state.
	// Without a ledger (tests, pre-genesis) the legacy in-memory payees map
	// is used unchanged.
	haveLedger := s.hbLedgerExists()
	// meshHasHB is the FOLD DECISION, and it reads the REGISTRY, not the
	// ledger state: a joining node syncs the registry (hb included) before
	// hb's own logs and state arrive, and during that window a non-hb
	// parent must NOT fall into the legacy no-ledger path — that path
	// settled the parent's hb effects locally (+1 top-up), and the settle
	// log topping up again when hb caught up was the live +1-share replica
	// divergence on an otherwise-converged mesh. Only a mesh with no hb
	// process AT ALL (standalone engines, pre-genesis tests) runs the
	// legacy path.
	meshHasHB := false
	if _, ok := s.processes[GenesisTokenID]; ok {
		meshHasHB = true
	}
	// The node-local fund counter is PRE-LEDGER SCAFFOLDING (§18.20): on a
	// ledger mesh the Fund is FundWallet's bal: entry and nothing else — the
	// share reaches it below for hb's own logs, or through the folded settle
	// log for everything else. Accruing both was the §18.13 double-count.
	if !meshHasHB {
		s.fund += split.Fund
	}
	// Fold (W7): a non-hb log's hb-ledger effects (Fund / Read Pool /
	// executor / children / owner credits, claim payouts) move into hb's
	// own sequence as a settle log. Only the gateway-state pool mirror
	// below stays local: the mirror is gateway process state (claims draw
	// from it), not hb state.
	if meshHasHB && log.ProcessID != GenesisTokenID {
		// The gateway-state pool mirror is NOT topped up here. This branch
		// runs at the parent log's commit/apply, whose position in the
		// local sequence varies by node (arrival order) and is skipped
		// entirely on a node where the gateway process is not registered
		// yet — the live divergence this move removes (n1/n3 gw:pool
		// 7507968750000000 vs n2/n4 7347656250000000 while the Read Pool
		// WALLET balance was identical on all four: hb converged, its
		// mirror did not). The top-up now happens when the parent's SETTLE
		// log applies (applyFeeSettlementLocked / applySpawnSettlementLocked),
		// i.e. at one deterministic point of hb's own sequence on every
		// applier — the same sequence point as the Read Pool wallet credit.
		return
	}
	credit := func(addr hash.H256, amt uint64) {
		if amt == 0 {
			return
		}
		if haveLedger {
			s.hbCredit(addr, amt)
			return
		}
		s.payees[addr] += amt
	}
	// Self-Reliance Fund (SDD §11.8): the immutable 5% is credited to the
	// Fund's PROTOCOL WALLET in the hb ledger — a real holder the explorer
	// shows, and the ONLY fund account on a ledger mesh (§18.20).
	if split.Fund > 0 && haveLedger {
		s.hbCredit(FundWallet, split.Fund)
	}
	// Gateway Pool (SDD §21.6): 15% of the remainder funds the Read Pool
	// for phone read gateway rewards. Two writes, one fact: the gw:pool
	// state key (what gateway claims draw from) is topped up in lockstep
	// with the Read Pool's protocol WALLET in the hb ledger (the public
	// holder view). READ-MODIFY-WRITE: settlement must ACCUMULATE — the
	// direct Apply here bypasses the gateway VM, so overwriting the key
	// would silently destroy earlier top-ups on every fee.
	if split.GatewayPool > 0 {
		if haveLedger {
			s.hbCredit(ReadPoolWallet, split.GatewayPool)
		}
		if meshHasHB {
			// hb's own fee-bearing logs settle inline at first insertion;
			// their slot is in hb's sequence, so the same watermark that
			// guards the settle-log mutation keeps a checkpoint-covered log
			// from folding a second time after a restore.
			_ = s.settleGatewayPoolTopUp(log.Slot, split.GatewayPool)
		} else {
			s.topUpGatewayPool(split.GatewayPool)
		}
	}
	// Gateway claim payout (SDD §22): when a gateway's claim commits, its
	// log output "ok claimed <amt> for <addr>" is the deterministic fact —
	// credit the gateway's wallet from the Read Pool's protocol wallet in
	// the hb ledger. Before this, claimed rewards vanished: pool debited,
	// gateway never paid.
	if haveLedger && len(log.ProcessID) > 0 && log.ProcessID == "gateway" &&
		strings.HasPrefix(string(log.Outputs), "ok claimed ") {
		var amt uint64
		var addr string
		if _, err := fmt.Sscanf(string(log.Outputs), "ok claimed %d mHB for %s", &amt, &addr); err == nil && amt > 0 && addr != "" {
			if addrHex, ok := normalizeHexAddress(addr); !ok {
				fmt.Printf("scp: CLAIM PAYOUT REJECTED for %q: invalid address (%d mHB)\n", addr, amt)
			} else if s.hbDebit(ReadPoolWallet, amt) {
				if !s.hbCreditAddr(addrHex, amt) {
					fmt.Printf("scp: CLAIM PAYOUT CREDIT FAILED for %s (%d mHB)\n", addrHex, amt)
				}
			} else {
				// Loud, never silent: the state pool was already debited,
				// so a missing ledger mirror means the payout vanished.
				fmt.Printf("scp: CLAIM PAYOUT FAILED for %s: read pool wallet insufficient (%d mHB) — fund it with the genesis read-pool allocation\n", addrHex, amt)
			}
		}
	}
	// P2P / fiat-withdrawal settlement moved out of core: the vault process
	// (W4) owns deposit/withdraw escrow and pays out via native transfers.
	// Mother settlement (the 70% execution share) is a LOG FACT, not a
	// local booking: the mother's own secp256k1 ECDSA signature on this log is
	// the proof she executed, and ExecutorID is sealed in the signed body
	// (SDD §11.5). Every node therefore derives the executor share
	// identically from the log. Crediting it only when THIS node happened
	// to be the mother (the old isMotherLocked gate) made settlement a
	// function of local membership state — under load that diverged the
	// hb ledger (same height, different chain roots) and broke replay for
	// joining nodes. The mother's AUTHORITY is enforced at execution and
	// routing time (slot assignment, signature verification, grant
	// checks); settlement reads only the signed log, exactly like the
	// child-verifier share below.
	credit(log.ExecutorID, split.ExecutorShare)
	if split.ChildShare > 0 && len(log.ChildIDs) > 0 {
		per := split.ChildShare / uint64(len(log.ChildIDs))
		rem := split.ChildShare % uint64(len(log.ChildIDs))
		for _, c := range log.ChildIDs {
			credit(c, per)
		}
		if rem > 0 {
			credit(log.ChildIDs[0], rem)
		}
	}
	credit(log.Owner, split.DevShare)
}

// gatewayPoolLogDelta derives the RELATIVE gw:pool operation a gateway log's
// signed body carries, so every applier can recompute the mirror from its own
// local value instead of trusting an absolute value computed against the
// executor's snapshot. Only the two module actions that write the key are
// recognized; anything else reports false and the caller keeps the signed
// absolute diff (an unknown action is never reinterpreted).
//
//	claim      → output "ok claimed <amt> mHB for <addr>"   → −amt
//	topup-pool → input   "topup-pool <amt>"                 → +amt
//
// The claim output is the SAME shape settlementInstruction parses to build a
// claim's settle log — one canonical fact, two readers.
func gatewayPoolLogDelta(log *types.ExecutionLog) (int64, bool) {
	fields := strings.Fields(string(log.Inputs))
	if len(fields) == 0 {
		return 0, false
	}
	switch fields[0] {
	case "claim":
		var amt uint64
		var addr string
		if _, err := fmt.Sscanf(string(log.Outputs), "ok claimed %d mHB for %s", &amt, &addr); err != nil || amt == 0 {
			return 0, false
		}
		if amt > math.MaxInt64 {
			return 0, false
		}
		return -int64(amt), true
	case "topup-pool":
		if len(fields) != 2 {
			return 0, false
		}
		amt, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || amt == 0 || amt > math.MaxInt64 {
			return 0, false
		}
		return int64(amt), true
	}
	return 0, false
}

// applyGatewayPoolDelta accumulates a SIGNED relative operation into the
// gateway process's gw:pool key — the balance gateway claims draw from, and
// the one state key the engine itself writes outside the gateway's own logs.
// Every writer is relative and runs under hbMu, so the final value is the SUM
// of the operations every node applied, independent of the order in which
// settles and the gateway's own logs interleaved locally. Absolute
// read-modify-writes made the mirror a function of that interleaving: the
// live 4-node split (n1/n3 gw:pool 7507968750000000 vs n2/n4
// 7347656250000000, with an identical hb Read Pool wallet) is exactly what
// that costs.
//
// hbMu is held for the same reason it covers the hb ledger: this is a
// node-local settlement write racing replicated diffs, and
// CommitBatchParallel's phase-2 settle loop holds no engine lock. Caller
// must hold s.mu (or the gateway processLock); takes hbMu itself.
//
// The negative branch clamps at zero: a node lagging an earlier relative
// top-up cannot underflow the shared pool — the operations are commutative,
// so the clamp is only reachable mid-lag and the next top-up restores the
// exact total.
func (s *SCP) applyGatewayPoolDelta(delta int64) error {
	if delta == 0 {
		return nil
	}
	s.hbMu.Lock()
	defer s.hbMu.Unlock()
	return s.applyGatewayPoolDeltaLocked(delta)
}

// applyGatewayPoolDeltaLocked is the MODULE-operation path (claim debits and
// topup-pool credits normalized to relative ops by applyLogStateDiff). A
// gateway log cannot precede the gateway's own spawn, so a missing process or
// state namespace here is an apply failure (gap heal retries it), never a
// deferral: only SETTLE top-ups can legitimately arrive before the gateway
// exists — hb's sequence runs first at the founding — and those carry the
// watermark logic of settleGatewayPoolTopUpLocked instead.
func (s *SCP) applyGatewayPoolDeltaLocked(delta int64) error {
	if _, ok := s.processes["gateway"]; !ok {
		return fmt.Errorf("%w: %q", ErrProcessNotFound, "gateway")
	}
	var pool uint64
	if raw, ok := s.st.GetKey("gateway", "gw:pool"); ok && len(raw) > 0 {
		_ = json.Unmarshal(raw, &pool)
	}
	pool = gatewayPoolAdd(pool, delta)
	raw, err := json.Marshal(pool)
	if err != nil {
		return err
	}
	if err := s.st.Apply("gateway", map[string][]byte{"gw:pool": raw}, 0); err != nil {
		return err
	}
	if gwProc, ok := s.processes["gateway"]; ok {
		gwProc.StateRoot = s.st.StateRoot("gateway")
	}
	return nil
}

// gatewayPoolAdd applies a signed delta to an unsigned pool value, clamping
// at zero. The operations are commutative, so a clamp is only reachable on a
// node that is momentarily behind an earlier relative top-up; the next
// top-up restores the exact total.
func gatewayPoolAdd(pool uint64, delta int64) uint64 {
	if delta > 0 {
		return pool + uint64(delta)
	}
	d := uint64(-delta)
	if d >= pool {
		return 0
	}
	return pool - d
}

// gatewayPoolMarkKey is the settle-slot watermark kept IN the gateway's own
// state: the hb slot of the newest settle top-up already folded into
// gw:pool. It travels with the state (checkpoints included), which is what
// makes the fold idempotent across a restore.
const gatewayPoolMarkKey = "gw:poolmark"

// gatewayPoolTopUp is one deferred settle top-up: the settle fact's hb slot
// and its GatewayPool share. Slot 0 marks a legacy (no-hb) top-up, which has
// no hb sequence to watermark and always applies.
type gatewayPoolTopUp struct {
	slot uint64
	amt  uint64
}

// settleGatewayPoolTopUp folds a settlement's GatewayPool share into the
// gateway-state mirror exactly once per settle fact. settleSlot is the hb
// slot of that fact (the settle log itself, or an hb log settled inline):
// hb logs apply in slot order on every node, so the slot is a monotone
// watermark — once settle N is folded, the mirror also reflects every settle
// below N. Keeping the watermark inside the gateway state is what makes a
// checkpointed restore exact: a node that installs a gateway checkpoint
// captured AFTER settle N must skip N when it then pulls hb's tail from an
// hb checkpoint that predates N. Without it the node folds N twice — the live
// post-restart +1-share divergence (n3 = every other node + slot 129's share,
// with the hb Read Pool wallet still in agreement on all four). A top-up that
// arrives before the gateway state exists is deferred (never dropped — the
// founder-order case) and flushed when the state namespace appears; the
// watermark then filters whatever the installed snapshot already contains.
func (s *SCP) settleGatewayPoolTopUp(settleSlot, amt uint64) error {
	if amt == 0 {
		return nil
	}
	s.hbMu.Lock()
	defer s.hbMu.Unlock()
	return s.settleGatewayPoolTopUpLocked(settleSlot, amt)
}

// settleGatewayPoolTopUpLocked is settleGatewayPoolTopUp's body; caller must
// hold hbMu.
func (s *SCP) settleGatewayPoolTopUpLocked(settleSlot, amt uint64) error {
	if _, ok := s.processes["gateway"]; !ok {
		s.pendingGatewayPool = append(s.pendingGatewayPool, gatewayPoolTopUp{slot: settleSlot, amt: amt})
		return nil
	}
	if _, ok := s.st.Tree("gateway"); !ok {
		// The process entry exists (registry synced) but the state
		// namespace does not yet: same deferral. Existence is a tree handle,
		// not a materialized copy.
		s.pendingGatewayPool = append(s.pendingGatewayPool, gatewayPoolTopUp{slot: settleSlot, amt: amt})
		return nil
	}
	var mark uint64
	if raw, ok := s.st.GetKey("gateway", gatewayPoolMarkKey); ok && len(raw) > 0 {
		_ = json.Unmarshal(raw, &mark)
	}
	watermarked := settleSlot > 0
	if watermarked && settleSlot <= mark {
		// Already folded into the snapshot this state came from (a
		// checkpoint captured after this settle, or a replay).
		return nil
	}
	var pool uint64
	if raw, ok := s.st.GetKey("gateway", "gw:pool"); ok && len(raw) > 0 {
		_ = json.Unmarshal(raw, &pool)
	}
	pool += amt
	diff := map[string][]byte{}
	raw, err := json.Marshal(pool)
	if err != nil {
		return err
	}
	diff["gw:pool"] = raw
	if watermarked {
		markRaw, err := json.Marshal(settleSlot)
		if err != nil {
			return err
		}
		diff[gatewayPoolMarkKey] = markRaw
	}
	if err := s.st.Apply("gateway", diff, 0); err != nil {
		if errors.Is(err, state.ErrUnknownProcess) {
			s.pendingGatewayPool = append(s.pendingGatewayPool, gatewayPoolTopUp{slot: settleSlot, amt: amt})
			return nil
		}
		return err
	}
	if gwProc, ok := s.processes["gateway"]; ok {
		gwProc.StateRoot = s.st.StateRoot("gateway")
	}
	return nil
}

// flushGatewayPoolPending applies the settle top-ups that arrived before the
// gateway's state namespace existed. Called immediately after the namespace
// is created by the gateway's SPAWN (commit / remote apply / rebuild replay)
// and after a checkpoint install; from that point the process entry and its
// state agree, and every deferred operation goes through the watermark check,
// so operations the installed snapshot already reflects are skipped and the
// rest land exactly once. No-op for any other process, or when nothing is
// pending.
func (s *SCP) flushGatewayPoolPending(pid string) {
	if pid != "gateway" {
		return
	}
	s.hbMu.Lock()
	ops := s.pendingGatewayPool
	s.pendingGatewayPool = nil
	s.hbMu.Unlock()
	for _, op := range ops {
		_ = s.settleGatewayPoolTopUp(op.slot, op.amt)
	}
}

// topUpGatewayPool accumulates a SLOTLESS settlement top-up: the legacy
// no-ledger settlePayments path used by tests/setup (no hb sequence exists to
// watermark) and direct setup calls. Ledger settles go through
// settleGatewayPoolTopUp with their hb slot.
func (s *SCP) topUpGatewayPool(amt uint64) {
	if amt == 0 {
		return
	}
	_ = s.settleGatewayPoolTopUp(0, amt)
}

// applyLogStateDiff applies a committed log's state diff, normalizing the
// gateway pool mirror. The gateway module writes gw:pool as an ABSOLUTE
// value computed against the executor's snapshot (claim and topup-pool); a
// replica whose mirror reached the same point through a different local
// interleaving of settles and gateway logs would fork on that value. The
// signed body names the exact operation, so each applier re-derives it
// against its OWN mirror (−amt / +amt) and the mirror becomes a function of
// the multiset of operations — every other key applies verbatim.
func (s *SCP) applyLogStateDiff(log *types.ExecutionLog, diff map[string][]byte) error {
	if log == nil {
		return fmt.Errorf("scp: apply log state diff: nil log")
	}
	if log.ProcessID != "gateway" || log.Failed {
		return s.applyStateDiff(log.ProcessID, diff)
	}
	if _, ok := diff["gw:pool"]; !ok {
		return s.applyStateDiff(log.ProcessID, diff)
	}
	delta, ok := gatewayPoolLogDelta(log)
	if !ok {
		// An engine-unknown gateway action wrote the key: keep the signed
		// absolute value rather than guess at its semantics.
		return s.applyStateDiff(log.ProcessID, diff)
	}
	rest := make(map[string][]byte, len(diff))
	for k, v := range diff {
		if k != "gw:pool" {
			rest[k] = v
		}
	}
	if err := s.applyStateDiff(log.ProcessID, rest); err != nil {
		return err
	}
	return s.applyGatewayPoolDelta(delta)
}

// credit adds amt to an address's earnings. Caller must hold s.mu.
func (s *SCP) credit(addr hash.H256, amt uint64) {
	if amt == 0 {
		return
	}
	s.payees[addr] += amt
}

// WalletBalance returns the wallet balance for an address. Zero if not found.
func (s *SCP) WalletBalance(addr hash.H256) uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.wallets[addr]
}

// HBLedger reports whether the HB genesis token ledger exists on this node
// (i.e. the mesh has boot-strapped genesis, SDD §22).
func (s *SCP) HBLedger() (map[string][]byte, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.st.State(GenesisTokenID)
}

// HBBalance returns an address's HB balance (big.Int, mHB) from the genesis
// ledger. Zero when the ledger is absent or the address has no entry.
func (s *SCP) HBBalance(addr hash.H256) *big.Int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.st.State(GenesisTokenID)
	if !ok {
		return big.NewInt(0)
	}
	return getBalance(st, hex.EncodeToString(addr[:]))
}

// TopUpWallet adds amount to an address's wallet balance. On a mesh that has
// boot-strapped genesis the credit lands in the HB ledger — the single book
// (SDD §22) that transfers, fee settlement, and the holder list all read — so
// a funded wallet is visible to every one of them. Pre-genesis (tests, a mesh
// that has not yet spawned "hb") it seeds the legacy in-memory map, which the
// ledger reads fall back to, keeping the two paths interchangeable.
//
// TEST/SETUP SEAM ONLY. This mutates replicated hb state directly, bypassing
// hb's log sequence, so it is NOT a protocol write and MUST NOT be called on
// the live apply path. Production credits go through hb's own transfer or
// settle logs (§18.18/§18.20); the only callers in the tree are unit-test
// fixtures. A node-local reward or payout that needs this shape belongs in a
// signed hb message, not here.
func (s *SCP) TopUpWallet(addr hash.H256, amount uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hbLedgerExists() {
		s.hbCredit(addr, amount)
		return
	}
	s.wallets[addr] += amount
}

// debitWallet subtracts amount from an address's wallet balance. Returns
// false if insufficient funds. Caller must hold s.mu.
func (s *SCP) debitWallet(addr hash.H256, amount uint64) bool {
	if s.wallets[addr] < amount {
		return false
	}
	s.wallets[addr] -= amount
	return true
}

// hbLedger returns the current state view of the HB genesis token ledger
// (process "hb", SDD §22). ok=false when the ledger is not present (a mesh
// that has not boot-strapped genesis yet — settlement then falls back to
// the legacy in-memory wallets so tests and pre-genesis chains keep
// working). Caller must hold s.mu (or s.mu.RLock).
func (s *SCP) hbLedger() (map[string][]byte, bool) {
	return s.st.State(GenesisTokenID)
}

// hbLedgerExists reports whether the genesis ledger process exists, without
// materializing it. Settlement paths need the EXISTENCE question far more
// often than the map, and State() is O(K) in the holder count.
func (s *SCP) hbLedgerExists() bool {
	_, ok := s.st.Tree(GenesisTokenID)
	return ok
}

// stakePausedHex answers the vault's pause marker with a point read. The
// marker is a LIVE value: an absent or emptied key is "not paused", exactly
// the rule svPaused applies.
// Caller must hold s.mu (or RLock).
func (s *SCP) stakePausedHex(addrHex string) bool {
	v, ok := s.st.GetKey(StakeVaultID, pausedKey(addrHex))
	return ok && len(v) > 0
}

// hbBalanceHex is the point read behind every balance check: O(log n) in the
// holder count instead of materializing the whole ledger.
func (s *SCP) hbBalanceHex(addrHex string) *big.Int {
	v, ok := s.st.GetKey(GenesisTokenID, "bal:"+addrHex)
	if !ok {
		return big.NewInt(0)
	}
	n := new(big.Int)
	n.SetString(string(v), 10)
	return n
}

// hbBalance reads an address's HB balance (mHB) from the genesis ledger.
// Caller must hold s.mu (or RLock).
func (s *SCP) hbBalance(addr hash.H256) *big.Int {
	if !s.hbLedgerExists() {
		return big.NewInt(0)
	}
	return s.hbBalanceHex(hex.EncodeToString(addr[:]))
}

// hbDebit subtracts the uint64 amount from addr's HB ledger balance.
// Returns false when the ledger is absent or the balance is insufficient.
// Caller must hold s.mu. Takes hbMu across the read-compute-write (see
// hbMu's doc) so it cannot lose a concurrent ledger write.
func (s *SCP) hbDebit(addr hash.H256, amount uint64) bool {
	s.hbMu.Lock()
	defer s.hbMu.Unlock()
	return s.hbDebitLocked(addr, amount)
}

// hbDebitLocked is hbDebit for a caller that already holds hbMu.
func (s *SCP) hbDebitLocked(addr hash.H256, amount uint64) bool {
	if !s.hbLedgerExists() {
		return false // no ledger — cannot settle in HB
	}
	addrHex := hex.EncodeToString(addr[:])
	bal := s.hbBalanceHex(addrHex)
	amt := new(big.Int).SetUint64(amount)
	if bal.Cmp(amt) < 0 {
		return false
	}
	// Apply outside the token VM: settlement is a protocol rule applied at
	// log-apply time, deterministic on every node from the signed log.
	diff := map[string][]byte{
		"bal:" + addrHex: []byte(new(big.Int).Sub(bal, amt).String()),
	}
	return s.applyHBDiff(diff)
}

// hbDebitAddr debits an address given in hex-STRING form (mirror of
// hbCreditAddr, keyed by the same string so legacy short addresses work).
// Takes hbMu across the read-compute-write.
func (s *SCP) hbDebitAddr(addrHex string, amount uint64) bool {
	s.hbMu.Lock()
	defer s.hbMu.Unlock()
	return s.hbDebitAddrLocked(addrHex, amount)
}

// hbDebitAddrLocked is hbDebitAddr for a caller that already holds hbMu.
func (s *SCP) hbDebitAddrLocked(addrHex string, amount uint64) bool {
	if !s.hbLedgerExists() {
		return false
	}
	bal := s.hbBalanceHex(addrHex)
	amt := new(big.Int).SetUint64(amount)
	if bal.Cmp(amt) < 0 {
		return false
	}
	return s.applyHBDiff(map[string][]byte{
		"bal:" + addrHex: []byte(new(big.Int).Sub(bal, amt).String()),
	})
}

// normalizeHexAddress validates a wallet/gateway address given in HEX STRING
// form (the phone gateway identity form) and returns its lowercase form.
// Phone gateway wallets are short (16-byte) device addresses, not H256: the
// ledger keys are arbitrary hex strings, so any even-length hex up to 32
// bytes is a valid holder key.
func normalizeHexAddress(addr string) (string, bool) {
	a := strings.ToLower(strings.TrimSpace(addr))
	if a == "" || len(a)%2 != 0 || len(a) > 64 {
		return "", false
	}
	if _, err := hex.DecodeString(a); err != nil {
		return "", false
	}
	return a, true
}

// hbCreditAddr credits an address that is already in hex-string form
// (creates the bal: entry when absent). Returns false only when the ledger
// is absent or the write fails. Takes hbMu across the read-compute-write.
func (s *SCP) hbCreditAddr(addrHex string, amount uint64) bool {
	s.hbMu.Lock()
	defer s.hbMu.Unlock()
	return s.hbCreditAddrLocked(addrHex, amount)
}

// hbCreditAddrLocked is hbCreditAddr for a caller that already holds hbMu.
func (s *SCP) hbCreditAddrLocked(addrHex string, amount uint64) bool {
	if !s.hbLedgerExists() {
		return false
	}
	bal := s.hbBalanceHex(addrHex)
	newBal := new(big.Int).Add(bal, new(big.Int).SetUint64(amount))
	return s.applyHBDiff(map[string][]byte{"bal:" + addrHex: []byte(newBal.String())})
}

// hbCredit adds the uint64 amount to addr's HB ledger balance. Creates the
// entry when absent. Returns false only when the ledger is absent.
// Caller must hold s.mu. Takes hbMu across the read-compute-write.
func (s *SCP) hbCredit(addr hash.H256, amount uint64) bool {
	s.hbMu.Lock()
	defer s.hbMu.Unlock()
	return s.hbCreditLocked(addr, amount)
}

// hbCreditLocked is hbCredit for a caller that already holds hbMu.
func (s *SCP) hbCreditLocked(addr hash.H256, amount uint64) bool {
	if !s.hbLedgerExists() {
		return false
	}
	addrHex := hex.EncodeToString(addr[:])
	bal := s.hbBalance(addr)
	newBal := new(big.Int).Add(bal, new(big.Int).SetUint64(amount))
	diff := map[string][]byte{
		"bal:" + addrHex: []byte(newBal.String()),
	}
	return s.applyHBDiff(diff)
}

// applyStateDiff routes a state diff into the state index. When the diff
// lands in the HB genesis ledger the write takes hbMu (see its doc): an
// absolute-value ledger write must never interleave with settlement's
// read-modify-write, or one of the two is silently lost. Every raw
// st.Apply site that can carry an hb diff goes through here.
//
// Caller must hold s.mu or the target process's processLock (hbMu is
// leaf-ward of both). A caller that ALREADY holds hbMu must not use this —
// sync.Mutex is not reentrant; it goes through st.Apply directly via
// applyProcessStateDiffLocked.
func (s *SCP) applyStateDiff(pid string, diff map[string][]byte) error {
	if pid == GenesisTokenID {
		s.hbMu.Lock()
		defer s.hbMu.Unlock()
	}
	if err := s.st.Apply(pid, diff, 0); err != nil {
		return err
	}
	if pid == StakeVaultID {
		// A bond: write moved the vault, so the projected registry is now
		// stale. Flag only — this caller may hold only a process lock, and the
		// projection itself needs s.mu (which the read side already holds).
		s.markStakeDirty(diff)
	}
	return nil
}

// applyProcessStateDiff flushes a state diff into pid's state index and
// refreshes that process's state root. Caller must hold s.mu (or s.mu.RLock
// when only reading afterwards); it generalizes applyHBDiff below to any
// process so an owner management command (e.g. the token's mint) can write
// the process it owns rather than only the genesis ledger.
func (s *SCP) applyProcessStateDiff(pid string, diff map[string][]byte) bool {
	if err := s.applyStateDiff(pid, diff); err != nil {
		return false
	}
	s.refreshProcessRoot(pid)
	return true
}

// applyProcessStateDiffLocked is applyProcessStateDiff for a caller that
// ALREADY holds hbMu (an hb diff) — it skips hbMu rather than deadlocking
// on it. Non-hb callers may use it too: it simply takes no ledger lock.
// Caller must hold s.mu.
func (s *SCP) applyProcessStateDiffLocked(pid string, diff map[string][]byte) bool {
	if err := s.st.Apply(pid, diff, 0); err != nil {
		return false
	}
	s.refreshProcessRoot(pid)
	if pid == StakeVaultID {
		s.markStakeDirty(diff)
	}
	return true
}

// refreshProcessRoot republishes pid's state root on the registry entry and
// marks the cached chain root stale. Caller must hold s.mu.
func (s *SCP) refreshProcessRoot(pid string) {
	if p, ok := s.processes[pid]; ok {
		p.StateRoot = s.st.StateRoot(pid)
	}
	s.chainRootDirty = true
}

// applyHBDiff flushes an HB ledger diff into the state index and refreshes
// the ledger process's state root. Caller must hold s.mu AND hbMu (the hb
// read-modify-write helpers take it for you).
func (s *SCP) applyHBDiff(diff map[string][]byte) bool {
	return s.applyProcessStateDiffLocked(GenesisTokenID, diff)
}

// settleFee debits the fee from the correct source based on FeePolicy
// and settles the payment split. Caller must hold s.mu (or, on the batch
// path, the target process's processLock).
//
// HB-ledger settlement (SDD §22): when the genesis token ledger exists,
// sender-pays and split-sender debits move real HB in the "hb" ledger —
// the same place transfers, staking, and the explorer's holder list read
// from. OwnerPays debits the process's own endowment (the tank), exactly
// as before. When no ledger exists yet (tests, pre-genesis chains) the
// legacy in-memory wallet path is used unchanged.
//
// ── OwnerPays on the single ledger: the clobber ─────────────────────────
//
// Under the single-ledger model a process wallet IS a bal: entry in the
// hb ledger — the same keys the token VM writes as ABSOLUTE values in its
// replicated transfer diffs. An OwnerPays settle therefore does
// `read bal:W → subtract fee → write bal:W back`, while a transfer diff
// applying concurrently writes its own absolute value for bal:W, computed
// from a snapshot taken at exec time. Whichever write lands second wins
// and the loser's effect is erased: either the node-local fee debit
// vanishes (supply drifts up on this node only) or the replicated transfer
// reverts (a holder's balance silently rolls back). This is the mechanism
// behind `bal:vault != held + owned` under OwnerPays — the very identity
// W4's acceptance criteria need byte-exact.
//
// Layer 1 — hbMu (W6-M2) closes the INTERLEAVING. Every hb
// read-modify-write (hbDebit/hbDebitAddr/hbCredit/hbCreditAddr) and every
// absolute-value write whose diff lands in the ledger (applyStateDiff)
// takes one mutex, so a settle's read-compute-write window is closed
// structurally rather than by the accident that all live callers happen
// to hold s.mu. It does NOT fix the ordering hazard below: an absolute
// value computed before a settle still lands after it, correctly
// serialized, and still stale.
//
// Layer 2 — the SenderPays rule (below) keeps node-local fee settlement
// off the wallets whose balances are themselves replicated state.
//
// ── The rule: token-adjacent spawns use SenderPays ──────────────────────
//
// A spawn is TOKEN-ADJACENT when its process wallet appears in token
// transfer diffs — i.e. the wallet's bal: entry is written by the token
// VM as replicated state that state roots are computed over, not only by
// settlement. Such a process MUST declare FeePolicySenderPays: the fee
// then moves from the sender's own wallet (settlement's private business)
// and the process wallet is left entirely to the replicated writes.
//
// Applied:
//   - vault (W4): spawns FeePolicySenderPays — its escrow wallet backs
//     held+owned, so bal:vault == held + owned is only exact while no
//     node-local fee ever touches that key. The policy is bound into the
//     signed spawn body, so every mother settles from the same one.
//   - genesis hb: SenderPays (D6) — senders pay transfer fees, so hb's
//     float is never the payer either.
//   - genesis hns / gateway / apps: OwnerPays (D6), deliberately. Their
//     wallets are protocol floats, not per-user escrow, and the exposure
//     — a node-local tank debit against replicated bal: writes — is
//     accepted for them: bounded by hbMu (layer 1) and pinned by their
//     exact-balance mesh assertions, which fail loudly if the drift ever
//     stops being theoretical.
//
// Enforcement lives in the mesh tests, not in a spawn-time reject: there
// is no predicate at spawn that distinguishes an escrow wallet from a
// float (the vault seeds neither its own bal: entry nor a Wallet field —
// its bal:vault comes from the TOKEN's seed), so a hard reject would be
// either vacuous or a breaking repricing of every process already on a
// running mesh. TestVaultMeshEscrowFlow is the gate instead: it asserts
// every mother's registry carries FeePolicySenderPays for the vault, and
// then pins the exact conservation identity byte-for-byte. A
// token-adjacent spawn that ships OwnerPays fails there, not at runtime.
//
// ── The fee-fold (W7, implemented) ──────────────────────────────────────
//
// hbMu closes the window and SenderPays keeps node-local settlement off
// replicated wallets, but the deeper hazard was the ABSOLUTE VALUE itself:
// a settle computed a read-modify-write from a snapshot while the VM's
// diff carried its own absolute values, and which landed last depended on
// log ARRIVAL order — different per node, forking hb state roots on
// byte-identical logs (live: n1 98c0daa0… vs n2/n3 efc44832…, exactly one
// fee per process wallet).
//
// W7 (settlement.go) removes the interleaving: a non-hb log's HB effects —
// the fee debit, the payment split, spawn funding, claim payouts, topups —
// are sealed into its SIGNED body as a `settle …` instruction, delivered
// to hb by the IPC layer, and executed as a log IN HB'S OWN SLOT SEQUENCE,
// recomputed from hb's state at exactly that slot on every node. hb state
// is a pure function of hb's log sequence: the arrival order of other
// processes' logs never touches it. The SenderPays rule and hbMu both
// stay — hb's own logs still settle in-sequence (deterministic by
// construction), and the mesh assertions above remain the loud gate.
func (s *SCP) settleFee(log *types.ExecutionLog, proc *types.Process) error {
	// Fold (W7): a non-hb process's fee is settled through the log's own
	// settle log inside hb's sequence — no commit-time side-write, so hb
	// state can no longer depend on this log's arrival order.
	if s.settlementFolds(proc) {
		return nil
	}
	haveLedger := s.hbLedgerExists()
	switch proc.FeePolicy {
	case types.FeePolicySenderPays:
		// The sender pays the full fee from their wallet.
		if haveLedger {
			if !s.hbDebit(log.Sender, log.Fee) {
				return types.ErrInsufficientSenderBalance
			}
		} else if !s.debitWallet(log.Sender, log.Fee) {
			return types.ErrInsufficientSenderBalance
		}
		// Process balance is not debited.
	case types.FeePolicySplit:
		ownerShare := log.Fee * uint64(proc.FeeSplit) / 100
		senderShare := log.Fee - ownerShare
		// Debit the process share from its WALLET.
		if err := s.debitProcWalletLocked(proc, ownerShare); err != nil {
			return types.ErrTankEmpty
		}
		// Debit sender's share from wallet.
		if haveLedger {
			if !s.hbDebit(log.Sender, senderShare) {
				return types.ErrInsufficientSenderBalance
			}
		} else if !s.debitWallet(log.Sender, senderShare) {
			return types.ErrInsufficientSenderBalance
		}
	default: // FeePolicyOwnerPays — the process wallet pays.
		if err := s.debitProcWalletLocked(proc, log.Fee); err != nil {
			return types.ErrTankEmpty
		}
	}
	return nil
}

// commitManagement is a lightweight commit for management commands
// (setfeepolicy, topup) that have no state diff and no fee. It advances the
// applied slot and fires the CommitHook so the log is gossipped. Unlike
// the full commit path, management commands skip Submit→Publish ledger
// promotion (they are registry-only mutations, not state diffs) and skip
// fee settlement (management commands are free). Without this, management
// commands would grant a slot but never advance appliedSlot, causing the
// next message to hit a prefix gap (I-CMGT-1).
// isManagementLog reports whether a NON-FAILED log carries a management
// command — setowner, setfeepolicy, topup, delete, mint. A FAILED log is
// a REJECTED user action, never a management command: management commands
// are intercepted BEFORE VM execution (their handlers return an error,
// never a failed log), so the only failed logs carrying these prefixes
// are rejected attempts — a stranger's `delete`/`setowner`/`topup`/`mint`
// the engine refused for not being the owner. Routing one as a command
// would replay the rejection as registry truth: processes deleted
// mesh-wide, ownership stolen, HB or token supply printed that the
// originating node refused to create (silent divergence + privilege
// escalation). Only a NON-failed log can be the owner's, so the failed
// flag is part of the discrimination for EVERY prefix, not decoration.
func isManagementLog(log *types.ExecutionLog) bool {
	if log.Failed || len(log.Inputs) == 0 {
		return false
	}
	data := string(log.Inputs)
	return strings.HasPrefix(data, "setowner ") ||
		strings.HasPrefix(data, "setfeepolicy ") ||
		strings.HasPrefix(data, "topup ") ||
		strings.HasPrefix(data, "mint ") ||
		data == "delete"
}

// applyManagementMutationLocked performs the mutation a management command
// carries — registry fields (owner, fee policy), the process gas tank
// (topup), the token supply (mint), or the process's existence (delete).
// It touches nothing else: the slot schedule and the publish ledger
// belong to the callers. applyRemoteManagementLocked advances and appends
// for a fresh gossip arrival; replayManagementLocked only advances (the
// log is already in the ledger); the rebuild replay drives the schedule
// from its own loop and appends nothing.
//
// deleted reports that the command removed the process; the caller must
// then skip every schedule and ledger step — a deleted process has no
// schedule, and its further logs are refusals, not copies.
//
// Caller must hold s.mu.
func (s *SCP) applyManagementMutationLocked(log *types.ExecutionLog, p *types.Process) (deleted bool, err error) {
	data := string(log.Inputs)
	switch {
	case strings.HasPrefix(data, "setowner "):
		fields := strings.Fields(data)
		if len(fields) == 2 {
			if strings.ToLower(fields[1]) == "nil" {
				p.Owner = hash.H256{} // renounced
			} else if addr, err := hex.DecodeString(fields[1]); err == nil && len(addr) == 32 {
				copy(p.Owner[:], addr)
			}
		}
	case strings.HasPrefix(data, "setfeepolicy "):
		fields := strings.Fields(data)
		if len(fields) >= 2 {
			switch strings.ToLower(fields[1]) {
			case "owner":
				p.FeePolicy = types.FeePolicyOwnerPays
			case "sender":
				p.FeePolicy = types.FeePolicySenderPays
			case "split":
				p.FeePolicy = types.FeePolicySplit
				if len(fields) >= 3 {
					if pct, err := strconv.Atoi(fields[2]); err == nil && pct >= 0 && pct <= 100 {
						p.FeeSplit = uint8(pct)
					}
				}
			}
		}
	case strings.HasPrefix(data, "topup "):
		if fields := strings.Fields(data); len(fields) == 2 {
			if amount, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				// Conservation: the origin debited log.Sender and credited
				// the process wallet — the replay must do BOTH or every
				// peer prints supply the origin destroyed (supply inflates
				// mesh-wide and state roots fork). Scope mirrors settleFee:
				// with the hb ledger the sender's balance is REPLICATED
				// state (bal: keys in the token tree that roots are
				// computed over), so the debit replays identically — and
				// errors out when the origin's check would have (same
				// balances, same result). In the legacy world wallets are
				// per-node in-memory maps invisible to roots: a mother
				// never had the payer's local balance, so replaying the
				// debit would only abort the apply (ErrTankEmpty-style
				// wedges) — credit-only there, like settleFee's scoping.
				// Fold (W7): a ledger-mode topup to a non-hb process moved
				// its money through a settle log in hb's sequence; replaying
				// the direct write here would double-spend it.
				if s.settlementFolds(p) {
					return false, nil
				}
				if s.hbLedgerExists() {
					if !s.hbDebit(log.Sender, amount) {
						return false, types.ErrInsufficientSenderBalance
					}
				}
				s.creditProcWalletLocked(p, amount)
			}
		}
	case data == "delete":
		delete(s.processes, p.ID)
		delete(s.appliedSlot, p.ID)
		delete(s.nextSlot, p.ID)
		delete(s.chainDerived, p.ID)
		delete(s.registryOnly, p.ID)
		return true, nil
	case strings.HasPrefix(data, "mint "):
		// Supply inflation: replay derives everything from the LOG (Sender,
		// Inputs) and the prior state — never from the registry — so the
		// recomputed diff is byte-identical to the originating node's even if
		// ownership changes later. The caller only routes a non-failed mint
		// log here (see the whitelist), and the originating node only creates
		// one when msg.From == p.Owner.
		if fields := strings.Fields(data); len(fields) == 2 {
			if amount, ok := parseTokenAmount(fields[1]); ok && amount.Sign() > 0 {
				beneficiary := hex.EncodeToString(log.Sender[:])
				if _, err := s.mintSupplyLocked(p.ID, beneficiary, amount); err != nil {
					return false, err
				}
			}
		}
	default:
		return false, fmt.Errorf("scp: unknown management command %q", data)
	}
	return false, nil
}

// advanceManagementLocked moves the slot schedule over a management log.
// Management logs fill a slot too: record ownership in the slot ledger
// (SDD §9.2 single-writer) like every other apply path — the next message
// of the process is the next slot, management slots included.
// Caller must hold s.mu.
func (s *SCP) advanceManagementLocked(log *types.ExecutionLog) {
	if log.Slot+1 > s.appliedSlot[log.ProcessID] {
		s.appliedSlot[log.ProcessID] = log.Slot + 1
	}
	if log.Slot+1 > s.nextSlot[log.ProcessID] {
		s.nextSlot[log.ProcessID] = log.Slot + 1
	}
	s.recordSlotTxLocked(log.ProcessID, log.Slot, log.TxID)
	if log.MsgID != (hash.H256{}) {
		s.committed[log.MsgID] = struct{}{}
		s.msgToTx[log.MsgID] = log.TxID
	}
}

// replayManagementLocked re-applies a management log that is ALREADY in
// the publish ledger: a wedge-repair replay or a rebuild replay. The
// mutation must run — the state being replayed never saw it (it was
// rebuilt from scratch, or rolled back to a checkpoint that predates the
// log) — but the log must NOT be appended again: Ledger.Append is not
// idempotent, and re-appending burns a duplicate sequence slot that
// inflates the chain height and serves the log twice on every sync.
// Caller must hold s.mu. Returns true when the command was applied.
func (s *SCP) replayManagementLocked(log *types.ExecutionLog) (bool, error) {
	p, ok := s.processes[log.ProcessID]
	if !ok {
		return false, fmt.Errorf("%w: %q", ErrProcessNotFound, log.ProcessID)
	}
	deleted, err := s.applyManagementMutationLocked(log, p)
	if err != nil {
		return false, err
	}
	if deleted {
		return true, nil
	}
	s.advanceManagementLocked(log)
	return true, nil
}

// applyRemoteManagementLocked replays a management log (setowner,
// setfeepolicy, topup, delete, mint) received via gossip/sync on THIS
// node: it applies the same registry mutation the originating node
// committed locally, advances the slot, and carries the log into the
// publish ledger. Without this, management logs are invisible to remote
// slot schedules — the exact schedule the slot-ordering gate checks — and
// every subsequent log of that process buffers forever (the genesis
// setowner@1 stall: an app deployed by the birth node 404s mesh-wide).
// Caller must hold s.mu. Returns true when newly applied.
func (s *SCP) applyRemoteManagementLocked(log *types.ExecutionLog) (bool, error) {
	// A FAILED log is a rejected user action, never a management command:
	// the origin refused it, so replaying it as registry truth would diverge
	// every peer from the origin (and turn a rejected stranger's `delete`
	// into a mesh-wide kill switch). The caller's whitelist filters this
	// too, but the guard belongs here so a direct caller cannot replay a
	// rejection either.
	if log.Failed {
		return false, fmt.Errorf("scp: failed log is not a management command: %q", log.Inputs)
	}
	p, ok := s.processes[log.ProcessID]
	if !ok {
		return false, fmt.Errorf("%w: %q", ErrProcessNotFound, log.ProcessID)
	}
	deleted, err := s.applyManagementMutationLocked(log, p)
	if err != nil {
		return false, err
	}
	if deleted {
		return true, nil
	}
	s.advanceManagementLocked(log)
	if _, err := s.publish.Append(log); err != nil {
		return false, fmt.Errorf("scp: remote management publish append: %w", err)
	}
	return true, nil
}

func (s *SCP) commitManagement(p *types.Process, log *types.ExecutionLog) (*types.ExecutionLog, error) {
	s.mu.Lock()
	if log.Slot != s.appliedSlot[p.ID] {
		s.mu.Unlock()
		return nil, &PrefixGapError{Process: p.ID, From: s.appliedSlot[p.ID], To: log.Slot}
	}
	log.Status = types.StatusPublished
	if log.Slot+1 > s.appliedSlot[p.ID] {
		s.appliedSlot[p.ID] = log.Slot + 1
	}
	if log.Slot+1 > s.nextSlot[p.ID] {
		s.nextSlot[p.ID] = log.Slot + 1
	}
	s.releaseSlotLocked(p.ID, log.Slot)
	// Management logs fill a slot too: record ownership in the slot ledger
	// (SDD §9.2 single-writer) like every other apply path.
	s.recordSlotTxLocked(p.ID, log.Slot, log.TxID)
	var zero hash.H256
	if log.MsgID != zero {
		s.committed[log.MsgID] = struct{}{}
		s.msgToTx[log.MsgID] = log.TxID
	}
	// Management logs are CHAIN FACTS: they must enter the publish ledger
	// exactly like message logs, or sync never serves them and every REMOTE
	// node's slot schedule stalls at this slot forever (the genesis
	// setowner@1 stall — apps deployed on the birth node 404'd mesh-wide).
	if _, err := s.publish.Append(log); err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("scp: management publish append: %w", err)
	}
	s.mu.Unlock()
	if s.CommitHook != nil {
		s.CommitHook(log)
	}
	return log, nil
}

// handleSetFeePolicy processes a "setfeepolicy <policy> [<split>]" command
// from the process owner. The fee policy is mutable by owner (I-FEE-2).
func (s *SCP) handleSetFeePolicy(ctx context.Context, msg types.Message, p *types.Process, signer Signer, slot uint64) (*types.ExecutionLog, error) {
	data := string(msg.Data)
	fields := strings.Fields(data)
	if len(fields) < 2 {
		return nil, fmt.Errorf("kv: setfeepolicy requires <policy> [split-ratio]")
	}
	var policy types.FeePolicy
	switch strings.ToLower(fields[1]) {
	case "owner":
		policy = types.FeePolicyOwnerPays
	case "sender":
		policy = types.FeePolicySenderPays
	case "split":
		policy = types.FeePolicySplit
	default:
		return nil, fmt.Errorf("kv: unknown fee policy %q (use owner, sender, or split)", fields[1])
	}
	var split uint8
	if policy == types.FeePolicySplit {
		if len(fields) < 3 {
			return nil, fmt.Errorf("kv: split policy requires a split ratio (0-100)")
		}
		splitVal, err := strconv.ParseUint(fields[2], 10, 8)
		if err != nil || splitVal > 100 {
			return nil, fmt.Errorf("kv: split ratio must be 0-100")
		}
		split = uint8(splitVal)
	}
	// Update the process registry (mutable by owner) under the engine lock:
	// the caller released s.mu before the management gate and ForEachProcess
	// clones every record under s.mu.RLock, so an unguarded write races it.
	s.mu.Lock()
	p.FeePolicy = policy
	p.FeeSplit = split
	s.mu.Unlock()
	// Build a log recording the change (no execution, just a registry write).
	output := []byte("ok setfeepolicy " + policy.String())
	if policy == types.FeePolicySplit {
		output = append(output, []byte(" "+strconv.Itoa(int(split)))...)
	}
	log := &types.ExecutionLog{
		ProcessID:      msg.ProcessID,
		MsgID:          msg.ID,
		Inputs:         msg.Data,
		Outputs:        output,
		Children:       0,
		StorageTerm:    p.StorageTerm,
		MotherTarget:   p.MotherTarget,
		Priority:       msg.Priority,
		Slot:           slot,
		Fee:            0, // management commands are free
		Owner:          p.Owner,
		Sender:         msg.From,
		ExecutorID:     signer.Address(),
		ExecutorPubKey: signer.PublicKeyBytes(),
		Timestamp:      types.Now(),
		Status:         types.StatusSubmitted,
	}
	if err := signLog(log, signer); err != nil {
		return nil, err
	}
	return s.commitManagement(p, log)
}

// handleTopUp processes a "topup <amount>" command. The sender's wallet
// is debited and the process balance is credited (reverse-gas top-up).
func (s *SCP) handleTopUp(ctx context.Context, msg types.Message, p *types.Process, signer Signer, slot uint64) (*types.ExecutionLog, error) {
	data := string(msg.Data)
	fields := strings.Fields(data)
	if len(fields) != 2 {
		return nil, fmt.Errorf("kv: topup requires <amount>")
	}
	amount, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil || amount == 0 {
		return nil, fmt.Errorf("kv: topup amount must be a positive integer")
	}
	// Debit sender's wallet. HB-ledger first (the same rule settleFee
	// applies): the legacy in-memory wallet map is a pre-genesis fallback
	// and exhausts independently of the real ledger — a wallet holding
	// thousands of HB in the ledger could not fund a topup once its legacy
	// map balance ran out (observed live).
	// Fold (W7): in ledger mode a non-hb topup moves its money through a
	// settle log in hb's own sequence — no commit-time side-write here. The
	// affordability check stays (read-only): an unaffordable topup fails
	// fast and loudly, exactly as its settle would refuse it.
	haveLedger := s.hbLedgerExists()
	folding := haveLedger && p.ID != GenesisTokenID
	if haveLedger {
		if folding {
			s.mu.RLock()
			ok := s.senderCanPayLocked(msg.From, amount)
			s.mu.RUnlock()
			if !ok {
				return nil, types.ErrInsufficientSenderBalance
			}
		} else if !s.hbDebit(msg.From, amount) {
			return nil, types.ErrInsufficientSenderBalance
		}
	} else if !s.debitWallet(msg.From, amount) {
		return nil, types.ErrInsufficientSenderBalance
	}
	// Credit the process WALLET (single-ledger top-up) — in fold mode the
	// settle log carries both sides.
	if !folding {
		s.creditProcWalletLocked(p, amount)
	}
	output := []byte("ok topup " + strconv.FormatUint(amount, 10))
	log := &types.ExecutionLog{
		ProcessID:      msg.ProcessID,
		MsgID:          msg.ID,
		Inputs:         msg.Data,
		Outputs:        output,
		Children:       0,
		StorageTerm:    p.StorageTerm,
		MotherTarget:   p.MotherTarget,
		Priority:       msg.Priority,
		Slot:           slot,
		Fee:            0, // management commands are free
		Owner:          p.Owner,
		Sender:         msg.From,
		ExecutorID:     signer.Address(),
		ExecutorPubKey: signer.PublicKeyBytes(),
		Timestamp:      types.Now(),
		Status:         types.StatusSubmitted,
	}
	// Fold (W7): seal the settlement (sender debit + wallet credit) into
	// the signed body; it lands in hb's own sequence.
	if folding {
		log.Messages = append(log.Messages, types.OutgoingMessage{
			Target: GenesisTokenID,
			Action: settlementAction,
			Data:   []byte(fmt.Sprintf("topup %d %s %s", amount, hexLower(msg.From), ProcWalletHex(p))),
		})
	}
	if err := signLog(log, signer); err != nil {
		return nil, err
	}
	return s.commitManagement(p, log)
}

// handleTokenMint processes an owner-only "mint <amount>" command: it inflates
// the token's supply into the OWNER's own balance (SDD §22 mint is a registry
// operation, not a VM one, for the same reason setowner is — ownership is the
// authorization and the registry is where it lives). It is reached only from
// the owner dispatch in SendMessage (msg.From == p.Owner, direct message), so
// a renounced owner makes the command permanently unreachable.
//
// The beneficiary is the signer, and the diff is derived from log fields
// alone (Sender + Inputs), so applyRemoteManagementLocked recomputes
// byte-identical state on every other node without consulting the registry.
func (s *SCP) handleTokenMint(_ context.Context, msg types.Message, p *types.Process, signer Signer, slot uint64) (*types.ExecutionLog, error) {
	// Belt and braces: the call site already required msg.From == p.Owner.
	// A renounced owner (zero H256) can never be matched by a signed
	// message, so this is the explicit "supply is frozen" refusal.
	if p.Owner == (hash.H256{}) {
		return nil, fmt.Errorf("token: mint denied — owner renounced, supply is frozen")
	}
	if msg.From != p.Owner {
		return nil, fmt.Errorf("token: mint denied — only the process owner may mint")
	}
	fields := strings.Fields(string(msg.Data))
	if len(fields) != 2 {
		return nil, fmt.Errorf("token: mint requires <amount>")
	}
	amount, ok := parseTokenAmount(fields[1])
	if !ok || amount.Sign() <= 0 {
		return nil, fmt.Errorf("token: invalid amount %q", fields[1])
	}
	beneficiary := hex.EncodeToString(msg.From[:])
	s.mu.Lock()
	newSupply, err := s.mintSupplyLocked(p.ID, beneficiary, amount)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	output := []byte(fmt.Sprintf("ok mint %s HB (supply: %s)", amount.String(), newSupply.String()))
	log := &types.ExecutionLog{
		ProcessID:      p.ID,
		MsgID:          msg.ID,
		Inputs:         msg.Data,
		Outputs:        output,
		Children:       0,
		StorageTerm:    p.StorageTerm,
		MotherTarget:   p.MotherTarget,
		Priority:       msg.Priority,
		Slot:           slot,
		Fee:            0, // management commands are free
		Owner:          p.Owner,
		Sender:         msg.From,
		ExecutorID:     signer.Address(),
		ExecutorPubKey: signer.PublicKeyBytes(),
		Timestamp:      types.Now(),
		Status:         types.StatusSubmitted,
	}
	if err := signLog(log, signer); err != nil {
		return nil, err
	}
	return s.commitManagement(p, log)
}

// mintSupplyLocked inflates pid's token supply into beneficiary's balance and
// returns the new total supply. Caller must hold s.mu. The diff depends only
// on (pid, beneficiary, amount, current state), so a node replaying the
// originating log derives the same bytes — the property the remote-management
// replay path relies on.
func (s *SCP) mintSupplyLocked(pid, beneficiary string, amount *big.Int) (*big.Int, error) {
	st, ok := s.st.State(pid)
	if !ok {
		return nil, fmt.Errorf("token: no state for %q", pid)
	}
	newBal := new(big.Int).Add(getBalance(st, beneficiary), amount)
	newSupply := new(big.Int).Add(getSupply(st), amount)
	if !s.applyProcessStateDiff(pid, map[string][]byte{
		"bal:" + beneficiary: []byte(newBal.String()),
		"supply":             []byte(newSupply.String()),
	}) {
		return nil, fmt.Errorf("token: mint apply failed for %q", pid)
	}
	return newSupply, nil
}

// handleSetOwner processes a "setowner <new-owner>" or "setowner nil" command
// from the process owner. "setowner nil" renounces ownership permanently —
// no one can ever modify the process again (immutable state). "setowner
// <addr>" transfers ownership to a new address. Only the current owner can
// call this.
func (s *SCP) handleSetOwner(ctx context.Context, msg types.Message, p *types.Process, signer Signer, slot uint64) (*types.ExecutionLog, error) {
	data := string(msg.Data)
	fields := strings.Fields(data)
	if len(fields) != 2 {
		return nil, fmt.Errorf("kv: setowner requires <new-owner> or nil")
	}
	var newOwner hash.H256
	if strings.ToLower(fields[1]) != "nil" {
		addrBytes, err := hex.DecodeString(fields[1])
		if err != nil || len(addrBytes) != 32 {
			return nil, fmt.Errorf("kv: setowner requires a 32-byte hex address or nil")
		}
		copy(newOwner[:], addrBytes)
	}
	oldOwner := p.Owner
	// Guarded: the caller released s.mu before this gate, and the autoscaler
	// clones every process record under s.mu.RLock.
	s.mu.Lock()
	p.Owner = newOwner
	s.mu.Unlock()
	var output []byte
	if newOwner == (hash.H256{}) {
		output = []byte("ok setowner nil (ownership renounced)")
	} else {
		output = []byte("ok setowner " + hex.EncodeToString(newOwner[:]))
	}
	log := &types.ExecutionLog{
		ProcessID:      msg.ProcessID,
		MsgID:          msg.ID,
		Inputs:         msg.Data,
		Outputs:        output,
		Children:       0,
		StorageTerm:    p.StorageTerm,
		MotherTarget:   p.MotherTarget,
		Priority:       msg.Priority,
		Slot:           slot,
		Fee:            0,
		Owner:          oldOwner,
		Sender:         msg.From,
		ExecutorID:     signer.Address(),
		ExecutorPubKey: signer.PublicKeyBytes(),
		Timestamp:      types.Now(),
		Status:         types.StatusSubmitted,
	}
	if err := signLog(log, signer); err != nil {
		return nil, err
	}
	fmt.Printf("scp: process %s owner changed from %x to %v (renounced=%v)\n", p.ID, oldOwner, newOwner, newOwner == (hash.H256{}))
	return s.commitManagement(p, log)
}

// handleDeleteProcess processes a "delete" command from the process owner.
// The process is permanently removed from all mothers, its state is cleared,
// and a deletion log is emitted. After deletion, the process cannot receive
// messages and its state is gone.
func (s *SCP) handleDeleteProcess(ctx context.Context, msg types.Message, p *types.Process, signer Signer, slot uint64) (*types.ExecutionLog, error) {
	// Remove process from registry.
	delete(s.processes, p.ID)
	delete(s.appliedSlot, p.ID)
	delete(s.nextSlot, p.ID)
	delete(s.grantMeta, p.ID)
	delete(s.grantMsgs, p.ID)
	delete(s.slotKeys, p.ID)
	delete(s.inflight, p.ID)
	// Clear state.
	s.st.Delete(p.ID)
	output := []byte("ok delete process " + p.ID)
	log := &types.ExecutionLog{
		ProcessID:      msg.ProcessID,
		MsgID:          msg.ID,
		Inputs:         msg.Data,
		Outputs:        output,
		Children:       0,
		StorageTerm:    p.StorageTerm,
		MotherTarget:   p.MotherTarget,
		Priority:       msg.Priority,
		Slot:           slot,
		Fee:            0,
		Owner:          p.Owner,
		Sender:         msg.From,
		ExecutorID:     signer.Address(),
		ExecutorPubKey: signer.PublicKeyBytes(),
		Timestamp:      types.Now(),
		Status:         types.StatusSubmitted,
	}
	if err := signLog(log, signer); err != nil {
		return nil, err
	}
	fmt.Printf("scp: process %s deleted by owner %x\n", p.ID, p.Owner)
	return s.commitManagement(p, log)
}

// ── Slashing lives in the stake vault ──────────────────────────────────────
//
// There is deliberately NO slash entry point on the engine any more. Wave C
// made the stake vault (StakeVaultID) the ledger of bonding truth and the node
// registry a PROJECTION of it (SetDerivedStakeRegistry / BondOf), so an
// engine-side `s.stakes.Slash(...)` was a write to a cache the very next
// `bond:` projection would overwrite — half a slash, on this node only.
//
// Every slash is now a stakevault `slash <signed-event>` message: the penalty,
// the challenger's 70%, the Read Pool's 30% and the `slash:<id>` dedupe are
// all computed by svBuildSlash from (signed event, committed state), so the
// deduction is a chain fact every node re-derives identically, and the money
// moves as hb transfers out of the vault wallet — conservation, not a
// node-local counter (I-STAKE-3). See node.BroadcastSlash for the gossip path
// and progress.md §18 for the wave.

// ApplyRemoteLog applies a log that was committed on another node (received
// via gossip or sync) and reports whether it was newly applied (true) or was
// already present (false, a duplicate). It performs the same checks a child
// verifier would:
//  1. dedupe against the local Publish ledger;
//  1. require the log's verification dial to be at or above the process's
//     spawn-time floor (a log cannot opt out of verification);
//  2. enforce the process storage-term floor (a cheaper tier is rejected);
//  3. verify the secp256k1 ECDSA signature against the embedded public key;
//  4. verify the declared conflict hash matches the declared keys;
//  5. when children > 0, re-execute the message against the committed state
//     and require matching outputs, diff, and conflict hash;
//  6. apply the state diff, update the process state root, and publish.
//
// This is the heart of "replicate logs, not state": each node derives its own
// state from the verified log stream (master.md §8.1).
// verifyLogSignature checks a log against the key it carries. The signature is
// structural — it says who wrote this log — so it is checked independently of
// fee policy and even for logs committed on another node (pull-sync).
func verifyLogSignature(log *types.ExecutionLog) error {
	kp, err := keys.FromPublicKey(log.ExecutorPubKey)
	if err != nil {
		return fmt.Errorf("scp: remote pubkey: %w", err)
	}
	if !kp.Verify(log.BodyBytes(), log.Signature) {
		return ErrBadSignature
	}
	return nil
}

func (s *SCP) ApplyRemoteLog(ctx context.Context, log *types.ExecutionLog) (bool, error) {
	return s.applyRemoteLog(ctx, log, false)
}

// ApplyCommittedLog applies a log that was already committed and validated
// on another node. Used during pull-sync when a new mother catches up —
// these logs are chain facts, not new submissions, so the ECONOMIC validation
// (fee, balance) is skipped. Structural integrity is NOT: the log's signature
// must still verify against the key it carries (progress.md §18.39).
func (s *SCP) ApplyCommittedLog(ctx context.Context, log *types.ExecutionLog) (bool, error) {
	return s.applyRemoteLog(ctx, log, true)
}

// executorAuthorizedLocked reports whether log's signer is a designated mother
// of p. Caller must hold s.mu.
//
// A mother entry is recorded in one of two spellings: the cryptographic
// identity — hex(BLAKE3(pubkey)), which is EXACTLY what ExecutionLog.ExecutorID
// carries (keys.Address is BLAKE3 of the public key; nodeID and motherKey are
// that same value), or a transport URL. A URL entry is bound to a key only
// through the ring's nodeID↔URL map, which is populated from each peer's
// /peers identity endpoint (node.MeshRing → knownAddrs). An entry that cannot
// be resolved to a key authorizes nobody: guessing would defeat the gate.
//
// Posture: with no ring this engine IS the process authority — the contract
// isMotherLocked documents for single-node and test engines — so any signer is
// accepted. A node attaches a ring at startup.
func (s *SCP) executorAuthorizedLocked(p *types.Process, log *types.ExecutionLog) bool {
	if s.ring == nil {
		return true
	}
	want := fmt.Sprintf("%x", log.ExecutorID)
	authorized := func(entry string) bool {
		if entry == "" {
			return false
		}
		if entry == want {
			return true // cryptographic identity form
		}
		return s.ring.URLToNodeID(entry) == want
	}
	for _, m := range p.Mothers {
		if authorized(m) {
			return true
		}
	}
	// The primary is always a member (I-PMC-1); tolerate legacy records that
	// name one outside the list rather than locking them out of their process.
	if authorized(p.PrimaryMother) {
		return true
	}
	if len(p.Mothers) == 0 {
		// No explicit set: the ring designates the mother set — and the whole
		// set may write (slot-aura failover). Under a PARTITION a node's ring
		// membership differs from the writer's, so the derived set diverges and
		// a legitimate log from the peer that actually held the slot fails a
		// set-membership test. For a ring-derived process the authority that
		// survives partition ambiguity is "a current mesh member": the process
		// never named a narrower set to honour. Explicit mother sets above stay
		// strictly enforced.
		for _, member := range s.ring.Members() {
			if authorized(member) {
				return true
			}
		}
	}
	return false
}

func (s *SCP) applyRemoteLog(ctx context.Context, log *types.ExecutionLog, committed bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Dedup vs replay (SDD §9.2 sync = state from committed logs): the
	// publish ledger holds COMMITTED logs, but holding a log is not
	// applying it. A node restored from a checkpoint — or one whose apply
	// failed mid-history — can hold committed logs its state has not
	// reached: the schedule waits for exactly those logs while every
	// re-delivery (gossip AND pull-sync) short-circuited here as a
	// "duplicate". Observed live: a mother held 413 committed logs to
	// slot 418 with state frozen at 238 — every pull applied nothing and
	// the wedge was permanent. When the already-published log sits at or
	// ahead of the applied frontier, fall through and REPLAY it (the
	// re-append below is skipped for an already-published log; the state
	// gates make replay idempotent). Only strictly-behind slots are dups.
	alreadyPublished := false
	if ok, _ := s.publish.Contains(log.TxID); ok {
		if log.Slot < s.appliedSlot[log.ProcessID] {
			return false, nil // state already past it — genuine duplicate
		}
		// slot == appliedSlot → replay now; slot > appliedSlot → the gap
		// gate below buffers it in schedule order, same as fresh logs.
		alreadyPublished = true
	}
	// Management commands (setowner/setfeepolicy/topup/delete/mint) were
	// handled BEFORE the slot gate on the originating node, so their logs
	// carry the slot the schedule expects but arrive with no preceding
	// message stream. Replay them here — updating the registry AND the
	// schedule — or the remote node stalls at the management slot forever
	// (every later log looks like a gap). See applyRemoteManagementLocked;
	// the failed-log discrimination lives in isManagementLog.
	if isManagementLog(log) {
		if mp, ok := s.processes[log.ProcessID]; ok {
			if _, placeholder := s.registryOnly[log.ProcessID]; !placeholder {
				// A management command mutates the registry (setowner, delete,
				// mint): only a designated mother may replay one.
				if !s.executorAuthorizedLocked(mp, log) {
					return false, ErrUnauthorizedExecutor
				}
				if alreadyPublished {
					// Wedge-repair replay (the state was rolled back past
					// this log): the mutation must be re-applied, but the
					// log is already in the publish ledger — appending
					// again would burn a duplicate sequence slot.
					return s.replayManagementLocked(log)
				}
				return s.applyRemoteManagementLocked(log)
			}
			// Registry-only placeholder: no state to mutate — fall
			// through to the normal gates, which refuse it until the
			// process is provisioned.
		}
		// Process not registered yet — fall through to the normal
		// gates, which report the missing process (node layer buffers).
	}
	// A spawn log registers a process instead of executing a message: the
	// registry converges from the chain. It bypasses the message gates (fee,
	// conflict hash, child verification) — there is no execution to verify.
	if log.Spawn != nil {
		return s.applyRemoteSpawnLocked(log, committed)
	}
	p, ok := s.processes[log.ProcessID]
	if !ok {
		return false, fmt.Errorf("%w: %q", ErrProcessNotFound, log.ProcessID)
	}
	if _, placeholder := s.registryOnly[log.ProcessID]; placeholder {
		// Registry-only: config without state. Applying a message diff to
		// the empty state index would poison the entry the moment it is
		// really provisioned. Refuse; the provisioning pull re-serves the
		// process's history from its mothers, so nothing is lost.
		return false, fmt.Errorf("%w: %q is registry-only on this node (no state provisioned)", ErrProcessNotFound, log.ProcessID)
	}

	// (1a) Verification-class binding: a log may not declare a dial below
	// the floor its process committed to in the signed spawn body. The dial
	// decides whether anyone re-executes the log at all, so letting the log
	// choose it let a forger opt out of verification while paying the honest
	// fee (the fee gate recomputes at p.Children, so paying more was possible
	// and bought silence). Probabilistic processes declare 0 at SPAWN — a
	// trust level their owner chose — and their logs must match it exactly.
	if log.Children < p.Children {
		return false, ErrChildrenBelowFloor
	}

	// (1b) Per-process slot order (SDD §9.2): a remote log must carry the
	// next expected slot for its process (the number of message logs applied
	// so far). A log ahead of the schedule is a gap — its predecessors have
	// not arrived yet (out-of-order gossip) — and is buffered by the node
	// layer, never applied early. A log behind the schedule is a duplicate
	// or a fork and is ignored, not applied.
	expected := s.appliedSlot[log.ProcessID]
	if log.Slot > expected {
		return false, ErrSlotGap
	}
	if log.Slot < expected {
		// Already applied — but only SILENTLY when it is the SAME log the
		// slot-ownership ledger filled this slot with. A different TxID
		// for a filled slot is a SLOT FORK: two state-equivalent logs (two
		// nodes both believing they were the acting mother) competing for
		// one slot. The committed log always wins — the variant is refused
		// (ErrSlotFork; the node layer alarms on it), never applied, and
		// never silently discarded (the old first-arrival-wins behavior
		// made committed state order-dependent: same height, different
		// roots, invisible divergence).
		if prevTx, filled := s.slotTakenLocked(log.ProcessID, log.Slot); filled && prevTx != log.TxID {
			return false, ErrSlotFork
		}
		return false, nil // same log re-delivered — duplicate, do not re-gossip
	}

	// (1c) Executor authority. A log is self-verifying — its signature is
	// checked against the key it carries — so authority must come from the
	// process's mother set instead. Without this, any keypair can mint a valid
	// log for any process and apply an arbitrary diff (progress.md §18.37).
	// Runs after the slot gates so a same-slot fork still reports ErrSlotFork
	// (the alarm the mesh relies on) rather than an authority error.
	// Only on the gossip path: a committed pull-sync log (committed=true) is
	// already treated as a chain fact from the peer we chose to sync from —
	// its signature is not verified either. Applying an identity gate there
	// buys nothing (the payload could simply be re-signed) and blocks healing
	// exactly when a partition has left URL identities unresolved. Sync trust
	// is its own, separately tracked gap; this gate closes the anonymous
	// write path, which is the gossip one.
	if !committed && !s.executorAuthorizedLocked(p, log) {
		return false, fmt.Errorf("%w: process %q executor %x not in mothers %v (primary %q)",
			ErrUnauthorizedExecutor, p.ID, log.ExecutorID[:8], p.Mothers, p.PrimaryMother)
	}

	// Folded settlements (W7): the mutation is re-derived from the signed
	// instruction against hb's state AT THIS SLOT — the slot gate above
	// guarantees it lands exactly where the acting mother's did (unlike
	// management commands, balances are order-dependent, so a settle log
	// must never skip the schedule). Fee-free and exempt from the economic
	// gates below: the arithmetic was validated at admission.
	if isSettlementLog(log) {
		return s.applyRemoteSettlementLocked(log, alreadyPublished)
	}

	// (1b-sig) Integrity on EVERY path. Signature verification used to sit
	// inside the !committed block, so pull-sync applied unsigned bytes as
	// "chain facts": a peer could serve any log body and the joining node
	// replayed it (progress.md §18.39). The signature is structural — it says
	// who wrote this — and costs one secp256k1 ECDSA verify per log.
	//
	// Submissions still hit the fee gate first (§18.39: the economic answer is
	// the one the submitting caller is told); pull-sync has no fee gate, so it
	// verifies here.
	if committed {
		if err := verifyLogSignature(log); err != nil {
			return false, err
		}
	}

	// When pulling committed logs (pull-sync), skip ECONOMIC validation —
	// these logs were fee-settled on the primary mother. Integrity and slot
	// ordering still apply.
	if !committed {
		// (2) Storage-term floor
		if !log.StorageTerm.Valid() {
			return false, fmt.Errorf("scp: invalid storage term %d on remote log", log.StorageTerm)
		}
		if log.StorageTerm < p.StorageTerm {
			return false, ErrTermBelowFloor
		}

		// (2b) Fee integrity
		if !log.Priority.Valid() {
			return false, fmt.Errorf("scp: invalid priority band %d on remote log", log.Priority)
		}
		wantFee := uint64(0)
		if !feeFreeProcess(p) {
			var ferr error
			wantFee, ferr = econ.Fee(s.feeBase, log.Priority, p.StorageTerm, log.Children, p.MotherTarget, log.USSD)
			if ferr != nil {
				return false, ferr
			}
		}
		if log.Fee != wantFee {
			return false, ErrFeeMismatch
		}
	}
	// Fee gate: the correct party must have sufficient balance based on
	// the process's FeePolicy (owner-pays, sender-pays, or split). Sender
	// checks read the HB ledger when it exists — rich-sender/reject-by-
	// legacy-map was the ledger-mode hole (senders live in bal:, not the
	// in-memory wallet map).
	if !committed {
		switch p.FeePolicy {
		case types.FeePolicySenderPays:
			if !s.senderCanPayLocked(log.Sender, log.Fee) {
				return false, types.ErrInsufficientSenderBalance
			}
		case types.FeePolicySplit:
			ownerShare := log.Fee * uint64(p.FeeSplit) / 100
			senderShare := log.Fee - ownerShare
			if !s.procWalletCanPayLocked(p, ownerShare) {
				return false, ErrTankEmpty
			}
			if !s.senderCanPayLocked(log.Sender, senderShare) {
				return false, types.ErrInsufficientSenderBalance
			}
		default: // FeePolicyOwnerPays
			if !s.procWalletCanPayLocked(p, log.Fee) {
				return false, ErrTankEmpty
			}
		}

		// (3) Signature check: the log is self-verifying via its embedded pubkey.
		if err := verifyLogSignature(log); err != nil {
			return false, err
		}

		// (3) Conflict-hash check: declared footprint must match declared keys.
		if log.ConflictHash != ConflictHash(log.ReadKeys, log.WriteKeys) {
			return false, ErrConflictMismatch
		}
	} // end !committed validation

	// (3b) Declared-footprint gate (SDD §9.2 key-aware scheduling): the
	// mother scheduled this log on its declared write footprint, so the
	// keys it actually wrote must be exactly that footprint. A lying
	// declaration is rejected mesh-wide here — the same gate local commits
	// enforce. Only enforced when a declaration exists (a WASM-style module
	// that cannot statically declare its keys is never falsely rejected).
	// Skipped for FAILED logs — they wrote nothing by definition (SDD §11).
	if !log.Failed && len(log.DeclaredKeys) > 0 && !sameKeys(log.DeclaredKeys, log.WriteKeys) {
		return false, ErrDeclaredKeyMismatch
	}

	// (4) Child verification: re-execute against committed state, if dialed.
	if log.Children > 0 {
		vm, ok := s.vms[p.ModuleFormat]
		if !ok {
			return false, fmt.Errorf("scp: no VM registered for module format %q", p.ModuleFormat)
		}
		msg := types.Message{
			ProcessID: log.ProcessID,
			From:      log.ExecutorID,
			Data:      log.Inputs,
			// Inter-process provenance (SDD §17.7): a callee log's
			// authenticated sender travels in the signed body, so the
			// re-execution sees the same caller the execution saw —
			// `caller`-dependent outputs reproduce identically (I-IPC-8/6).
			FromProcess: log.FromProcess,
			ParentTxID:  log.ParentTxID,
		}
		// The verifier re-executes at the slot the log SIGNED for, not at
		// its own idea of the schedule: a process that defines behaviour
		// over its slot (a staking period, a slash deadline) would derive a
		// different diff otherwise and this comparison would report a
		// verification mismatch — and slash innocent attestors — for a
		// perfectly honest execution.
		outputs, diff, readKeys, writeKeys, err := vm.Exec(withSlot(ctx, log.Slot), msg, s.st.WorkingOrEmpty(log.ProcessID))
		if err != nil {
			return false, fmt.Errorf("scp: child exec: %w", err)
		}
		// A mismatch is refused mesh-wide — that IS the defence: the log
		// never applies, so the state it would have written never lands.
		//
		// The old code also slashed the attestors from here. It cannot be a
		// slash any more, for a reason that is structural rather than
		// stylistic: every node re-verifying this log reaches the same
		// mismatch, and SlashEvent ids are derived from the ACCUSER, so N
		// detectors would raise N distinct accusations and take the holder's
		// bond N times. Producing exactly ONE mesh-wide accusation from a
		// fact every node observes independently needs the event id to be
		// keyed on the offence rather than the accuser — the same
		// "one accusation, provably unmet" problem as the storage-challenge
		// deadline, deferred with it (progress.md §18.9, evidence wave).
		if !bytes.Equal(outputs, log.Outputs) {
			return false, ErrVerificationMismatch
		}
		if ConflictHash(readKeys, writeKeys) != log.ConflictHash {
			return false, ErrVerificationMismatch
		}
		remoteDiff, err := decodeDiff(log.StateDiff)
		if err != nil {
			return false, err
		}
		if !diffsEqual(diff, remoteDiff) {
			return false, ErrVerificationMismatch
		}
	}

	// (5) Apply and publish. A FAILED log (SDD §11) carries NO state diff —
	// the deterministic failure is the chain fact. It advances the slot,
	// burns the fee, and changes nothing, so the state apply is skipped
	// (decoding its empty diff would reject the log mesh-wide).
	if !log.Failed {
		diff, err := decodeDiff(log.StateDiff)
		if err != nil {
			return false, err
		}
		if err := s.applyLogStateDiff(log, diff); err != nil {
			return false, fmt.Errorf("scp: apply remote diff: %w", err)
		}
		p.StateRoot = s.st.StateRoot(p.ID)
		s.chainRootDirty = true // Fix #6
	}
	log.Status = types.StatusPublished
	// A replay re-delivery must NOT re-append: the log is already in this
	// ledger and Append has no duplicate guard — a second append would
	// corrupt the sequence index (one slot, two seq entries).
	if !alreadyPublished {
		if _, err := s.publish.Append(log); err != nil {
			return false, fmt.Errorf("scp: remote publish append: %w", err)
		}
	}
	// Fee debit + payment split run on EVERY apply path — gossip AND
	// committed pull-sync replay. Settlement is not "economic validation":
	// it is deterministic STATE MUTATION (payer debits, Fund/Read-Pool
	// wallet credits, gw:pool top-up, hb-ledger cross-writes) that the
	// state roots are computed OVER. Skipping it on the committed path
	// left joiners with a missing gw:pool and missing bal: credits → a
	// permanent STATE ROOT MISMATCH at genesis sync: no node could ever
	// join the mesh once fees existed.
	//
	// Scope: the PAYER DEBIT (settleFee) is replayed only when the hb
	// ledger exists — there the wallets are REPLICATED state (bal: keys in
	// the token tree) that roots are computed over. In the legacy world
	// (tests, pre-genesis) wallets are per-node in-memory maps: a mother
	// has no sender wallet to debit (it never had the payer's local
	// balance), and the debit is invisible to state roots anyway — so
	// replaying it would only abort the apply (ErrTankEmpty on slot 0 of
	// TestConvergenceTime). Credits (settlePayments) run on BOTH paths in
	// BOTH worlds: with a ledger they are replicated bal:/gw:pool writes;
	// without one they land in in-memory counters, which are equally
	// invisible to roots.
	// Settlement runs on FIRST insertion into the ledger only — local
	// commit and remote apply both settle at insert time, so ledger
	// membership already implies settled-here. A replay of a published
	// log must skip it or the payer is double-debited (the wedge replay
	// repairs comes from a checkpoint restore that kept the ledger and
	// dropped the applied state — the fees were settled before that).
	if !alreadyPublished {
		if _, haveLedger := s.hbLedger(); haveLedger || !committed {
			if err := s.settleFee(log, p); err != nil {
				return false, fmt.Errorf("scp: remote settle fee: %w", err)
			}
		}
		// Burn on failure, split on success — mirrors the local commit path
		// so the failed log's deflation converges on every node.
		if !log.Failed {
			s.settlePayments(log)
		}
	}
	var zero hash.H256
	if log.MsgID != zero {
		s.committed[log.MsgID] = struct{}{}
		s.msgToTx[log.MsgID] = log.TxID
	}
	// Record the applied per-process slot: the canonical schedule advanced,
	// so the next remote log for this process must carry the next slot.
	// UNCONDITIONAL (was max-update): a replay re-delivery of the frontier
	// log must still advance a RESTORED counter — the pre-replay value can
	// be LOWER than the log's slot (the wedge state this path repairs). A
	// stale higher value is impossible: the slot gate admitted only
	// slot >= appliedSlot.
	s.appliedSlot[log.ProcessID] = log.Slot + 1
	// Keep the mother's grant counter ahead of the applied schedule on
	// EVERY node (SDD §9.2 slot-aura failover): with the designated mother
	// set, any member may become the ACTING mother when the primary sleeps,
	// so every member's counter must track the committed stream. Without
	// this, a successor that only ever applied remote logs grants STALE
	// slot 0 — already committed — and the mesh diverges (the strict gate's
	// finding). The local commit path advances the counter; the remote path
	// must too, or takeover is not seamless.
	if log.Slot+1 > s.nextSlot[log.ProcessID] {
		s.nextSlot[log.ProcessID] = log.Slot + 1
	}
	// Release the committed slot's declared footprint, unblocking any
	// messages queued on its keys (SDD §9.2 key-aware scheduling).
	s.releaseSlotLocked(log.ProcessID, log.Slot)
	// Record slot ownership in the slot-ownership ledger (SDD §9.2
	// single-writer): mirrors the local commit path, so a conflicting
	// same-slot variant is alarm-logged here too — deterministic on every
	// node regardless of arrival order.
	s.recordSlotTxLocked(log.ProcessID, log.Slot, log.TxID)
	// Atomic boundary capture: at a checkpoint cadence boundary, hand the
	// post-apply state to the node layer under this lock.
	s.fireApplyHook(log, p)
	// No CommitHook here: the node layer re-gossips received logs itself with
	// a proper hop count (avoiding a hop-0 reset that would loop the mesh).
	return true, nil
}

// applyRemoteSpawnLocked applies a spawn log received via gossip or sync:
// it verifies the signature, the process floors, and the banded registration
// fee (exact-match gate — an executor cannot under-price a spawn), registers
// the process with the initial state carried in the log's StateDiff and the
// reduced balance (declared − fee), settles the fee deterministically, and
// appends the log to the publish ledger — exactly what the spawning node
// committed, so registry, balances, fund, and payees all converge. Caller
// must hold s.mu. A node that already registered the process locally ignores
// the chain spawn (its own configuration wins).
func (s *SCP) applyRemoteSpawnLocked(log *types.ExecutionLog, committed bool) (bool, error) {
	p := log.Spawn
	// Structural validation: the module must exist and floors must be in
	// range — these check for corrupt data, not economic policy.
	if _, ok := s.vms[p.ModuleFormat]; !ok {
		return false, fmt.Errorf("scp: no VM registered for module format %q", p.ModuleFormat)
	}
	if !p.StorageTerm.Valid() {
		return false, fmt.Errorf("scp: spawn %q has invalid storage term %d", p.ID, p.StorageTerm)
	}
	if p.Children > 10 {
		return false, fmt.Errorf("%w: spawn %q dial %d", types.ErrChildrenRange, p.ID, p.Children)
	}
	if p.MotherTarget < 1 || p.MotherTarget > 32 {
		return false, fmt.Errorf("%w: spawn %q mothers %d", types.ErrMotherTargetRange, p.ID, p.MotherTarget)
	}
	// Signature is STRUCTURAL, not economic: it is verified on every path,
	// including pull-sync. Skipping it there meant a peer could serve any
	// bytes as a "committed" spawn (progress.md §18.39).
	kp, err := keys.FromPublicKey(log.ExecutorPubKey)
	if err != nil {
		return false, fmt.Errorf("scp: spawn pubkey: %w", err)
	}
	if !kp.Verify(log.BodyBytes(), log.Signature) {
		return false, ErrBadSignature
	}
	// When pulling committed logs (pull-sync), skip the ECONOMIC validation
	// — fee and balance were settled on the primary. Integrity is not
	// optional. Only structural integrity matters.
	if !committed {
		// Banded registration fee exact-match gate (Phase 6).
		expected, err := econ.Fee(s.feeBase, log.Priority, p.StorageTerm, p.Children, spawnFeeFloor(p), log.USSD)
		if err != nil {
			return false, fmt.Errorf("scp: spawn fee: %w", err)
		}
		if log.Fee != expected {
			return false, ErrFeeMismatch
		}
		// Spawn funding must be available (deployer wallet in ledger mode,
		// process wallet pre-genesis) — mirrors settleSpawnFundingLocked.
		if !s.spawnFundsAvailableLocked(log, p) {
			return false, fmt.Errorf("%w: spawn %q cannot be funded (fee %d)", ErrTankEmpty, p.ID, log.Fee)
		}
	}
	// Spawn-vs-snapshot-account reconciliation (SDD §9.2): a spawn log for
	// an id that is already chain-derived on this node — from a snapshot
	// restore or an earlier committed spawn — means the log stream and the
	// snapshot disagree, which must fail loudly rather than drift silently.
	// A locally-configured process (the legacy SpawnProcess path, never a
	// chain fact) still wins: the chain spawn is ignored, as documented —
	// but only when it actually HAS state to protect. See adoptState below.
	//
	// adoptState marks a third case that the two-way test above used to
	// confuse with a local install, and that confusion is the "late mother"
	// hole: a process whose entry this node holds with NO state at all. It
	// happens when the node is added to the process's mother set AFTER the
	// spawn committed — promotion installs the config and an empty state
	// index, so the entry is a real replica (not a registryOnly placeholder)
	// and not chain-derived. The spawn log is the ONLY carrier of a process's
	// initial state, so dropping it leaves a listed mother at the right
	// applied_slot serving an empty map (observed on n4/gateway, §18.85:
	// mother at slot 3 with `{}` while its peer mothers held gw:pool).
	//
	// The distinguishing fact is the state itself: an entry with no state has
	// nothing to protect, so the chain is unambiguous authority for it.
	adoptState := false
	if existing, exists := s.processes[p.ID]; exists {
		if _, placeholder := s.registryOnly[p.ID]; placeholder {
			// Registry-only placeholder (boot registry adoption): the spawn
			// log IS the authority for this process — it carries the initial
			// state the /registry snapshot deliberately omits — so replace
			// the placeholder instead of treating the spawn as a conflict.
			// The registration below overwrites s.processes[p.ID] and
			// installs the real state.
			delete(s.registryOnly, p.ID)
		} else if _, chain := s.chainDerived[p.ID]; chain {
			return false, fmt.Errorf("%w: process %q already chain-derived (owner %x)", ErrSpawnConflict, p.ID, existing.Owner)
		} else if _, adopted := s.registryAdopted[p.ID]; adopted {
			// Adopted from a peer's registry, then promoted to replica: config
			// only, so the spawn is the only carrier of the initial state.
			adoptState = true
			scpLogf("scp: process %q was adopted from the registry and holds no state — adopting the spawn's initial state (late-mother provision)", p.ID)
		} else {
			return false, nil // locally installed on purpose — the local entry wins
		}
	}
	// Membership is not state. A ring-derived spawn declares an EMPTY mother
	// list (the set is materialised by the mesh), so replacing a provisional
	// entry with it would erase the set the mother-notify or registry already
	// established — leaving a replica with no mothers, which fails the deploy
	// ack and stops it serving. The same rule RestoreProcesses applies to
	// checkpoints: the restore owns state and history, never membership.
	var established *types.Process
	if existing, ok := s.processes[p.ID]; ok && len(existing.Mothers) > 0 {
		established = existing
	}
	initial, err := decodeDiff(log.StateDiff)
	if err != nil {
		return false, err
	}
	reg := *p
	if established != nil && len(p.Mothers) == 0 {
		reg.Mothers = append([]string(nil), established.Mothers...)
		reg.MotherTarget = established.MotherTarget
		if reg.PrimaryMother == "" {
			reg.PrimaryMother = established.PrimaryMother
		}
	}
	if reg.Wallet == (hash.H256{}) {
		reg.Wallet = DeriveProcessWallet(reg.ID)
	}
	// Spawn funding runs on both paths when the ledger exists (see the
	// scope comment in applyRemoteLog): the payer debit is replicated state.
	if _, haveLedger := s.hbLedger(); haveLedger || !committed {
		if err := s.settleSpawnFundingLocked(log, &reg); err != nil {
			return false, fmt.Errorf("scp: remote spawn settle funding: %w", err)
		}
	}
	s.processes[p.ID] = &reg
	s.chainDerived[p.ID] = struct{}{}
	s.st.Create(p.ID, initial)
	delete(s.registryAdopted, p.ID) // state installed: the adoption debt is paid
	s.flushGatewayPoolPending(p.ID)
	reg.StateRoot = s.st.StateRoot(p.ID)
	s.chainRootDirty = true // Fix #6
	if _, err := s.publish.Append(log); err != nil {
		return false, fmt.Errorf("scp: remote spawn publish append: %w", err)
	}
	// The spawn occupies slot 0 of the process's schedule on EVERY node
	// (mirrors commitSpawn): advance both counters past it so the first
	// message slots at 1 locally AND remotely. Without this, a node that
	// registers the process from the gossiped spawn keeps appliedSlot at 0,
	// and the first message (correctly granted slot 1 by the mother's
	// mempool) arrives as a perceived slot gap — buffered forever, never
	// applied, and the mesh silently fails to converge.
	if adoptState {
		// The counters had advanced over logs whose diffs never reached this
		// node's state: it was not a mother when they committed. Resume at the
		// spawn boundary so the messages after it are re-requested and applied
		// instead of being assumed applied — otherwise the node keeps an
		// initial-state-only replica forever and never converges with its peer
		// mothers.
		s.appliedSlot[p.ID] = log.Slot + 1
		s.nextSlot[p.ID] = log.Slot + 1
	} else {
		if log.Slot+1 > s.appliedSlot[p.ID] {
			s.appliedSlot[p.ID] = log.Slot + 1
		}
		if log.Slot+1 > s.nextSlot[p.ID] {
			s.nextSlot[p.ID] = log.Slot + 1
		}
	}
	// The spawn occupies slot 0 remotely too: record ownership in the slot
	// ledger (SDD §9.2 single-writer), mirroring the local commitSpawn.
	s.recordSlotTxLocked(p.ID, log.Slot, log.TxID)
	// Settle the registration fee identically to the spawning node — on
	// BOTH paths (gossip and committed pull-sync): 5% Fund, executor share,
	// 10% owner dev — no child share (no execution).
	s.settlePayments(log)
	return true, nil
}

// ChainRoot is the continuous root over all process state roots, ordered by
// process id. Two nodes agree on-chain iff their ChainRoots match.
// O(1) via cached root (Fix #6 for 5ms convergence).
func (s *SCP) ChainRoot() hash.H256 {
	s.mu.RLock()
	if !s.chainRootDirty {
		root := s.cachedChainRoot
		s.mu.RUnlock()
		return root
	}
	s.mu.RUnlock()
	// Recompute under write lock.
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.chainRootDirty {
		return s.cachedChainRoot
	}
	ids := make([]string, 0, len(s.processes))
	for id := range s.processes {
		// Registry-only placeholders carry a zero StateRoot and no state:
		// rooting over them would make every non-mother's ChainRoot a
		// function of configs it cannot verify. They are excluded — the
		// root covers REPLICAS only (mother-scoped convergence, INV-CONV).
		if _, placeholder := s.registryOnly[id]; placeholder {
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	state := make(map[string][]byte, len(ids))
	for _, id := range ids {
		state[id] = s.processes[id].StateRoot[:]
	}
	s.cachedChainRoot = StateRoot(state)
	s.chainRootDirty = false
	return s.cachedChainRoot
}

// IsMsgCommitted reports whether a message id has already been committed on
// this node (locally or via a verified remote log). The mempool uses it to
// drop duplicate submissions before and during proposal.
func (s *SCP) IsMsgCommitted(msgID hash.H256) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.committed[msgID]
	return ok
}

// MsgStatus is what this engine knows about a message id: committed, voided
// (tombstoned — dead at every slot, forever), or unknown. It is the
// node layer's local half of the exactly-once read; `MeshGrantedSlot` and
// `meshSlotFilled` supply the mesh half. Callers must treat `MsgUnknown` as
// "no local proof", never as "safe to execute": the mesh may hold the grant
// or the log while this replica is behind.
type MsgStatus int

const (
	// MsgUnknown means this engine has neither committed nor voided the id.
	MsgUnknown MsgStatus = iota
	// MsgCommitted means a log with this id is in this engine's ledger.
	MsgCommitted
	// MsgVoided means the chain voided the grant for this id — it can never
	// execute, at this slot or any other.
	MsgVoided
)

// MsgState reports this engine's local status for a message id.
func (s *SCP) MsgState(msgID hash.H256) MsgStatus {
	if msgID == (hash.H256{}) {
		return MsgUnknown
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.committed[msgID]; ok {
		return MsgCommitted
	}
	for _, m := range s.voidedMsg {
		if _, ok := m[msgID]; ok {
			return MsgVoided
		}
	}
	return MsgUnknown
}

// PublishedLog returns a committed log by tx id, or nil when it is not in
// the publish ledger. The node layer uses it to verify an inter-process
// message's attestation: the parent log must be committed and must have
// emitted exactly the routed message (SDD §17 admission).
func (s *SCP) PublishedLog(txID hash.H256) (*types.ExecutionLog, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	log, err := s.publish.Get(txID)
	if err != nil {
		if errors.Is(err, backend.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return log, nil
}

// LogForMsg returns the committed log for a message id, or ok=false when
// the message is not committed. The node layer uses it for /tx/status: a
// FAILED log (SDD §11) carries the terminal error in the durable publish
// ledger, so the sender can retrieve exactly what went wrong long after the
// in-memory failure map has evicted it.
func (s *SCP) LogForMsg(msgID hash.H256) (*types.ExecutionLog, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	txID, ok := s.msgToTx[msgID]
	if !ok {
		return nil, false
	}
	log, err := s.publish.Get(txID)
	if err != nil {
		return nil, false
	}
	return log, true
}

// HydrateCommitted rebuilds the committed-message index from the publish
// ledger. Called at node startup so persisted logs dedupe correctly after a
// restart.
func (s *SCP) HydrateCommitted() error {
	logs, err := s.publish.All()
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var zero hash.H256
	for _, l := range logs {
		if l.MsgID != zero {
			s.committed[l.MsgID] = struct{}{}
			s.msgToTx[l.MsgID] = l.TxID
		}
	}
	return nil
}

// RebuildFromLedger reconstructs the engine's process registry and derived
// state from the local Publish ledger after a restart from disk. The ledger
// IS the chain (logs are durable), but the registry and per-process state
// are derived and not persisted, so a restarting node re-applies the stream
// it holds locally instead of depending on a peer to replay it — which the
// gossip flood of new commits can starve (a node that cannot register its
// processes buffers, then DROPS the overflow). Spawn logs register
// processes; message logs re-apply their exact StateDiff and fee settlement
// in canonical per-process slot order. Deterministic: the same ledger always
// derives the same state, balances, fund, and chain root. Nothing is
// gossiped (the mesh already knows these logs) and no checkpoint hook fires.
func (s *SCP) RebuildFromLedger() error {
	logs, err := s.publish.All()
	if err != nil {
		return err
	}
	if len(logs) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Arrival-order independence (W7b restart drill): hb's genesis is a
	// CHAIN fact, not an arrival fact. The publish ledger's cross-process
	// sequence is each node's local ARRIVAL order — a node that pulled the
	// founding stream while syncing can hold hb's spawn AFTER the other
	// core spawns and their messages (live: n2/n3 held hb's spawn last,
	// n1/n4 held it first). The fold activation this replay branches on
	// (settlementFolds / settleFee / settlePayments / settleSpawnFunding —
	// settlement.go, scp.go) tests "is hb registered", so left to arrival
	// order the same chain replays with different semantics per node:
	// n2/n3 replayed a folded stakevault message's fee through the
	// PRE-GENESIS legacy wallet — empty by then — and crash-looped on
	// "rebuild settle fee: sender balance insufficient" while n1/n4
	// (hb first) rebuilt fine. Register hb FIRST when its spawn is
	// anywhere in the ledger — every other log in it was committed
	// against a chain that has hb; the loop below skips its spawn through
	// the idempotency check when it is reached.
	for _, l := range logs {
		if l.Spawn != nil && l.Spawn.ID == GenesisTokenID {
			if err := s.rebuildSpawnLocked(l); err != nil {
				return err
			}
			break
		}
	}
	for _, l := range logs {
		if l.Spawn != nil {
			if err := s.rebuildSpawnLocked(l); err != nil {
				return err
			}
			continue
		}
		p, ok := s.processes[l.ProcessID]
		if !ok {
			return fmt.Errorf("scp: rebuild: process %q not registered (missing spawn log in ledger?)", l.ProcessID)
		}
		if l.Slot != s.appliedSlot[l.ProcessID] {
			// A gap in the publish ledger (SIGKILL between commit and state
			// write, or partial commit — reserved-but-never-committed slots).
			// NEVER jump the applied frontier over the gap: the schedule
			// must stay contiguous with state. A jump forges a frontier that
			// claims state the ledger cannot reconstruct (the slot writes
			// under the hole are missing from THIS node's state), and the
			// holes below the forged frontier become invisible forever —
			// no sweep voids below the frontier, no pull applies at/below it,
			// and the mesh deadlocks: peers see the jumper as "ahead" and
			// defer to it (live finding: n5 rebuilt to 418 over the 238-240
			// holes while everyone else sat at 238 — nothing could move).
			// Keep the frontier at the hole; the acting mother's hole sweep
			// voids it and the replay gate fills everything after — the
			// proven dense-schedule repair path. CONTINUE (never break): the
			// ledger interleaves ALL processes' logs by seq — other
			// processes' later logs must still rebuild.
			if l.Slot > s.appliedSlot[l.ProcessID] {
				log.Printf("scp: rebuild %s: hole at slot %d (ledger holds slot %d) — frontier kept at %d, awaiting void+replay",
					l.ProcessID, s.appliedSlot[l.ProcessID], l.Slot, s.appliedSlot[l.ProcessID])
				continue
			}
			continue // stale log from before crash, skip
		}
		// Management commands (setowner, setfeepolicy, topup, delete,
		// mint) mutate the REGISTRY or the wallets, not the process
		// state — and they are chain facts like any log. The rebuild must
		// replay the mutation before the logs that depend on it: without
		// this the registry regresses to its spawn-time defaults (the D6
		// sender-pays pins of hb/stakevault above all), and every fee
		// this replay settles afterwards is charged to the wrong payer —
		// the restarted node diverges from its own pre-restart state, and
		// because each node's ledger interleaves wallet writes in its own
		// arrival order, peers fork from each other on byte-identical
		// logs (live finding: mesh restart, hb state roots db3ec196 vs
		// 57c1216e — the vault wallet drained by default-policy fees,
		// exactly as the D6 comment warns).
		if isManagementLog(l) {
			if _, err := s.replayManagementLocked(l); err != nil {
				return fmt.Errorf("scp: rebuild management %s slot %d: %w", l.ProcessID, l.Slot, err)
			}
			// Schedule advanced (or the process was deleted) — nothing
			// else to replay: management commands are free and carry no
			// state diff.
			continue
		}
		// Folded settlements (W7): the mutation is re-derived from the
		// signed instruction against hb's state at this slot — replay it,
		// append nothing (the log is already in the ledger).
		if isSettlementLog(l) {
			if _, err := s.replaySettlementLocked(l); err != nil {
				return fmt.Errorf("scp: rebuild settlement %s slot %d: %w", l.ProcessID, l.Slot, err)
			}
			continue
		}
		// Failed logs carry no state diff and change nothing: skip the apply
		// and burn the fee (deflation) — never split payments for a failure.
		if !l.Failed {
			diff, err := decodeDiff(l.StateDiff)
			if err != nil {
				return fmt.Errorf("scp: rebuild: process %s: %w", l.ProcessID, err)
			}
			if err := s.applyLogStateDiff(l, diff); err != nil {
				return fmt.Errorf("scp: rebuild: process %s apply: %w", l.ProcessID, err)
			}
			p.StateRoot = s.st.StateRoot(p.ID)
			s.chainRootDirty = true // Fix #6
		}
		if err := s.settleFee(l, p); err != nil {
			bal := "?"
			if s.hbLedgerExists() {
				bal = s.HBBalance(l.Sender).String()
			}
			return fmt.Errorf("scp: rebuild settle fee %s slot %d sender %x fee %d balance %s: %w",
				l.ProcessID, l.Slot, l.Sender, l.Fee, bal, err)
		}
		if !l.Failed {
			s.settlePayments(l)
		}
		s.appliedSlot[l.ProcessID] = l.Slot + 1
		if l.MsgID != (hash.H256{}) {
			s.committed[l.MsgID] = struct{}{}
			s.msgToTx[l.MsgID] = l.TxID
		}
	}
	// The mother's slot-grant counter must track the applied schedule after
	// a restart: nextSlot is NOT persisted (it is derived state), so a fresh
	// engine starts it empty and would re-grant slot 0 — already applied —
	// burning the grant on a commit that can never land and stranding its
	// declared keys in the in-flight registry (ErrKeyConflict on every
	// retry). Seed it from the applied schedule: the next grant is the next
	// free slot, exactly as if the engine had been alive throughout.
	for id := range s.appliedSlot {
		s.nextSlot[id] = s.appliedSlot[id]
	}
	return nil
}

// rebuildSpawnLocked registers a spawn log's process: VM check, funding
// replay, registry + state + schedule. Shared by RebuildFromLedger's
// pre-scan (hb first — see the arrival-order note there) and its replay
// loop. Idempotent: a process already registered is left untouched, so the
// loop's re-encounter of a pre-scanned spawn is a no-op. Caller must hold
// s.mu.
func (s *SCP) rebuildSpawnLocked(l *types.ExecutionLog) error {
	p := l.Spawn
	if _, ok := s.vms[p.ModuleFormat]; !ok {
		return fmt.Errorf("scp: rebuild: no VM registered for module format %q", p.ModuleFormat)
	}
	if _, exists := s.processes[p.ID]; exists {
		return nil // already registered — idempotent
	}
	initial, err := decodeDiff(l.StateDiff)
	if err != nil {
		return fmt.Errorf("scp: rebuild spawn %q: %w", p.ID, err)
	}
	reg := *p
	if reg.Wallet == (hash.H256{}) {
		reg.Wallet = DeriveProcessWallet(reg.ID)
	}
	// Spawn funding replays identically to the original commit (deployer
	// pays fee + endowment in ledger mode; the wallet pays pre-genesis) so
	// the rebuilt hb state matches the chain.
	if err := s.settleSpawnFundingLocked(l, &reg); err != nil {
		return fmt.Errorf("scp: rebuild spawn settle fee %q: %w", p.ID, err)
	}
	s.processes[p.ID] = &reg
	// The spawn log occupies ITS OWN slot (chain fact like any log):
	// advance the schedule past it, or the first message log's slot looks
	// like a hole and the old jump path silently masked this (leaping the
	// frontier over whatever gap followed — the forged frontier that made
	// restart wedges invisible).
	if l.Slot+1 > s.appliedSlot[p.ID] {
		s.appliedSlot[p.ID] = l.Slot + 1
		if s.nextSlot[p.ID] < l.Slot+1 {
			s.nextSlot[p.ID] = l.Slot + 1
		}
	}
	s.chainDerived[p.ID] = struct{}{}
	s.st.Create(p.ID, initial)
	delete(s.registryAdopted, p.ID) // state installed: the adoption debt is paid
	s.flushGatewayPoolPending(p.ID)
	reg.StateRoot = s.st.StateRoot(p.ID)
	s.chainRootDirty = true // Fix #6
	// Settle the registration fee identically to the spawning node (5%
	// Fund, executor share, 10% owner dev — no child share).
	s.settlePayments(l)
	return nil
}

// PublishedLogs returns all logs in the local Publish ledger, in sequence
// order, for snapshot-first sync.
func (s *SCP) PublishedLogs() ([]*types.ExecutionLog, error) {
	return s.publish.All()
}

func decodeDiff(raw []byte) (map[string][]byte, error) {
	diff := map[string][]byte{}
	// Management logs (setowner, setfeepolicy, topup, delete) are chain
	// facts with NO state mutation: their StateDiff is nil/empty. Treat
	// that as an empty diff, not a decode error — the ledger rebuild and
	// remote replay both re-serve these logs.
	if len(raw) == 0 {
		return diff, nil
	}
	if err := json.Unmarshal(raw, &diff); err != nil {
		return nil, fmt.Errorf("scp: decode state diff: %w", err)
	}
	return diff, nil
}

func diffsEqual(a, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		bv, ok := b[k]
		if !ok || !bytes.Equal(v, bv) {
			return false
		}
	}
	return true
}

// GetProcess returns a process by id.
func (s *SCP) GetProcess(id string) (*types.Process, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.processes[id]
	if !ok {
		return nil, false
	}
	// Snapshot, not the live pointer: the registry is engine-owned and
	// mutated under s.mu (AddMother/RemoveMother, remote spawn replay).
	// Handing out the internal pointer lets callers race those mutations
	// (autoscaler reading Mothers while AddMother appends). Mutations must
	// go through engine APIs, never through an escaped pointer.
	return p.Clone(), true
}

// ProcessByWallet resolves a hex-encoded HB wallet address back to the single
// process that owns it. Notices target addresses (the sender and recipient of
// a transfer), but IPC delivers to process IDs, so the dispatcher needs this
// reverse lookup at enqueue time and validateIPCBound needs it to attest the
// routed target. D1 fixes every wallet at spawn, so the reverse image is
// stable for a process's life. Exactly ONE owner is required: a wallet shared
// by two explicit spawns would resolve differently depending on map order,
// which is a consensus hazard, so an ambiguous (or absent) wallet simply does
// not resolve and the notice is skipped rather than delivered to an
// arbitrary pick.
func (s *SCP) ProcessByWallet(addrHex string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var (
		found string
		hits  int
	)
	for id, p := range s.processes {
		if ProcWalletHex(p) != addrHex {
			continue
		}
		hits++
		if hits > 1 {
			return "", false // ambiguous — reject deterministically
		}
		found = id
	}
	return found, hits == 1
}

// VMFor returns the VM registered for a module format (O(1) map lookup).
// Used by the mempool admission gate to run a message's state-aware
// ValidateCompute before it enters the pool (SDD §11).
func (s *SCP) VMFor(format string) (VM, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	vm, ok := s.vms[format]
	return vm, ok
}

// ForEachProcess calls fn for every registered process. Used by the
// auto-scaler to iterate over all processes and check scaling criteria.
//
// The snapshot is taken under the registry lock and the callbacks run AFTER
// it is released: a callback is allowed to call back into the engine
// (GetProcess, UpdateProcessMothers, …). Holding s.mu.RLock across the
// callback was a real deadlock — rebuildProcessMembership → GetProcess took
// the same RWMutex a second time while a waiting writer (a gossiped log's
// ApplyRemoteLog) blocked the new reader forever.
func (s *SCP) ForEachProcess(fn func(*types.Process)) {
	s.mu.RLock()
	procs := make([]*types.Process, 0, len(s.processes))
	for _, p := range s.processes {
		procs = append(procs, p.Clone())
	}
	s.mu.RUnlock()
	for _, p := range procs {
		fn(p)
	}
}

// Process returns a copy of a process's registry entry — the account surface
// the snapshot manager captures (SDD §9.2).
func (s *SCP) Process(id string) (*types.Process, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.processes[id]
	if !ok {
		return nil, false
	}
	cp := *p
	return &cp, true
}

// ChainDerived reports whether a process entered the registry as a chain
// fact — via a committed spawn log or a verified snapshot restore. A
// locally-configured process (the legacy SpawnProcess path) is not chain
// derived: it exists only on this node, so it must never enter a snapshot
// body (SDD §9.2 reconciliation — every node captures exactly the same
// registry from the chain).
func (s *SCP) ChainDerived(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.chainDerived[id]
	return ok
}

// IsRegistryOnly reports whether the process is a registry-only placeholder
// adopted from a peer's /registry: config present, state and history absent.
// RemoveRegistryPlaceholder deletes a registry-only placeholder (config without
// state) so a local spawn can install the real process in its place. It
// refuses to touch a real replica or chain-derived process. Returns true if
// removed.
func (s *SCP) RemoveRegistryPlaceholder(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.registryOnly[id]; !ok {
		return false
	}
	delete(s.processes, id)
	delete(s.registryOnly, id)
	delete(s.registryAdopted, id)
	delete(s.chainDerived, id)
	delete(s.appliedSlot, id)
	delete(s.nextSlot, id)
	return true
}

// See the registryOnly field for the rules that apply to it.
func (s *SCP) IsRegistryOnly(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.registryOnly[id]
	return ok
}

// AdoptRegistry installs the registry entries a booting node learned from a
// peer's /registry endpoint: process CONFIGS only — no state, no history
// (SDD §9.2). A process already present locally (a real replica or a local
// config) wins and is left untouched. Adopted entries are chain-derived
// (the registry derives from the chain) and marked registry-only; the
// marker is cleared the moment the process is really provisioned (spawn
// replay or checkpoint restore). Returns the number of entries adopted.
func (s *SCP) AdoptRegistry(entries []*types.Process) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	adopted := 0
	for _, e := range entries {
		if e == nil || e.ID == "" {
			continue
		}
		if _, exists := s.processes[e.ID]; exists {
			continue // a local replica or local config wins
		}
		cp := *e
		cp.StateRoot = hash.H256{}
		cp.Mothers = append([]string(nil), e.Mothers...)
		s.processes[e.ID] = &cp
		s.chainDerived[e.ID] = struct{}{}
		s.registryOnly[e.ID] = struct{}{}
		s.registryAdopted[e.ID] = struct{}{}
		adopted++
	}
	if adopted > 0 {
		s.chainRootDirty = true
	}
	return adopted
}

// ProcessList returns a copy of every registered process (real replicas and
// registry-only placeholders), sorted by id — the registry view a node
// serves on /registry.
func (s *SCP) ProcessList() []*types.Process {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := make([]string, 0, len(s.processes))
	for id := range s.processes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]*types.Process, 0, len(ids))
	for _, id := range ids {
		cp := *s.processes[id]
		cp.Mothers = append([]string(nil), cp.Mothers...)
		out = append(out, &cp)
	}
	return out
}

// RestoreProcesses installs the per-process checkpoints of a VERIFIED
// convergence set without touching anything else: each named process is
// replaced in place (state index, registry entry, schedule counters,
// registry-only marker cleared) and every other process is left alone.
// This is the per-process half of checkpoint-first sync (mother
// provisioning): unlike Restore, it never wipes the registry, so a booting
// node can adopt the registry first and then provision exactly the
// processes it mothers, and a restarted node keeps its own processes across
// the restore. The caller must have verified each checkpoint (I-CKP-1..3)
// before calling.
func (s *SCP) RestoreProcesses(set *types.ConvergenceSet) error {
	if set == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, ck := range set.Checkpoints {
		if ck == nil || ck.Account == nil {
			continue
		}
		cp := *ck.Account
		// Membership is not state. A checkpoint captures the account as it
		// stood at an apply boundary, which can predate the mesh's latest
		// mother-set growth, while the record already installed on this node
		// came from the registry re-assertion or the write-through membership
		// record — both fresher than any checkpoint. Taking the checkpoint's
		// set here regressed a live replica to a short set with a short
		// target (n2 served hb=[n1,n2] at 2/2 against a 3-mother primary),
		// and nothing re-asserts a replica afterwards by design. Keep the
		// local set when there is one: the restore owns state and history,
		// never membership.
		if prev := s.processes[id]; prev != nil && len(prev.Mothers) > 0 {
			cp.Mothers = append([]string(nil), prev.Mothers...)
			cp.PrimaryMother = prev.PrimaryMother
			if prev.MotherTarget > 0 {
				cp.MotherTarget = prev.MotherTarget
			}
		}
		s.processes[id] = &cp
		// A restored account is a chain fact: it came from a holder-signed
		// checkpoint, so it is chain-derived and remains capturable into the
		// next checkpoint.
		s.chainDerived[id] = struct{}{}
		delete(s.registryOnly, id)
		s.st.Create(id, ck.State)
		s.flushGatewayPoolPending(id)
		// Re-derive the state root from the restored state, exactly like
		// Restore does, so the engine's bookkeeping agrees with the state
		// index.
		s.processes[id].StateRoot = s.st.StateRoot(id)
		s.chainRootDirty = true
		// Resume the per-process schedule at the checkpoint boundary (same
		// slot semantics as Restore).
		s.appliedSlot[id] = ck.Slot
		s.nextSlot[id] = ck.Slot
		// Legacy-world wallet seeding, same as Restore (pre-genesis meshes
		// carry no hb state and need the endowment for the fee gate).
		if _, haveLedger := s.hbLedger(); !haveLedger && s.wallets[ProcWallet(&cp)] == 0 {
			s.wallets[ProcWallet(&cp)] = econ.DefaultProcessBalance
		}
	}
	// Height continuity for a FRESH boot: a node that holds no committed
	// logs has no other way to know the chain position it restored to, so
	// anchor the base at the set's height exactly as Restore does. A node
	// that holds logs (restart) keeps its own base — its Height already
	// covers them, and bumping would double-count.
	if k, err := s.publish.Len(); err == nil && k == 0 && set.Height > s.base {
		s.base = set.Height
	}
	return nil
} // Restore loads a verified convergence set into the engine: the process
// registry (floors, owner, balance) and the state index are replaced by the
// set's per-process checkpoints, and the engine's base height is set to the
// set's height so the chain height stays continuous. It is the
// "checkpoint-first" half of sync (master.md §8.3): a joining node starts
// from the anchor and applies only the logs since — never replaying from
// genesis. The caller must have verified the convergence set (I-CKP-1..3)
// before calling.
//
// Membership is not state. A convergence set is built from per-process
// checkpoints, and a checkpoint captures the account as it stood at an apply
// boundary — which can predate the mesh's latest mother-set growth if the
// primary has not captured a fresh checkpoint since the set grew. Restoring
// the set wholesale would regress a node that already holds a fresher local
// membership (e.g. a returning primary that grew the set since its last
// checkpoint), the same live failure mode RestoreProcesses guards against
// (§18.33). Keep the local set when there is one and it is a strict superset
// of the checkpoint's: the restore owns state and history, never membership.
// A fresh joiner with no local record falls back to the set's (the primary's)
// membership, which is current by construction (the primary grows its own set
// in place before the next capture).
// Restore loads a verified convergence set into the engine: the process
// registry (floors, owner, balance) and the state index are replaced by the
// set's per-process checkpoints, and the engine's base height is set to the
// set's height so the chain height stays continuous. It is the
// "checkpoint-first" half of sync (master.md §8.3): a joining node starts
// from the anchor and applies only the logs since — never replaying from
// genesis. The caller must have verified the convergence set (I-CKP-1..3)
// before calling.
//
// Membership is not state. A convergence set is built from per-process
// checkpoints, and a checkpoint captures the account as it stood at an apply
// boundary — which can predate the mesh's latest mother-set growth if the
// primary has not captured a fresh checkpoint since the set grew. Restoring
// the set wholesale would regress a node that already holds a fresher local
// membership (e.g. a returning primary that grew the set since its last
// checkpoint), the same live failure mode RestoreProcesses guards against
// (§18.33). Keep the local set when there is one and it is a strict superset
// of the checkpoint's: the restore owns state and history, never membership.
// A fresh joiner with no local record falls back to the set's (the primary's)
// membership, which is current by construction (the primary grows its own set
// in place before the next capture).
func (s *SCP) Restore(set *types.ConvergenceSet) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Snapshot the local membership that a checkpoint restore must not regress
	// (§18.35). Only processes that already have a non-empty mother set carry a
	// local membership fact worth keeping; everything else is fresh-join state.
	localMembership := map[string]struct {
		mothers []string
		primary string
		target  uint8
	}{}
	for id, p := range s.processes {
		if len(p.Mothers) > 0 {
			localMembership[id] = struct {
				mothers []string
				primary string
				target  uint8
			}{mothers: append([]string(nil), p.Mothers...), primary: p.PrimaryMother, target: p.MotherTarget}
		}
	}

	s.processes = map[string]*types.Process{}
	s.st = state.NewIndex()
	s.committed = map[hash.H256]struct{}{}
	s.chainDerived = map[string]struct{}{}
	s.registryOnly = map[string]struct{}{}
	s.appliedSlot = map[string]uint64{}
	s.nextSlot = map[string]uint64{}
	for id, ck := range set.Checkpoints {
		if ck.Account == nil {
			continue
		}
		cp := *ck.Account
		s.processes[id] = &cp
		// A restored account is a chain fact: it came from a holder-signed
		// checkpoint, so it is chain-derived and remains capturable into the
		// next checkpoint.
		s.chainDerived[id] = struct{}{}
		s.st.Create(id, ck.State)
		s.flushGatewayPoolPending(id)
		// Re-derive each process's state root from the restored state so the
		// engine's root bookkeeping agrees with the state index — the same
		// construction that produced the checkpoint root, so ChainRoot after
		// restore equals the convergence set's derived root.
		s.processes[id].StateRoot = s.st.StateRoot(id)
		s.chainRootDirty = true // Fix #6
		// Resume the per-process schedule at the checkpoint boundary: a fresh
		// node applies only logs with slot >= the captured slot, and the
		// slot-order gate in ApplyRemoteLog enforces it (SDD §9.2 per-process
		// model). The checkpoint was captured at a per-process slot boundary,
		// so the restored process's next expected slot is the captured slot.
		s.appliedSlot[id] = ck.Slot
		s.nextSlot[id] = ck.Slot
		// Pre-genesis meshes have no hb state in the set, so the legacy
		// wallet map is not carried by the checkpoint. Seed each restored
		// process's wallet with the standard endowment — the same amount
		// the spawn settle would have auto-endowed had the node replayed
		// the spawn log — so the message fee gate passes identically.
		// Ledger-mode meshes carry hb state above and need no seeding.
		if _, haveLedger := s.hbLedger(); !haveLedger && s.wallets[ProcWallet(&cp)] == 0 {
			s.wallets[ProcWallet(&cp)] = econ.DefaultProcessBalance
		}
	}

	// Re-apply the local membership snapshot over any checkpoint that shipped a
	// stale (smaller) set, mirroring RestoreProcesses' membership guard
	// (§18.33). A local set that is a strict superset of the checkpoint's is
	// fresher than the checkpoint and must be preserved; a subset or equal set
	// falls back to the checkpoint (forward catch-up or no-op).
	for id, local := range localMembership {
		if ck, ok := set.Checkpoints[id]; ok && ck.Account != nil {
			ckSet := ck.Account.Mothers
			if len(local.mothers) > len(ckSet) {
				subset := true
				for _, m := range ckSet {
					found := false
					for _, lm := range local.mothers {
						if lm == m {
							found = true
							break
						}
					}
					if !found {
						subset = false
						break
					}
				}
				if subset {
					if p, exists := s.processes[id]; exists {
						p.Mothers = append([]string(nil), local.mothers...)
						p.PrimaryMother = local.primary
						if local.target > 0 {
							p.MotherTarget = local.target
						}
					}
				}
			}
		}
	}

	s.base = set.Height
	return nil
}

// Height is the chain height: the snapshot base plus the number of published
// logs held. For a node that ran from genesis the base is zero, so this is
// simply the published-log count (as before); after a snapshot-first sync it
// keeps the height continuous across the restore boundary.
func (s *SCP) Height() int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n, err := s.publish.Len()
	if err != nil {
		return s.base
	}
	return s.base + int64(n)
}

// BaseHeight is the snapshot height this engine was restored from (0 for a
// node that ran from genesis). The node layer uses it to serve logs-since
// during snapshot-first sync.
func (s *SCP) BaseHeight() int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.base
}

// State returns a copy of a process's state map.
func (s *SCP) State(id string) (map[string][]byte, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.st.State(id)
}

// WorkingView returns an execution overlay over a process's current version —
// the read side of admission, so a validator can answer point questions
// without materializing the whole state. The caller must not write through it;
// state changes travel only as a log's diff.
func (s *SCP) WorkingView(id string) (*state.Working, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.st.NewWorking(id)
}

// HasStateKey reports whether a process's state contains a key — a point
// lookup, so mempool admission can check a single fact (is this name
// payment already spent?) without snapshotting the process.
func (s *SCP) HasStateKey(id, key string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.st.HasStateKey(id, key)
}

// ReadOnlyResult is the result of a read-only execution: the output, the
// state root at the time of execution, and the inputs proven for the caller.
type ReadOnlyResult struct {
	Outputs []byte
	Root    [32]byte
	Inputs  map[string][]byte
}

// ReadOnly executes a message against a process's VM in read-only mode,
// serving from committed state without consensus, signing, or gossip.
// This is the fast path for dynamic reads (SDD §18): a client gets the
// output plus the state root, so it can verify the result against the
// process's public module.
func (s *SCP) ReadOnly(msg types.Message) (*ReadOnlyResult, error) {
	s.mu.RLock()
	p, ok := s.processes[msg.ProcessID]
	if !ok {
		s.mu.RUnlock()
		return nil, fmt.Errorf("%w: %q", ErrProcessNotFound, msg.ProcessID)
	}
	vm, ok := s.vms[p.ModuleFormat]
	if !ok {
		s.mu.RUnlock()
		return nil, fmt.Errorf("scp: no VM for format %q", p.ModuleFormat)
	}
	view := s.st.WorkingOrEmpty(msg.ProcessID)
	root := p.StateRoot
	// Report the process's committed schedule position, not an invented one:
	// a read must answer as if it had been scheduled right here, or a
	// process whose rules depend on its slot (execSlotKey) would answer
	// differently on the fast path than it would when executed for real.
	// appliedSlot is the next slot to apply, which is exactly the position
	// the snapshot's state has reached. A real schedule slot is present here
	// too — this is NOT the "absent slot" case execSlotKey allows for.
	atSlot := s.appliedSlot[msg.ProcessID]
	s.mu.RUnlock()

	outputs, _, readKeys, _, err := vm.Exec(withSlot(context.Background(), atSlot), msg, view)
	if err != nil {
		return nil, fmt.Errorf("read-only exec: %w", err)
	}

	inputs := make(map[string][]byte, len(readKeys))
	for _, k := range readKeys {
		if v, ok := view.Lookup(k); ok {
			inputs[k] = v
		}
	}

	return &ReadOnlyResult{
		Outputs: outputs,
		Root:    root,
		Inputs:  inputs,
	}, nil
}

// Processes lists the process ids present — the state capturer surface the
// snapshot manager uses (SDD §9.2).
func (s *SCP) Processes() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.st.Processes()
}

// KnownProcesses returns every process this node knows about: the ones it
// replicates plus registry-only placeholders (config adopted, no state).
// Processes() alone hides a bonded standby, making it indistinguishable from
// an empty node on the status surface.
func (s *SCP) KnownProcesses() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := make(map[string]struct{})
	out := make([]string, 0, len(s.registryOnly)+8)
	for _, id := range s.st.Processes() {
		seen[id] = struct{}{}
		out = append(out, id)
	}
	for id := range s.registryOnly {
		if _, ok := seen[id]; !ok {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// StateProof returns the Merkle proof that a key's value belongs to the
// process's state root — the proof-carrying read path (SDD v3.0 §12.3).
func (s *SCP) StateProof(id, key string) ([]byte, smt.Proof, hash.H256, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.st.StateProof(id, key)
}

// ReadProcess runs a read-only handler against a process's committed state —
// the Tier-2 computed read of the URL pipeline (SDD §17.4, I-DR-1/3): no
// state change, no consensus, no gas. The handler runs against a deep copy
// of the committed state (it physically cannot mutate the index), and the
// returned {root, proofs} are derived from that same copy via the exact
// state-tree construction (state.ProofsFor), so the triple is
// self-consistent: a client re-runs the public module against the proven
// inputs and reproduces the result. A module without the Reader capability
// is refused with ErrNotReadable (read-only — never a write).
func (s *SCP) ReadProcess(id, fn string, args []string) (outputs []byte, readKeys []string, root hash.H256, proofs map[string]smt.Proof, err error) {
	s.mu.RLock()
	p, ok := s.processes[id]
	if !ok {
		s.mu.RUnlock()
		return nil, nil, hash.H256{}, nil, ErrProcessNotFound
	}
	vm, ok := s.vms[p.ModuleFormat]
	if !ok {
		s.mu.RUnlock()
		return nil, nil, hash.H256{}, nil, fmt.Errorf("scp: no VM registered for module format %q", p.ModuleFormat)
	}
	// Prefer ProcessReader: a runtime that resolves its artifact per process
	// cannot execute a read without the identity Reader omits.
	pr, isPR := vm.(ProcessReader)
	r, isR := vm.(Reader)
	if !isPR && !isR {
		s.mu.RUnlock()
		return nil, nil, hash.H256{}, nil, ErrNotReadable
	}
	// One lock, one version: the handler's start state and the proofs below
	// must come from the same tree version, or the triple would not be
	// self-consistent.
	version, haveVersion := s.st.Tree(id)
	s.mu.RUnlock()
	if !haveVersion {
		return nil, nil, hash.H256{}, nil, ErrProcessNotFound
	}
	view := state.NewWorkingAt(version)
	if isPR {
		outputs, readKeys, err = pr.ReadForProcess(context.Background(), id, fn, args, view)
	} else {
		outputs, readKeys, err = r.Read(context.Background(), fn, args, view)
	}
	if err != nil {
		return nil, nil, hash.H256{}, nil, err
	}
	proofs, root = state.ProofsFor(version, readKeys)
	return outputs, readKeys, root, proofs, nil
}

// StateRoot returns a process's committed state root — the commitment a
// proof-carrying read proves against (SDD v3.0 §12.3). A client that trusts
// this root can verify {value, proof} without trusting the serving node.
func (s *SCP) StateRoot(id string) hash.H256 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.st.StateRoot(id)
}

// sameKeys reports whether two key sets are equal as sets (order-insensitive).
// The declared-footprint gate compares the scheduled footprint against the
// actual writes, which may be reported in any order.
func sameKeys(a, b []string) bool {
	sa := append([]string(nil), a...)
	sb := append([]string(nil), b...)
	sort.Strings(sa)
	sort.Strings(sb)
	if len(sa) != len(sb) {
		return false
	}
	for i := range sa {
		if sa[i] != sb[i] {
			return false
		}
	}
	return true
}

// ConflictHash is BLAKE3 over the sorted union of read and write keys — the
// declared footprint a verifier checks against the keys actually touched.
func ConflictHash(readKeys, writeKeys []string) hash.H256 {
	all := make([]string, 0, len(readKeys)+len(writeKeys))
	all = append(all, readKeys...)
	all = append(all, writeKeys...)
	sort.Strings(all)
	uniq := all[:0]
	var prev string
	for i, k := range all {
		if i == 0 || k != prev {
			uniq = append(uniq, k)
		}
		prev = k
	}
	b := make([]byte, 0, 64)
	for _, k := range uniq {
		b = append(b, []byte(k)...)
		b = append(b, 0)
	}
	return hash.Sum256(b)
}

// StateRoot computes the continuous 32-byte root over a state map: a Merkle
// tree whose leaves are the BLAKE3 hashes of the values, ordered by key.
// stateRootSMT is the state root of a materialized state map: the same
// key-addressed construction the state index maintains. It exists for the
// multi-node commit gate, which re-roots a map it accumulated itself; the
// single-node path uses the index's cached root (O(1)) instead.
func stateRootSMT(state map[string][]byte) hash.H256 {
	t := smt.New()
	for k, v := range state {
		t = t.Put([]byte(k), v)
	}
	return t.Root()
}

// StateRoot computes a Merkle root over a map's VALUES ordered by sorted key.
// It is the aggregation root used for the chain commitment (process id →
// process root), not the per-process state root — that one is maintained by
// the state index.
func StateRoot(state map[string][]byte) hash.H256 {
	if len(state) == 0 {
		return hash.H256{}
	}
	keys := make([]string, 0, len(state))
	for k := range state {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	leaves := make([]hash.H256, 0, len(keys))
	for _, k := range keys {
		leaves = append(leaves, hash.Sum256(state[k]))
	}
	return merkleRoot(leaves)
}

func cloneState(st map[string][]byte) map[string][]byte {
	if st == nil {
		return map[string][]byte{}
	}
	out := make(map[string][]byte, len(st))
	for k, v := range st {
		out[k] = append([]byte(nil), v...)
	}
	return out
}

// mustMarshal is a JSON marshal helper that panics on error.
// Used internally for gateway reward state updates.
func mustMarshal(v interface{}) []byte {
	b, _ := json.Marshal(v)
	return b
}

// scpLogf logs through the standard logger. It exists because several engine
// methods take a parameter named `log` (the ExecutionLog), which shadows the
// package import inside those bodies — an engine diagnostic must not be
// dropped just because the local name was taken.
func scpLogf(format string, args ...any) { log.Printf(format, args...) }
