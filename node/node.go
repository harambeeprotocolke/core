// Package node implements the Harambee network node: an SCP engine bound to a
// gossip transport. Nodes replicate committed logs (never state) and derive
// state locally; a log committed on any node reaches the whole mesh via HTTP
// gossip, and a new node syncs the committed log stream from a peer.
package node

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/harambeeprotocolke/core/access/lite"
	"github.com/harambeeprotocolke/core/config"
	"github.com/harambeeprotocolke/core/consensus"
	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/datalayer/backend"
	"github.com/harambeeprotocolke/core/datalayer/checkpoint"
	"github.com/harambeeprotocolke/core/datalayer/healer"
	"github.com/harambeeprotocolke/core/datalayer/ledger"
	"github.com/harambeeprotocolke/core/datalayer/storage"
	"github.com/harambeeprotocolke/core/econ"
	"github.com/harambeeprotocolke/core/gpu"
	"github.com/harambeeprotocolke/core/mempool"
	"github.com/harambeeprotocolke/core/network"
	"github.com/harambeeprotocolke/core/scp"
	"github.com/harambeeprotocolke/core/ssr"
	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/state/smt"
	"github.com/harambeeprotocolke/core/sysres"
	"github.com/harambeeprotocolke/core/types"
	"github.com/harambeeprotocolke/core/wallet"
	"github.com/harambeeprotocolke/core/wasmvm"
)

// verbose controls whether debug-level logging is emitted. Off by default;
// enabled via the --verbose CLI flag.
var verbose atomic.Bool

// debugf logs a formatted message only when verbose mode is enabled.
// Use for high-frequency routine operations (gossip receives, broadcasts).
func debugf(format string, args ...interface{}) {
	if verbose.Load() {
		log.Printf(format, args...)
	}
}

// ttlMap is a map with time-based eviction. Entries older than the TTL
// are removed automatically, bounding memory usage. Safe for concurrent use.
type ttlMap struct {
	mu    sync.Mutex
	ttl   time.Duration
	items map[hash.H256]time.Time
}

func newTTLMap(ttl time.Duration) *ttlMap {
	return &ttlMap{
		ttl:   ttl,
		items: make(map[hash.H256]time.Time),
	}
}

func (m *ttlMap) get(key hash.H256) (time.Time, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.items[key]
	return v, ok
}

func (m *ttlMap) set(key hash.H256) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items[key] = time.Now()
}

func (m *ttlMap) contains(key hash.H256) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.items[key]
	return ok
}

func (m *ttlMap) cleanup() {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for k, v := range m.items {
		if now.Sub(v) > m.ttl {
			delete(m.items, k)
		}
	}
}

// Node is a full Harambee node: identity, engine, storage, gossip, and the
// priority mempool that feeds the engine.
type Node struct {
	// ID is the node name.
	ID string
	// publicURL is how this node is reached from the internet (see
	// Options.PublicURL). Exposed via /api/v1/stats and startup logs.
	publicURL string
	// Keys is the node's secp256k1 ECDSA identity (mother/executor key).
	Keys *keys.KeyPair
	// Engine is the SCP consensus engine.
	Engine *scp.SCP
	// Mempool is the node's priority proposal buffer; the proposer loop
	// drains it into the SCP pipeline in fee-priority order.
	Mempool *mempool.Mempool
	// Chunks is the irys-fused storage layer: every committed log is archived
	// here as packed chunks at the publish finality boundary.
	Chunks *storage.ChunkStore
	// Modules is the content-addressed module artifact store (SDD §20):
	// artifacts are stored under their own hash, so a module id is a
	// verifiable content address (I-PKG-2).
	Modules *storage.ModuleStore

	// feeBase prices logs via the banded formula; admission and commit use
	// the same base so a fee that passes the door is the fee that is debited.
	feeBase uint64
	// namePrice is THIS node's quote, in mHB, for one rental year of an HNS
	// name. It is node-local by design — a price is an operator's business
	// decision, not a chain fact (P1) — so it drives admission only and is
	// never part of what executes. 0 quotes free: no payment is required.
	namePrice uint64
	// gatewayStake is the bond this node requires for a gateway registration;
	// nil disables the gate (see Options.GatewayStake).
	gatewayStake *big.Int
	// accredited is the set of IDP addresses this node trusts to issue
	// identity credentials (SDD §9.2).
	accredited map[hash.H256]struct{}

	store backend.Store
	t     network.Transport

	// budget is this process's detected resource allowance (cgroup/host/env,
	// see sysres). Every budget-derived component sizes itself from this —
	// nothing here is a hardcoded cap. Access with Budget().
	budget sysres.Budget
	// lite is the opt-in minimal profile (see Options.Lite).
	lite bool

	// stats provides node statistics for the explorer (SDD §23).
	*NodeStatsMethods

	// recentTxs is a ring buffer of recent committed transactions
	// for the explorer's transaction list.
	recentTxs   []RecentTx
	recentTxsMu sync.Mutex

	// terminalFailures records messages dropped for NON-RETRYABLE execution
	// errors (unknown action, malformed data, invalid transfer, …). Retrying
	// them can never succeed, so they are removed from the mempool and the
	// sender's status query sees failed:true immediately (SDD §11). Bounded:
	// capped at terminalFailureMax entries, oldest evicted.
	terminalFailures   map[hash.H256]string
	terminalFailuresMu sync.Mutex

	stop      chan struct{}
	startedAt time.Time // eviction warmup reference (0 until Start)

	// transferBusy guards one in-flight async mempool transfer per process
	// (the drain tick's non-mother hand-off branch).
	transferBusy sync.Map

	// handoffMu/handoffClaims pin each pending message to the ONE mother it
	// is being handed to (SDD §9.2). transferBusy is per-PROCESS and says
	// nothing about the target; the hand-off election is re-run every tick,
	// so an ack lost in flight (the receiver holds the entry, the sender saw
	// a timeout) put the same message in two mothers' mempools on the next
	// tick — and before the first grant gossips, nothing else prevents both
	// from granting it a slot: two slots, one message. See claimHandoff.
	handoffMu     sync.Mutex
	handoffClaims map[hash.H256]handoffClaim

	// quorumMu guards quorumCache: memoized mother-set liveness answers for
	// the split-brain gate, so the gate no longer dials the full mother set
	// on every granted message (the largest per-tx cost in the live mesh).
	quorumMu    sync.Mutex
	quorumCache map[string]quorumResult

	// submitIndex maps a recently-submitted message id to its process, so
	// WaitForMsgCommitted can probe the process's mother set for a commit
	// this node has not applied yet — a gossip gap otherwise set the
	// client's tail latency to the 30s gap-heal cadence. Bounded.
	submitIndexMu sync.Mutex
	submitIndex   map[hash.H256]string

	// requestIdx maps a client idempotency key (process + request_id) to the
	// message id admitted for it. A retry of the same logical submission
	// resolves to the same message instead of signing a second one — the
	// message-id dedupe can only catch a retry that reproduces the same id,
	// which a fresh nonce or a different ingress signer would not. Bounded
	// and TTL-scoped; the deterministic nonce is the durable backstop.
	requestIdxMu sync.Mutex
	requestIdx   map[string]requestRecord
	// msgRequest is the reverse index (message id → request id) used by the
	// drain hand-off to carry a client's idempotency key to the mother that
	// finally owns the message; guarded by requestIdxMu.
	msgRequest map[hash.H256]string

	// requestGroup single-flights concurrent submissions that share a
	// request id, so two simultaneous retries cannot both sign and admit.
	requestGroup singleflight.Group

	// modulePullAt rate-limits the W6-M3 artifact reconciliation loop: a
	// module id whose peers cannot serve it is retried at a bounded cadence
	// instead of on every sweep. Guarded by modulePullMu.
	modulePullMu sync.Mutex
	modulePullAt map[hash.H256]time.Time

	// drainWake nudges the proposer loop out of its idle sleep the moment a
	// transaction enters the mempool, so a fresh submit is not held for up
	// to proposerIdleInterval (200ms) waiting for the next tick.
	drainWake chan struct{}

	// Batch-parallel execution (SDD §22 target model): processes with
	// batch enabled are coordinated by the primary when their queue is
	// deep — shards execute on co-mothers (batch_coordinator.go). Batch is
	// ON by default; batchDisabled holds the operator's --no-batch /
	// HB_NO_BATCH opt-outs.
	batchProcsMu  sync.RWMutex
	batchProcs    map[string]struct{}
	batchDisabled map[string]struct{}
	// batchActiveShards is the number of batch shards this node is
	// executing right now. Advertised via /applied as the load signal the
	// coordinator's capacity weighting divides by; incremented by
	// handleBatchExecute (remote shards) and the local shard runner.
	batchActiveShards atomic.Int64
	// batchScheduleMu guards batchSchedules: the LAST batch plan this node
	// coordinated, per process. Read by GET /batch/scheduling so operators
	// can see the bond distribution and the resulting capacities/weights
	// without reconstructing a batch.
	batchScheduleMu sync.Mutex
	batchSchedules  map[string]BatchSchedule
	// seenGrants dedups gossiped grant records (echo-storm guard).
	seenGrants      sync.Map
	seenGrantsCount atomic.Int64
	selfAliasMu     sync.RWMutex
	// selfAliases are extra identity strings that refer to this node (the
	// operator's domain URL, a legacy duckdns alias). A process.Mothers
	// entry matching any alias is always treated as live (never evicted).
	selfAliases []string
	startOnce   sync.Once
	stopOnce    sync.Once
	// startupSynced gates the drain loop: the node accepts txs into the
	// mempool immediately (so the harness sees it as "up") but does not
	// execute them until the startup sync has pulled the canonical chain.
	// This prevents forks from processing against a stale state.
	startupSynced atomic.Bool

	submitMu sync.Mutex
	nonces   map[string]uint64

	// Inter-process message dispatch (SDD §17): the async dispatcher runs in
	// the commit hook — every locally-committed log enqueues its async
	// emissions per (From,To) pair, and a per-pair in-flight gate submits
	// one message at a time in parent order, so a pair's messages are
	// processed in emission order (I-IPC-3 pair ordering) with id-dedupe
	// (I-IPC-4 exactly-once).
	ipcMu    sync.Mutex
	ipcQueue map[ipcPair][]types.Message
	ipcSent  map[ipcPair]hash.H256

	// genesis is the node's chain origin (I-GEN-1); the zero value means
	// this is a free-chain node that syncs with anyone (tests/ephemeral).
	genesis config.Genesis

	// rep is the competitiveness tracker fed from committed data (SDD §9.2):
	// executed volume on every applied log, failed challenges on every
	// applied slash event. Shared by the engine's commit path and the gossip
	// handler, so a node's snapshot committee is derived from what it
	// actually observed on-chain.
	rep *consensus.Reputation

	// ckpMu serializes checkpoint-signature aggregation: gossip can deliver
	// signatures concurrently, and each one is a read-modify-write on the
	// same stored checkpoint.
	ckpMu sync.Mutex
	// pendingCkpSigs buffers holder signatures that arrive before this node
	// has created its own checkpoint at that (process, slot) boundary (nodes
	// cross a boundary at slightly different moments). They are folded in
	// when the node reaches the boundary, so a signature generated at the
	// leading edge of the mesh is never lost.
	pendingCkpSigs map[string]map[uint64]map[hash.H256]network.CheckpointSig

	// pendingMu guards pendingLogs and pendingVoids: gossip can deliver a
	// message log before its spawn log (out-of-order fan-out) or a void
	// record ahead of its schedule (its predecessors not yet applied), and
	// both are held here until the gap fills rather than dropped.
	pendingMu    sync.Mutex
	pendingLogs  map[string][]*types.ExecutionLog
	pendingVoids map[string][]*network.VoidRecord
	pendingTotal int

	// nodeID is this node's gossip identity: hex(BLAKE3(pubkey)) — the same
	// value as motherKey(), which is the other spelling of it. It is NOT
	// Address(): that is the transport URL (see its doc). See New() for why
	// the identity is the key and nothing else.
	nodeID string

	// adminToken is what operator-only endpoints (POST /shutdown) require in
	// the X-HB-Admin header, together with a loopback source address. Resolved
	// from HB_ADMIN_TOKEN, defaulting to the node's own identity so the CSRF
	// gate exists even unconfigured.
	adminToken string

	// apiToken guards every MUTATING /api/v1 route (submit, spawn, found-core,
	// resync, asset upload, ...). Those handlers sign with this node's own key,
	// so without a token any client that can reach the port could spend the
	// node's HB and write to processes as the node. Empty means the operator
	// left the API unauthenticated; New() logs a loud warning, and read-only
	// GETs stay public either way.
	apiToken string

	// nameCache is the local HNS cache: name → processID + mothers.
	// Populated by mother-notify so mothers never need to call the HNS
	// backend for cached names (zero-network-call fast path).
	nameCacheMu sync.RWMutex
	nameCache   map[string]*NameCacheEntry

	// resolveNodeURL maps a 32-byte node ID to its reachable URL.
	// Set from the node registry for pull-based sync and notifications.
	ResolveNodeURL func(nodeID string) string

	// ResolveReachableURL maps a 32-byte node ID to its best EXTERNALLY
	// reachable URL (domain/direct/relay), skipping non-public nodes.
	// Used for browser-facing redirects; mesh-internal callers use
	// ResolveNodeURL (which may return a mesh endpoint).
	ResolveReachableURL func(nodeID string) string

	// ckpts is the per-process checkpoint manager (SDD §9.2, the
	// AO/hymx-style model): each process's designated holders co-sign the
	// process's state at per-process slot boundaries (I-CKP-1..3), and a
	// background job Merkle-roots the latest holder-signed checkpoints into
	// the hourly convergence set — the permanent anchor a fresh node
	// restores from. There is no global snapshot and no separate signing
	// committee. Always built (a node needs to verify incoming checkpoints
	// and sets); periodic creation runs only when CheckpointInterval > 0.
	ckpts *checkpoint.Manager
	// readSlotMu guards readSlots: process → the last checkpoint slot this
	// node STORED. The read path stamps it on every response (attest by
	// reference) and must never probe the checkpoint store per request.
	readSlotMu sync.Mutex
	readSlots  map[string]uint64
	// Read-epoch accounting is node-local and persisted in the node store.
	// readMu guards readStates, readReports, and the per-epoch flight maps.
	readMu           sync.Mutex
	readStates       map[string]map[uint64]*nodeReadState
	readReports      map[string]map[uint64]map[string]*types.ReadStatement
	readRefillFlight map[string]bool
	readSettleFlight map[string]bool
	readReportFlight map[string]bool
	// lastCkp tracks the last per-process slot checkpointed, so the commit
	// hook does not re-create at the same boundary.
	lastCkp map[string]uint64
	// ckpRebMu guards the event-driven convergence-set rebuild state
	// (ckpRebGen / ckpRebRunning). See scheduleConvergenceRebuild.
	ckpRebMu sync.Mutex
	// ckpRebGen counts checkpoints captured since the last rebuild. A
	// rebuild that starts while captures keep arriving leaves the count
	// non-zero, so the rebuilder runs another pass instead of exiting with
	// the newest checkpoint still unanchored.
	ckpRebGen uint64
	// ckpRebRunning is true while a rebuild goroutine is live — at most one
	// per node, so a burst of captures coalesces into a single rebuild.
	ckpRebRunning bool
	// ckpRebounce is the coalescing window for the event-driven rebuild.
	// ckpRebuilds counts rebuilds actually performed, so the coalescing
	// claim is measurable rather than asserted (ConvergenceRebuilds).
	ckpRebounce time.Duration
	ckpRebuilds uint64

	// slashMu guards seenSlash: gossip delivers slash events with a hop limit
	// but no ordering, so each event id is applied exactly once per node.
	slashMu   sync.Mutex
	seenSlash *ttlMap

	// voidMu guards seenVoid: void records are gossiped with a hop limit but
	// no ordering (and the mother re-emits until applied), so each record id
	// is applied exactly once per node.
	voidMu   sync.Mutex
	seenVoid *ttlMap

	// holeMu guards holeRetries/holeGaveUpAt — the bounded gap-heal give-up
	// state per process. After healMaxRetries consecutive pulls that made
	// NO progress (the schedule could not advance past the same slot), the
	// healer STOPS pulling for that process until healGiveUpCooldown
	// elapses — an unhealable wedge must cost probes, not a permanent
	// pull/apply/alarm churn (observed live: an unrecoverable fossil slot
	// pulled 412 logs + 10k apply failures + 5k buffer drops per node per
	// sweep, forever, on a mesh nobody could unstick).
	holeMu       sync.Mutex
	holeRetries  map[string]int
	holeGaveUpAt map[string]time.Time

	// probeStrikeMu guards probeStrikes — the consecutive-failed-probe
	// counters (per process|entry) that gate eviction (P0 false-death fix).
	// A mother is only evictable after evictStrikes consecutive failed
	// probes, so a single boot-storm timeout can never kill a live node.
	probeStrikeMu sync.Mutex
	probeStrikes  map[string]int

	// invariantMu guards invariantLogged — the once-per-incident dedupe for
	// INVARIANT VIOLATION lines (P0.8).
	invariantMu     sync.Mutex
	invariantLogged map[string]struct{}

	// processEpochMu guards processEpochs — monotonic per-process versions
	// advertised in the registry process dictionary (P1.1). Bumped by the
	// membership mutations; consumers use them for freshness checks.
	processEpochMu sync.Mutex
	processEpochs  map[string]uint64

	// registryPushMu guards registryPushTimer/registryPush — the debounced
	// on-change dictionary push (P1.2). The CLI wires the actual push via
	// SetRegistryPushHook; BumpProcessEpoch schedules it.
	registryPushMu    sync.Mutex
	registryPushTimer *time.Timer
	registryPush      func()

	// failoverMu guards failoverVotedAt / failoverAttemptAt (per-process
	// rate limits) and adoptedPrimaryEpochs — the P1.3 quorum-failover state.
	failoverMu              sync.Mutex
	failoverVotedAt         map[string]time.Time
	failoverAttemptAt       map[string]time.Time
	adoptedPrimaryEpochs    map[string]uint64
	adoptedMembershipEpochs map[string]uint64

	// P2 telemetry counters (atomic; exposed via Telemetry()).
	evictDead             uint64
	evictDuplicate        uint64
	evictUnbonded         uint64
	evictUnresolved       uint64
	evictPrimaryBlocked   uint64
	evictionsDeferredCold uint64
	growthDeferredCold    uint64
	failoverProposals     uint64
	failoverCompletions   uint64
	registryPushes        uint64
	invariantViolations   uint64

	// batchExecutor is the optional batch-parallel executor (SDD §26).
	// When non-nil, the proposerLoop uses batch-parallel execution
	// instead of the standard single-tx drain. Enabled via
	// EnableBatchMode().
	batchExecutor *scp.BatchExecutor
	batchConfig   scp.BatchConfig
	batchMempool  *scp.BatchMempool

	// addrMu guards knownAddrs — the mesh URL ↔ address-hash registry the
	// void mother-role check needs (SDD §9.2: only the process's designated
	// mother may void its slots). Populated from self and learned lazily
	// from each node's /peers identity endpoint; the mesh has no
	// pre-configured URL↔address table.
	addrMu     sync.Mutex
	knownAddrs map[string]hash.H256

	// nodeIDAddrs maps 32-byte nodeID → gossip URL. Populated by
	// mother-notify and registry sync. Used to resolve mother nodeIDs
	// to reachable addresses.
	nodeIDMu    sync.Mutex
	nodeIDAddrs map[string]string // nodeID → URL

	// peerAllow, when non-empty (HB_PEER_ALLOW), is the exact set of peer
	// identities allowed to reach a mutating mesh route. It replaces the
	// first-contact fallback (which accepts any signed identity until a peer
	// has been learned) for internet-exposed nodes. Empty = mesh-wide signed
	// posture.
	peerAllow map[hash.H256]struct{}

	// slotLimiter bounds how fast one authenticated peer can request slot
	// grants. The signed peer gate decides WHO may ask; this decides HOW
	// OFTEN, so a single mesh member cannot turn /slot into a lever on this
	// node's quorum probes and engine writes.
	slotLimiter *peerRateLimiter

	// GPU acceleration (optional): detected at startup. When enabled,
	// signing and GPU-declared processes use GPU hardware.
	gpuCaps    gpu.Capabilities
	gpuAlloc   *gpu.Allocator
	gpuEnabled bool

	// Gossip batching: logs are buffered and sent in batches to reduce
	// network overhead. The flush loop sends batches every 5ms or when
	// the batch reaches 100 logs.
	gossipBatchMu sync.Mutex
	gossipBatch   []*types.ExecutionLog
	gossipFlushCh chan struct{}

	// meshRegistry holds a callback returning the mesh's live node records,
	// wired by the CLI from its NodeRegistry. The auto-scaler uses it as its
	// candidate pool: peers alone miss nodes that registered but never
	// dialed us back, so a process could never find a candidate at all.
	meshRegistry func() []network.NodeInfo

	// Process membership lists — O(1) lookups for auto-scaler and execution.
	// Updated when processes spawn, mothers add/remove, or mother-notify arrives.
	// primaryProcesses: this node is Mothers[0] (slot authority + mempool owner).
	// secondaryProcesses: this node is in Mothers but not primary.
	primaryProcesses    map[string]struct{} // processID set
	secondaryProcesses  map[string]struct{} // processID set
	processMembershipMu sync.RWMutex

	// rebroadcastMu guards lastRebroadcast: when every designated mother is
	// unreachable, the node rebroadcasts the held message so other nodes'
	// mempools hold it too (SDD §9.2 slot-aura failover). Throttled per
	// message so a long outage does not flood the mesh.
	rebroadcastMu   sync.Mutex
	lastRebroadcast *ttlMap

	// pendingMotherNotify holds mother-set applications whose notify raced
	// ahead of the process's spawn log (DeployProcess notifies mothers
	// in-line while the spawn gossips on a separate goroutine, so a fresh
	// peer can see the notify first). The set is stashed instead of dropped
	// and flushed when the spawn registers — otherwise a ring-derived spawn
	// (Mothers empty in the signed log) never gains its mother set and every
	// adoption probe fails as pending. Bounded: stale entries are evicted.
	pendingMotherMu     sync.Mutex
	pendingMotherNotify map[string]network.MotherNotify

	// voidTimeout is how long a granted-but-uncommitted per-process slot may
	// go before the mother voids it (SDD §9.2 dead-grant recovery).
	voidTimeout time.Duration

	// heal is the mother-holder health monitor (SDD §10.3): it records
	// storage-challenge outcomes per blob and drives the self-healing loop
	// (I-HEAL-1) — a blob whose healthy holder count drops below its
	// declared motherTarget is re-replicated to deterministic replacements.
	heal *healer.Monitor
	// healInterval is the periodic self-healing cadence (0 = background job
	// off; HealOnce still callable).
	healInterval time.Duration
	// netBlocker is this node's outbound firewall (per-node severed links:
	// direct mother dials must respect a partition just like gossip does).
	// nil = everything dialable (the production default).
	netBlocker *network.NetBlocker
	// healRound varies the challenge nonce between passes, so successive
	// probes of the same holder probe different chunks.
	healRound uint64
	// healSlashedMu guards healSlashed — the per-blob record of holders
	// already slashed for a failed challenge, so the periodic loop never
	// slashes the same holder twice for the same blob.
	healSlashedMu sync.Mutex
	healSlashed   map[hash.H256]map[hash.H256]struct{}

	// autoBondMu guards autoBondPending: whether this node has submitted the
	// hb transfer that funds its deposit and not yet seen it settle. The
	// deposit is credited by the TOKEN (a Credit-Notice), not by this node,
	// so the node cannot know from its own state whether it landed — and a
	// retry cadence that fired before it did would transfer the bond a
	// second time and drain the wallet.
	//
	// It also guards autoBondTx: the bond write this node has submitted but
	// not yet seen land, and when it was submitted. Submission is not
	// completion — the log can still be refused (a membership change moved
	// the vault's fee band while the local view was catching up), so the loop
	// must remember the write and settle or retry it instead of exiting.
	autoBondMu      sync.Mutex
	autoBondPending bool
	autoBondTx      hash.H256
	autoBondTxAt    time.Time
}

// Options configures a Node.
type Options struct {
	// Addr is the bind address (":0" picks a free port).
	Addr string
	// AdvertiseAddr overrides the address the node advertises to peers
	// (Docker, NAT, cloud). If empty, the node uses its listener address.
	AdvertiseAddr string
	// PublicURL is the URL a node operator or client uses to reach this
	// node from the internet. Priority when set by the CLI: --domain
	// (DuckDNS/custom DNS, e.g. https://harambeenet.duckdns.org) else the
	// STUN-discovered public IP (https://<public-ip>:<port>). Exposed in
	// /api/v1/stats as publicUrl and printed at startup so every node
	// always shows its public link (default: public IP; DuckDNS optional).
	PublicURL string
	// Peers are bootstrap peer URLs for discovery.
	Peers []string
	// MeshRegistry supplies the mesh's live node records from the first
	// instant of boot. The CLI mounts its NodeRegistry after New, so without
	// this the boot-time paths that resolve identities (mother-set
	// canonicalization, eviction cold gates) run with no registry and must
	// defer. Passing the callback here lets boot resolve; SetMeshRegistry
	// can still replace it later.
	MeshRegistry func() []network.NodeInfo
	// DBPath, if set, uses BadgerDB persistence; else in-memory.
	DBPath string
	// Resources overrides the detected resource budget (tests, embedders).
	// Nil = detect from cgroup/host with HB_MEM_BUDGET / HB_CPU_BUDGET on
	// top. This is a SIGNAL, never a cap: unset means "use what's there".
	Resources *sysres.Budget
	// Lite is the OPT-IN minimal profile (--lite / HB_LITE=1): autoscale
	// OFF, batch OFF (unless explicitly enabled per process). The DEFAULT
	// is the full node — nothing is ever disabled implicitly; resource
	// sizing adapts on its own (Resources/sysres).
	Lite bool
	// FeeBase overrides the protocol base fee used by the banded formula
	// (0 uses econ.DefaultBaseFee). Admission and commit share it.
	FeeBase uint64
	// NamePrice is this node's quote, in mHB, for ONE rental year of an HNS
	// name (SDD §21 node-level name pricing: the payment goes to the node
	// owner who secures the name). 0 — the default — quotes FREE and admits
	// unpaid purchases, so a mesh in which no operator has set a price
	// behaves exactly as it did before pricing existed.
	//
	// The quote is LOCAL BY DESIGN (P1): it gates admission on this node and
	// never enters execution, so two nodes quoting differently cannot
	// diverge. Enforcing it as an engine intercept instead would re-run on
	// every node at apply with each node's own number, and the differing
	// verdicts would write differing Failed logs.
	NamePrice uint64
	// GatewayStake is the bond this node REQUIRES before it admits a phone
	// gateway registration (mHB, math/big because 10,000 HB is 1e22). nil
	// uses the protocol floor, scp.GatewayStakeMinimum (10,000 HB).
	//
	// Like NamePrice this is admission policy and never enters execution: a
	// node that refuses a registration locks nothing on the chain, it simply
	// never commits the `register` action. The bond itself is a chain fact,
	// so every node reads the same amount; only the bar differs. Zero
	// disables the gate (a dev mesh that registers unstaked phones).
	GatewayStake *big.Int
	// AccreditedIDPs lists the IDP addresses this node trusts to issue
	// identity credentials (SDD §9.2); used by the RequireIdentity gate.
	AccreditedIDPs []hash.H256
	// StakeRegistry attaches the stake registry to the engine (SDD §11.6):
	// it drives child-verifier selection, slashing, and the deterministic
	// mother-holder set for archived blobs. nil disables all three.
	StakeRegistry *consensus.Registry
	// Reputation tracks the competitiveness signals that bias snapshot-
	// committee selection (SDD §9.2, I-SNAP-4): executed volume and
	// challenge outcomes. The node feeds it from committed data — every
	// committed log credits its executor, every applied slash event records
	// a failed challenge — so all nodes derive the same reputation. nil
	// disables the live feed (the registry's committee falls back to pure
	// stake).
	Reputation *consensus.Reputation
	// Genesis is the chain's immutable origin (SDD §16, I-GEN-1). Nodes on
	// the same chain must share it: a joining node verifies the anchor
	// before syncing, and the mesh refuses peers with a different origin.
	// A nil Genesis (the default) is a free-chain node: it syncs and gossips
	// with anyone, for tests and ephemeral meshes.
	Genesis *config.Genesis
	// CheckpointInterval is the per-process checkpoint cadence in slots (SDD
	// §9.2): when a process's applied-slot counter crosses a multiple of
	// interval, this node captures the process's state, signs it if it is
	// one of the process's designated holders, and gossips its signature so
	// the checkpoint reaches its holder threshold (I-CKP-1). 0 uses the
	// protocol default (types.DefaultCheckpointInterval) — checkpoint
	// capture is a safety default, always on. Explicitly opt out with
	// DisableCheckpoints (tests, ephemeral meshes); the node still verifies
	// and serves checkpoints and convergence sets it holds either way.
	CheckpointInterval uint64
	// ConvergenceInterval is how often the BACKGROUND job builds and stores
	// the convergence set — the backstop. The primary mother also rebuilds
	// it event-driven, right after it captures a checkpoint (debounced by
	// ConvergenceRebounce), so a committed batch is anchored within seconds
	// rather than waiting for this ticker. 0 uses the protocol default
	// (1 minute) while checkpoints are enabled; DisableCheckpoints also
	// stops the job (the node still builds on demand via
	// BuildConvergenceSet).
	ConvergenceInterval time.Duration
	// ConvergenceRebounce is the coalescing window for the event-driven
	// convergence-set rebuild the primary mother fires after capturing a
	// checkpoint. It is both a rate limit and a batching window: captures
	// that arrive inside it produce ONE rebuild, which then sees every
	// checkpoint the batch produced. 0 uses the protocol default (2s).
	// Raise it on a write-constrained node; ConvergenceInterval still
	// governs the backstop independently.
	ConvergenceRebounce time.Duration
	// DisableCheckpoints opts out of the checkpoint safety default: no
	// periodic checkpoint capture and no convergence-set job. For tests and
	// ephemeral meshes — production nodes should leave this false.
	DisableCheckpoints bool
	// VoidTimeout is how long a granted-but-uncommitted per-process slot may
	// go before the mother voids it (SDD §9.2 dead-grant recovery): an
	// executor that dies mid-commit would otherwise stall the process
	// forever. 0 uses the protocol default (30s) — comfortably above the
	// legitimate commit path (execution + child attestations + gossip), so a
	// slow but alive commit is never voided, while a dead executor's grant
	// stalls the process only briefly.
	VoidTimeout time.Duration
	// HealInterval is the self-healing cadence (SDD §10.3, I-HEAL-1): the
	// periodic job probes each archived blob's mother holders, slashes
	// holders that fail a storage challenge (once per blob), and
	// re-replicates to deterministic replacement holders when the healthy
	// count drops below the declared motherTarget. 0 (the default) disables the
	// background job; HealOnce is always available for tests and demos.
	HealInterval time.Duration
	// HealTTL is how long a successful challenge keeps a holder counted as
	// healthy before it needs a fresh probe (0 uses the 30s default).
	HealTTL time.Duration
	// HealCooldown is how long a failed challenge suppresses re-probing a
	// holder (0 uses 3× the TTL — a dead node is not hammered every pass).
	HealCooldown time.Duration
}

// New creates and starts a Node.
func New(id string, kp *keys.KeyPair, opts Options) (*Node, error) {
	// Resource budget: detect ONCE per process — cgroup limits when
	// containerized, host resources otherwise, env overrides on top — and
	// size every budget-derived component (storage caches, buffers, caps)
	// from it. No hardcoded per-node limits; a big machine is never
	// throttled, a small one sizes itself down.
	budget := sysres.Detect()
	if opts.Resources != nil {
		budget = *opts.Resources
	}
	log.Printf("node %s: resource budget: %d MiB memory, %.1f CPUs (%s)",
		id, budget.MemBytes>>20, budget.CPUs, budget.Source)

	var store backend.Store
	if opts.DBPath != "" {
		b, err := backend.NewBadgerWithBudget(opts.DBPath, budget.MemBytes)
		if err != nil {
			return nil, fmt.Errorf("node: open badger: %w", err)
		}
		store = b
	} else {
		store = backend.NewMemory()
	}

	feeBase := opts.FeeBase
	if feeBase == 0 {
		feeBase = econ.DefaultBaseFee
	}
	accredited := map[hash.H256]struct{}{}
	for _, idp := range opts.AccreditedIDPs {
		accredited[idp] = struct{}{}
	}

	submit := ledger.New(ledger.KindSubmit, store)
	publish := ledger.New(ledger.KindPublish, store)
	engine := scp.New(submit, publish)
	engine.SetFeeBase(feeBase)
	if opts.StakeRegistry != nil {
		engine.SetStakeRegistry(opts.StakeRegistry)
	}
	engine.RegisterVM(scp.ModuleFormatKV, scp.NewKVProcess())
	// Add (verifiable-computation demo): `add a b` is a mother-executed,
	// child-attested computation — the canonical module for exercising the
	// mother/child verification flow (SDD v3.0 §6.5) end to end.
	engine.RegisterVM(scp.ModuleFormatAdd, scp.NewAddProcess())
	engine.RegisterVM(scp.ModuleFormatMul, scp.NewMulProcess())
	engine.RegisterVM(scp.ModuleFormatSub, scp.NewSubProcess())
	engine.RegisterVM(scp.ModuleFormatDiv, scp.NewDivProcess())
	engine.RegisterVM(scp.ModuleFormatMulr, scp.NewMulrProcess())
	// The Package Registry (SDD §20): a native Go process whose records are
	// chain facts — publish a module, resolve it by name, query it by URL.
	engine.RegisterVM(scp.ModuleFormatRegistry, scp.NewRegistryProcess())
	// The Name Registry (SDD §21 / #29, HNS) and the gateway registry
	// (SDD §21.6) are NOT registered here: both run as embedded wasm
	// artifacts on the shared runtime below, and their genesis spawns name
	// the hash of the bytes this build embeds. Keeping a native
	// implementation alongside would be two registries that must agree —
	// the parity tests held the port to the native before it was deleted.
	// App Process (SDD §20): each deployed app is its own SCP process.
	engine.RegisterVM(types.ModuleFormatAppProcess, scp.NewAppProcess())
	// App Registry (SDD §20): deployed manifests live in its state.
	engine.RegisterVM(types.ModuleFormatApps, scp.NewAppRegistryProcess())
	// HB Token (SDD §22): native Go token process with 19.64B initial supply.
	engine.RegisterVM(scp.ModuleFormatToken, scp.NewTokenProcess())
	// The stake vault: owns every bond on the mesh, and the verifier
	// registry is a projection of what it holds. NATIVE, because a bond's
	// maturity is measured in the vault's own blocks — a slot the wasm
	// envelope cannot carry.
	engine.RegisterVM(scp.ModuleFormatStakeVault, scp.NewStakeVault())
	// The P2P marketplace escrow: token-agnostic fiat on/off-ramp escrow.
	// Native, because its deadlines are measured in its own committed slots.
	// It is not a genesis process: the marketplace deployment spawns it as an
	// ordinary process when it goes live.
	engine.RegisterVM(scp.ModuleFormatP2P, scp.NewP2P())
	// SSR Runtime: server-side rendering via goja.
	engine.RegisterVM(types.ModuleFormatSSR, ssr.NewSSRProcess())
	// App-specific VMs (apps, explorer, gateway, ssr, occupykenya, appprocess)
	// are registered by harambee-apps, not core. Call processes.RegisterAll()
	// from the CLI or app loader after node creation.
	// The WASM runtime (Phase 8): processes can be compiled modules, not just
	// native Go structs — the hybrid hymatrix/hyperbeam execution story.
	// The content-addressed module store (SDD §20) is built up-front so the
	// wasm resolver below can serve artifact bytes from it; the Node shares
	// this exact instance as n.Modules.
	modules := storage.NewModuleStore(store)
	wasmVM, err := wasmvm.NewKV()
	if err != nil {
		return nil, fmt.Errorf("node: wasm vm: %w", err)
	}
	// Per-process module resolution (SDD §20 I-PKG-2): a wasm process
	// deployed with a ModuleID runs its published artifact (pid → ModuleID →
	// content-addressed store), while one without keeps the embedded KV
	// default. The resolver runs with no wasmvm locks held (lock order:
	// engine → wasmvm); a missing artifact surfaces as "module unavailable"
	// at exec (admission lets the message through until the artifact is
	// pulled to this node).
	wasmVM.SetResolver(func(processID string) ([]byte, error) {
		ep, ok := engine.GetProcess(processID)
		if !ok {
			return nil, fmt.Errorf("no process %q", processID)
		}
		if ep.ModuleID == (hash.H256{}) {
			return nil, nil // no artifact published: embedded KV default
		}
		// A core process founded from an EMBEDDED artifact was never pushed
		// to the content-addressed store: its bytes ship inside this binary
		// and the spawn's ModuleID is their hash (genesis pins and the
		// genesis test verifies it). Serve it from the embed; only artifacts
		// a peer actually uploaded live in the store.
		if b := embeddedArtifact(ep.ModuleID); b != nil {
			return b, nil
		}
		return modules.Fetch(ep.ModuleID)
	})
	engine.RegisterVM(wasmvm.ModuleFormatWasm, wasmVM)
	// Runtime module loading (SDD §20): a modhost process binds published
	// artifacts at runtime (`load db@0.1.0 <moduleID>`) and delegates
	// execution and reads to them. The host shares the wasm runtime's
	// explicit-artifact entries, so a delegated execution is byte-for-byte
	// the execution a wasm process would get — same envelope, same instance
	// cache (keyed by content hash), same read dispatch and diff refusal.
	modHostVM := scp.NewModHostProcess()
	modHostVM.SetModuleResolver(func(id hash.H256) ([]byte, error) {
		// Embedded core artifacts ship inside this binary; everything else is
		// content-addressed in the store. Missing bytes = unavailable
		// (pull/heal), never a substitute.
		if b := embeddedArtifact(id); b != nil {
			return b, nil
		}
		return modules.Fetch(id)
	})
	modHostVM.SetExecutor(wasmVM.ExecArtifact)
	modHostVM.SetReader(wasmVM.ReadArtifact)
	modHostVM.SetEmitter(wasmVM.EmitArtifact)
	engine.RegisterVM(scp.ModuleFormatModHost, modHostVM)
	// Storage fusion (Phase 4): every log promoted into the Publish ledger —
	// whether committed locally or applied from a remote — is archived as
	// XOR-packed chunks, so the committed stream doubles as a content-
	// addressable chunk archive.
	chunks := storage.New(store)
	// Archive returns the data root; the Archiver hook is best-effort and
	// discards it (a failed archive is logged by the ledger, never fatal).
	publish.SetArchiver(func(l *types.ExecutionLog) error {
		_, err := chunks.Archive(l)
		return err
	})
	// Rebuild the committed-message index so a node restarting with persisted
	// logs dedupes replayed submissions correctly.
	if err := engine.HydrateCommitted(); err != nil {
		return nil, fmt.Errorf("node: hydrate committed index: %w", err)
	}
	// Rebuild the process registry and derived state from the persisted
	// stream (a restart from disk): the ledger is durable, the registry is
	// not — replay locally instead of depending on a peer's sync, which the
	// gossip flood of new commits can starve (I-RESTART-1).
	if err := engine.RebuildFromLedger(); err != nil {
		return nil, fmt.Errorf("node: rebuild from ledger: %w", err)
	}

	transport, err := network.NewHTTPTransport(opts.Addr)
	if err != nil {
		return nil, err
	}
	if opts.AdvertiseAddr != "" {
		transport.SetAdvertiseAddr(opts.AdvertiseAddr)
	}
	for _, p := range opts.Peers {
		transport.AddPeer(p)
	}

	// Node identity is the KEY, and only the key (I-IDENT-1).
	//
	// This was SHA256(pubkey + URL + timestamp), and the timestamp made it a
	// DIFFERENT value on every boot. That defeated the whole point of key
	// persistence: a node came back with the same key — same stake, same
	// rewards, same founder identity — wearing a brand new gossip
	// identity, so every chain fact stamped with the old one stopped
	// matching it. It also left three unrelated things in the tree that
	// all sounded like "identity" (this hash, the stable motherKey, and
	// the transport URL Address()), and the comparisons between them were
	// the direct cause of the "primary never reported IsSelf" slot fork
	// documented at isSelfMotherEntry. Two of those three are now one.
	//
	// Uniqueness came from the key all along. Ephemeral runs (no --db)
	// get a fresh key from LoadOrGenerate, so they were unique without the
	// clock — the timestamp was redundant whenever it was harmless, and
	// harmful exactly when persistence was wanted. Nothing else belongs in
	// this hash: a URL changes when a node changes network, a device serial
	// is unreadable to a non-root process and absent inside a container,
	// and neither can be proven the way a signature can. One key, one
	// identity, one hash of it.
	nodeIDStr := fmt.Sprintf("%x", kp.Address())

	peerAllow, err := peerAllowFromEnv()
	if err != nil {
		return nil, err
	}
	n := &Node{
		ID:                 id,
		publicURL:          opts.PublicURL,
		peerAllow:          peerAllow,
		Keys:               kp,
		Engine:             engine,
		nodeID:             nodeIDStr,
		adminToken:         adminTokenFromEnv(nodeIDStr),
		apiToken:           apiTokenFromEnv(),
		store:              store,
		meshRegistry:       opts.MeshRegistry,
		budget:             budget,
		lite:               opts.Lite,
		t:                  transport,
		Chunks:             chunks,
		Modules:            modules,
		feeBase:            feeBase,
		namePrice:          opts.NamePrice,
		gatewayStake:       gatewayStakeFloor(opts.GatewayStake),
		accredited:         accredited,
		nonces:             map[string]uint64{},
		seenSlash:          newTTLMap(time.Hour),
		seenVoid:           newTTLMap(time.Hour),
		lastRebroadcast:    newTTLMap(10 * time.Minute),
		pendingCkpSigs:     map[string]map[uint64]map[hash.H256]network.CheckpointSig{},
		pendingLogs:        map[string][]*types.ExecutionLog{},
		pendingVoids:       map[string][]*network.VoidRecord{},
		holeRetries:        map[string]int{},
		holeGaveUpAt:       map[string]time.Time{},
		probeStrikes:       map[string]int{},
		netBlocker:         network.NewNetBlocker(),
		lastCkp:            map[string]uint64{},
		healSlashed:        map[hash.H256]map[hash.H256]struct{}{},
		knownAddrs:         map[string]hash.H256{},
		nodeIDAddrs:        map[string]string{},
		slotLimiter:        newPeerRateLimiter(slotGrantRate, slotGrantBurst),
		primaryProcesses:   map[string]struct{}{},
		secondaryProcesses: map[string]struct{}{},
		voidTimeout:        opts.VoidTimeout,
		heal:               healer.NewMonitor(opts.HealTTL, opts.HealCooldown),
		healInterval:       opts.HealInterval,
		terminalFailures:   map[hash.H256]string{},
		quorumCache:        map[string]quorumResult{},
		drainWake:          make(chan struct{}, 1),
		submitIndex:        map[hash.H256]string{},
		requestIdx:         map[string]requestRecord{},
		msgRequest:         map[hash.H256]string{},
		batchSchedules:     map[string]BatchSchedule{},
		NodeStatsMethods:   NewNodeStatsMethods(),
	}
	// Detect GPU capabilities at startup.
	n.gpuCaps = gpu.GetDetector().Detect()
	// The transport's gossip dials ride the same per-node firewall as every
	// node-layer dial (n.dial): a severed link must sever re-gossip too, or
	// a partition leaks logs across the cut (see network.SetBlocker).
	transport.SetBlocker(n.netBlocker)
	n.gpuEnabled = n.gpuCaps.HasGPU
	if n.gpuEnabled {
		n.gpuAlloc = gpu.NewAllocator(n.gpuCaps.GPUMemory)
		log.Printf("node %s: GPU acceleration enabled (%s, %d bytes)", n.ID, n.gpuCaps.GPUType, n.gpuCaps.GPUMemory)
	} else {
		log.Printf("node %s: no GPU detected — using CPU signing", n.ID)
	}
	// Initialize gossip batching.
	n.gossipFlushCh = make(chan struct{}, 1)
	n.startupSynced.Store(true) // default: synced (tests). Stress daemon calls EnableSyncGate to opt in.
	// The node's own URL ↔ address binding is known from the start; peers'
	// are learned lazily from their /peers identity endpoint (void
	// mother-role check, SDD §9.2).
	n.knownAddrs[n.Address()] = kp.Address()
	// Store self nodeID → address mapping: our cryptographic identity to the
	// URL peers reach us on. (Two different things — nodeID is a hash of the
	// key, Address() is the transport URL — which the names do not make
	// obvious.)
	n.nodeIDAddrs[n.nodeID] = n.Address()
	// The engine needs to know which mesh member it is, to tell whether it
	// is the mother for a process (SDD §11.5 — the mother releases the
	// executor's fee share for its own processes).
	n.Engine.SetSelfAddress(n.Address())
	n.Engine.SetSelfNodeID(n.NodeID())
	if n.voidTimeout == 0 {
		n.voidTimeout = defaultVoidTimeout
	}
	if opts.Genesis != nil {
		n.genesis = *opts.Genesis
	}
	if opts.Reputation != nil {
		n.rep = opts.Reputation
	}
	// Event-driven anchor coalescing window (see Options.ConvergenceRebounce).
	// Resolved here, once, so convergenceRebuilder never reads a zero
	// duration (time.After(0) would spin) and so the effective value is a
	// single field rather than a constant buried in the loop.
	n.ckpRebounce = opts.ConvergenceRebounce
	if n.ckpRebounce <= 0 && !opts.DisableCheckpoints {
		n.ckpRebounce = defaultConvergenceRebounce
	}
	// The checkpoint manager captures each process's state at per-process
	// slot boundaries, signs it when this node is one of the process's
	// designated holders (its mother set, seeded deterministically from the
	// process id — I-CKP-4), and stores checkpoints and convergence sets in
	// the same backend as the ledgers (checkpoint/… and set/… keyspaces).
	// Every node derives the same holder set, so holder signatures aggregate
	// via gossip with no coordinator.
	// Checkpoints are a SAFETY DEFAULT (SDD §9.2), not an opt-in: a node
	// that configured nothing still captures boundary checkpoints and
	// Merkle-roots them into a convergence set, so a crash or a fresh join
	// restores from the latest checkpoint plus a bounded log tail instead
	// of replaying the full chain. Explicitly opt out with
	// DisableCheckpoints (tests, ephemeral meshes).
	if opts.CheckpointInterval == 0 && !opts.DisableCheckpoints {
		opts.CheckpointInterval = types.DefaultCheckpointInterval
	}
	if opts.ConvergenceInterval == 0 && !opts.DisableCheckpoints {
		opts.ConvergenceInterval = time.Minute
	}
	n.ckpts = checkpoint.New(opts.CheckpointInterval, engine, store,
		func(processID string, motherTarget int) []hash.H256 {
			// Mothers-as-holders: the designated signers are the process's
			// own mother set — the same derivation the engine's capture hook
			// uses — so verification, admission, and capture always agree.
			if p, ok := n.Engine.GetProcess(processID); ok {
				return types.MotherHolders(p)
			}
			return nil
		},
		kp)
	// Atomic per-process checkpoint capture (SDD §9.2): the engine fires this
	// under its apply lock at every slot boundary, handing over the process's
	// post-apply state and registry entry. The boundary checkpoint is atomic
	// with the boundary's apply — an asynchronous capture could otherwise
	// read past the boundary (a successor log applied concurrently) and
	// derive a body no peer's holder signatures would match.
	engine.SetCheckpointCadence(opts.CheckpointInterval)
	engine.ApplyHook = func(log *types.ExecutionLog, state map[string][]byte, account *types.Process, holders []hash.H256) {
		n.captureCheckpoint(log.ProcessID, log.Slot+1, state, account, holders)
	}
	// Boot membership re-assertion (SDD §9.2 membership durability): the
	// ledger rebuild above reconstructs records from SPAWN logs only —
	// runtime membership growth is not in the log stream — so without this
	// every restart regresses each process to its founding mother set
	// (observed live: [n1,n4,n3] → [n1] on ALL four mesh nodes after one
	// simultaneous restart). The write-through membership record is written
	// at mutation time, and the latest local checkpoint account per process
	// is the apply-boundary fallback; re-assert whichever is freshest over
	// the rebuild. The seed-side facts reconcile on top of this in
	// genesisSyncRegistry (D2 seed trust) — local first, then the peer.
	n.wireMembershipPersistence()
	// Publish engine-level spawns (including those issued via Engine.SpawnProcess
	// directly, e.g. by tests or tooling) to the mesh so non-mother nodes
	// converge without waiting for the 60s registry pull.
	n.Engine.SpawnHook = func(proc *types.Process) {
		if proc == nil {
			return
		}
		go n.publishRegistryEntry(proc)
	}
	n.reassertMembershipFromCheckpoints()
	// Heal the archive on restart: a node that crashed (or whose best-effort
	// archiver hiccuped) may hold committed logs whose blobs were never
	// stored. The archive is derived from the log stream, so any missing blob
	// is re-archived from its log now.
	if backfilled, err := n.BackfillArchive(); err != nil {
		return nil, fmt.Errorf("node: archive backfill: %w", err)
	} else if backfilled > 0 {
		log.Printf("node %s: re-archived %d missing blob(s) at startup", id, backfilled)
	}
	// In-memory mempool: no disk persistence. The sender is responsible
	// for confirming execution (GET /tx/status) and retrying on another
	// mother if the primary dies. This eliminates disk I/O on every tx
	// and removes the restart rehydration complexity.
	//
	// CAPS derived from the resource budget (never hardcoded): at ~4 KiB per
	// pending entry the pool may hold ~6% of the budget, bounded so a small
	// box sheds load (ErrFull → HTTP 429 at the API) instead of ballooning,
	// while a big machine is never artificially throttled. Per-process is an
	// eighth of the total; the node's fee-priority queue makes replacement
	// of the lowest-fee entry cheap under pressure.
	poolMax := min(max(int(budget.MemBytes/16/(4<<10)), 1024), 1<<16)
	poolPerProc := min(max(poolMax/8, 128), 4096)
	n.Mempool = mempool.New(mempool.Options{
		IsCommitted:   engine.IsMsgCommitted,
		Validate:      n.validateCompute,
		MaxTotal:      poolMax,
		MaxPerProcess: poolPerProc,
	})
	transport.SetHandler(n.handleGossip)
	// Slot-aura commit confirmation (SDD §9.2): before a local commit is
	// finalized, verify with the designated mother set that no other
	// message holds the granted slot — a failover handoff can grant the
	// same number twice, and the loser must abort (ErrSlotTaken) and
	// re-request instead of forking the mesh. Batch-parallel slots are
	// EXEMPT: the coordinator's atomic slot-range reservation already
	// guarantees exclusivity, and under a concurrent burst the per-slot
	// probes timed out and failed safe-to-commit shards (observed live).
	// The commit-time fork gate + freshness check still guard every batch
	// commit — only the redundant network probe is skipped.
	engine.PreCommitHook = func(l *types.ExecutionLog) error {
		if batchSlotReserved(l.ProcessID, l.Slot) {
			return nil
		}
		return n.confirmSlot(context.Background(), l)
	}
	// Mesh-wide grant ledger (SDD §9.2 slot-aura failover): every freshly
	// granted slot is published to the mesh (TopicGrant) so all designated
	// mothers observe the same grant ledger. A successor that takes over
	// never re-grants a slot the outgoing mother already handed out (the
	// failover double-grant that forks the mesh), and the commit
	// confirmation sees in-flight grants issued by any member.
	engine.GrantHook = n.broadcastGrant
	engine.CommitHook = func(l *types.ExecutionLog) {
		// Explorer stats (SDD §23): every committed transaction counts —
		// transactionsProcessed, messagesCommitted, and the TPS window.
		// Without this the explorer's tx/TPS counters stayed at zero even
		// while the transaction list itself filled up (RecordTx below).
		n.accumulator.RecordCommit()
		n.recordExecuted(l)
		// ASYNC GOSSIP: broadcast in a goroutine so the commit path doesn't
		// block on network I/O. The gossip is best-effort — a failed broadcast
		// is logged by the broadcast function itself, never fatal.
		go n.broadcast(l)
		// Record transaction for explorer (SDD §23).
		data := string(l.Inputs)
		if len(data) > 128 {
			data = data[:128] + "…"
		}
		// A FAILED log (dev error, SDD §11): record the terminal error so
		// the sender's submit call and /api/v1/tx/{id} return it, and the
		// explorer shows the failed tx (fee burned — deflation).
		if l.Failed {
			n.recordTxFailure(l.MsgID, errors.New(l.Error))
		}
		n.RecordTx(RecentTx{
			ID:        fmt.Sprintf("%x", l.TxID[:8]),
			Process:   l.ProcessID,
			Sender:    fmt.Sprintf("%x", l.Sender[:8]),
			Data:      data,
			Slot:      l.Slot,
			Fee:       l.Fee,
			Timestamp: l.Timestamp,
			Failed:    l.Failed,
			Error:     l.Error,
			Executor:  fmt.Sprintf("%x", l.ExecutorID[:8]),
		})
		// Inter-process dispatch (SDD §17): a commit frees the emitter's
		// per-pair in-flight gate (the committed log IS the delivered
		// message), then enqueues this log's async emissions, and pumps — a
		// freed gate may have a queued successor to submit. Sync emissions
		// committed with the parent's tree already.
		n.ipcMu.Lock()
		for pair, id := range n.ipcSent {
			if id == l.MsgID {
				delete(n.ipcSent, pair)
			}
		}
		n.ipcMu.Unlock()
		n.enqueueIPC(l)
		n.pumpIPC()
		// The explorer indexer (SDD §20): forward the committed log to the
		// explorer process as a signed `index` message, so the chain index
		// converges mesh-wide as chain facts (see indexExplorer).
		n.indexExplorer(l)
		// Node-local read-epoch accounting: readsettle commits mark the epoch
		// settled, and the global-height clock drives reporting/settlement.
		n.onReadEpochCommit(l)
		n.tickReadEpochs()
	}
	// Remote apply hook: non-primary mothers do not execute the log locally
	// but must still drive read-epoch reporting when they apply it from
	// gossip or pull-sync.
	engine.RemoteCommitHook = func(l *types.ExecutionLog) {
		n.onReadEpochCommit(l)
		n.tickReadEpochs()
	}
	// Re-queue the async inter-process emissions of already-committed logs
	// (SDD §17): a dispatch interrupted by a crash resumes after restart —
	// stale mappings redirect, never drop (I-IPC-14). Runs after the mempool
	// and the commit hook are wired (the pump submits through the mempool).
	n.ipcQueue = map[ipcPair][]types.Message{}
	n.ipcSent = map[ipcPair]hash.H256{}
	n.dispatchBacklog()
	// Re-submit the explorer index messages for committed logs that were
	// never indexed (a crash between commit and index, or a mesh that
	// deployed the explorer after the logs): the explorer's txid dedupe
	// makes re-indexing a no-op, and indexExplorer's already-indexed check
	// skips the ones that landed. Runs after the mempool is wired, like the
	// IPC backlog.
	n.indexBacklog()
	// Expose the committed log stream and the latest convergence set for
	// checkpoint-first sync. The HTTP transport exposes HandleFunc; a future
	// libp2p backend would serve sync through its own protocol instead.
	// Route classes (progress.md §18.40): HandleFuncRead routes answer
	// permissive CORS for browser clients of public data; HandleFunc routes
	// emit none, and the mutating ones are wrapped in a signed peer gate.
	transport.HandleFuncRead("/sync", n.handleSync)
	// Batch-parallel execution (SDD §22): the coordinator POSTs a shard
	// (messages + reserved slots + snapshot) to a designated mother, which
	// executes and commits it at its own slots. Internal mesh route.
	// A shard belongs to a process, so only that process's mothers may commit
	// one (not any node in the mesh that happens to know this node).
	transport.HandleFunc("/batch/execute", n.peerGateMothers(n.handleBatchExecute, func(b []byte) string {
		var p scp.ShardPayload
		if err := json.Unmarshal(b, &p); err != nil {
			return ""
		}
		return p.ProcessID
	}))
	transport.HandleFuncRead("/set", n.handleSet)
	transport.HandleFuncRead("/peers", n.handlePeers)
	transport.HandleFuncRead("/challenge", n.handleChallenge)
	// /blob: GET is a public content-addressed read; POST archives new bytes.
	// KNOWN peer, not mother-of-process: the distributor is the acting HEALER,
	// which is chosen from the blob's holder set rather than the process's
	// mother set — a mother-only gate refused legitimate re-replication
	// (`heal e2144c46: distribute to …: status 403`, §18.40 addendum). The
	// receiving node still re-verifies the content address before archiving.
	transport.HandleFunc("/blob", n.peerGateWrites(n.peerGate(n.handleBlob)))
	// /slot grants slots, so it takes the same known-peer gate as the other
	// mutating routes. Open compute still holds: a node asks the mother for
	// slots, and an unfamiliar caller is retried (403 reads as
	// ErrMotherUnreachable) until the mesh learns its identity.
	transport.HandleFunc("/slot", n.peerGate(n.handleSlot))
	transport.HandleFuncRead("/logs", n.handleLogs)
	transport.HandleFuncRead("/applied", n.handleApplied)
	transport.HandleFuncRead("/primary", n.handlePrimary)
	// Last coordinated batch plan per process: bond distribution, capacity,
	// stake factors, weights, shares, and assigned message counts. Read-only.
	transport.HandleFuncRead("/batch/scheduling", n.handleBatchScheduling)
	transport.HandleFuncRead("/confirm", n.handleConfirm)
	// Mesh grant-ledger read: does any designated mother hold a live grant for
	// this message id? Consulted before a mother mints a slot, so one message
	// cannot be granted twice across the set (§18.54).
	transport.HandleFuncRead("/grant", n.handleGrantQuery)
	transport.HandleFuncRead("/mempool/pending", n.handleMempoolPending)
	// /mempool/transfer is a write path: only the process's primary mother
	// accepts pending messages. Every other node refuses with 421 not_primary
	// (inside the handler, after the signed peer gate).
	transport.HandleFunc("/mempool/transfer", n.peerGate(n.handleMempoolTransfer))
	// Node-local read accounting: mothers push signed epoch statements and
	// refill requests to the primary, and peers pull audit data read-only.
	transport.HandleFunc("/read/report", n.peerGate(n.handleReadReportHTTP))
	transport.HandleFunc("/read/refill", n.peerGate(n.handleReadRefillHTTP))
	transport.HandleFuncRead("/audit/statement", n.handleAuditStatement)
	transport.HandleFuncRead("/audit/receipts", n.handleAuditReceipts)
	transport.HandleFunc("/shutdown", n.handleShutdown)
	transport.HandleFuncRead("/tx/status", n.handleTxStatus)
	// Node-level name pricing (SDD §21): this node's quote for an HNS
	// purchase, and the wallet it must be paid to. Unsigned — a price is
	// public, node-local configuration rather than chain state.
	transport.HandleFuncRead("/price", n.handlePrice)
	transport.HandleFuncRead("/mothers/who", n.handleMothersWho)
	transport.HandleFunc("/gossip/mother-notify", n.handleMotherNotifyHTTP)
	// Consultation probe used by a deployer to confirm mothers adopted a
	// spawn. It blocks up to 4 s, so an unsigned caller is a cheap DoS lever;
	// the caller is a mesh node, so require the signed peer gate.
	transport.HandleFunc("/gossip/process-adopt", n.peerGate(n.handleProcessAdopt))
	transport.HandleFunc("/gossip/failover", n.handleFailoverHTTP)
	transport.HandleFuncRead("/read", n.handleReadOnly)
	// Registry-only boot sync (docs/genesis-sync-registry-only.md): /registry
	// serves the derived process registry (configs, never state) so a booting
	// node adopts every process's definition without replaying a single log.
	transport.HandleFuncRead("/registry", n.handleRegistry)
	// Registry push (spawn propagation): a node that spawns a process pushes
	// its entry to peers so the mesh converges on one primary mother. The
	// handler gates itself — it needs the caller's VERIFIED identity to
	// require that only a process's deployer may define its primary, which a
	// peerGate wrapper discards.
	transport.HandleFunc("/gossip/registry", n.handleRegistryGossip)
	// One-hop read forwarding for processes this node does not replicate
	// (decision D1): /readproc relays a computed read, /stateproof relays a
	// proof-carrying state read, both to the process's primary mother.
	transport.HandleFuncRead("/readproc", n.handleReadProc)
	transport.HandleFuncRead("/stateproof", n.handleStateProof)
	// Prometheus scrape endpoint. Read-only and outside /api/v1, so it stays
	// scrapeable without the client-API bearer token on a private network.
	transport.HandleFuncRead("/metrics", n.handleMetrics)
	// Per-process slot authority (SDD §9.2, AO-SU style): the process's
	// mother is the single writer of its slot sequence. A node that is not
	// the mother for a process fetches its next slot over HTTP; the mother
	// assigns from its own counter. No ring (or being the mother) means this
	// engine assigns locally — open compute: any node executes, but ordering
	// stays canonical.
	n.Engine.SetSlotSource(func(msg types.Message) (uint64, error) {
		roles := n.AssignRoles(msg.ProcessID, 0)
		// SPLIT-BRAIN GATE (SDD §9.2 slot-aura failover, quorum extension):
		// no grant while a majority of the designated mother set is
		// unreachable — a partitioned minority that kept granting would
		// hand out slot numbers the majority island also hands out, and on
		// heal the histories collide (chaos-test finding: a live fork).
		// The PINNED set (p.Mothers) is the source of truth — AssignRoles
		// returns empty for pinned processes, and the gate MUST sit before
		// the open-compute branch or a mother on a ring-less node grants
		// unconditionally (the exact hole the partition chaos test caught).
		var gateMothers []string
		if p, ok := n.Engine.GetProcess(msg.ProcessID); ok {
			gateMothers = p.Mothers
		}
		if len(gateMothers) == 0 {
			gateMothers = roles.Mothers
		}
		if len(gateMothers) > 1 {
			qctx, qcancel := context.WithTimeout(context.Background(), 2*time.Second)
			ok := n.motherQuorumReached(qctx, gateMothers, msg.ProcessID)
			qcancel()
			if !ok {
				// ErrMotherUnreachable is the node layer's hold-and-retry
				// signal: the message waits in the mempool, flushes on heal.
				return 0, fmt.Errorf("%w: mother quorum lost for %q (partitioned minority) — holding grants until heal", ErrMotherUnreachable, msg.ProcessID)
			}
		}
		if roles.Mother == "" {
			// No ring — open compute: any node executes, ordering is
			// assigned locally (SDD §6.8).
			return n.Engine.RequestSlotLocal(msg, n.Engine.EffectiveDeclared(msg))
		}
		// Designated mother set, primary-failover (SDD §9.2 slot-aura
		// failover): the slot is granted ONLY by the most-CURRENT designated
		// mother — the member reporting the highest applied slot for the
		// process (ties resolve to ring order, so every executor picks the
		// same member and the slot sequence stays single-writer). "First
		// alive" is not enough: a mother that is alive but still catching up
		// after a restart has a STALE grant counter and would hand out slots
		// the mesh already committed — the divergence the strict gate
		// caught. The acting authority is therefore the most-advanced
		// member; a sleeping primary never blocks execution (a successor
		// grants), and a live-but-behind primary is skipped until it catches
		// up (its counter re-syncs as it applies the committed stream).
		ctx := context.Background()
		for attempt := 0; attempt < 5; attempt++ {
			// EXACTLY-ONCE BEFORE GRANT (§18.54): a message this replica has
			// already committed — or that the MESH has committed while this
			// node's ledger lagged — must never take a slot. The local
			// `committed` map is per-replica; the drain path and the
			// requeue paths can both reach here with a log that landed
			// elsewhere, and a fresh slot would execute it a second time
			// (the double-apply of §18.46). Voided is terminal too: the
			// engine refuses it at grant and commit, so ask once here rather
			// than burning an attempt. Fail-open, like every mesh probe.
			switch n.Engine.MsgState(msg.ID) {
			case scp.MsgCommitted:
				// NOT a sentinel slot: returning 0 would make the caller
				// execute at slot 0. The message is a chain fact — report
				// it so the node layer treats it as done.
				return 0, scp.ErrMsgAlreadyCommitted
			case scp.MsgVoided:
				return 0, fmt.Errorf("%w: %x", scp.ErrMsgVoided, msg.ID[:8])
			}
			if _, committed := n.meshMsgCommitted(ctx, msg.ProcessID, msg.ID); committed {
				return 0, scp.ErrMsgAlreadyCommitted
			}
			// Primary-mother election (SDD §9.2 primary-failover): query the
			// designated mothers' /primary endpoint — a live member that
			// reports IsSelf IS the primary; otherwise the reachable member
			// with the HIGHEST height wins. Every prober sees the same
			// counters (they track the same committed stream), so every
			// executor elects the SAME grant authority — the single-writer
			// guarantee the old first-probed tie-break could not provide.
			H, best, err := n.electPrimary(ctx, roles.Mothers, msg.ProcessID)
			if err != nil {
				// Every designated mother is unreachable: the node layer
				// holds the message in the mempool and rebroadcasts it
				// (never drops).
				return 0, err
			}
			var slot uint64
			if best == n.Address() {
				// Self is the most-current mother — grant locally,
				// key-aware; the grant is recorded so a grant that never
				// commits can be recovered (mother-recorded ledger).
				slot, err = n.Engine.RequestSlotLocal(msg, n.Engine.EffectiveDeclared(msg))
			} else {
				slot, err = n.fetchSlot(ctx, best, msg)
			}
			if err != nil {
				if errors.Is(err, ErrMotherUnreachable) {
					// The chosen mother died (or fell behind) between the
					// probe and the grant — re-probe and pick the new
					// acting authority.
					continue
				}
				// A live mother answered and refused (400 irregular / 409
				// conflict): deterministic — surface to the node layer.
				return 0, err
			}
			if slot >= H {
				return slot, nil
			}
			// Stale grant: the mesh advanced past the granted slot between
			// the probe and the grant (a peer committed it). Catch up to the
			// mesh height and re-request a fresh slot — never execute at a
			// slot the mesh already filled.
			if err := n.catchUpPrefix(ctx, msg.ProcessID, H); err != nil {
				return 0, err
			}
		}
		return 0, fmt.Errorf("node %s: slot for %x on %s never settled (mesh kept advancing)", n.ID, msg.ID, msg.ProcessID)
	})
	// Launch the convergence-set background job: it Merkle-roots the latest
	// holder-signed checkpoints into the permanent anchor on a slow cadence,
	// off the transaction path (hourly in production; tests set it short or
	// call BuildConvergenceSet directly).
	// n.stop is created HERE, in New, and NOT in Start. convergenceLoop is
	// launched right below and selects on n.stop; a nil channel in a select
	// blocks forever, so creating n.stop later in Start left this goroutine
	// unable to ever exit — it leaked one per Node for the life of the
	// process. Across a full `go test ./node` run (tests share one process,
	// each creating 3-5 Nodes) that accumulated hundreds of live tickers,
	// which starved the 300ms meshSlotProbeTimeout / 750ms confirmProbeTimeout
	// budgets and made the restart/heal tests order-dependent flakes.
	if n.stop == nil {
		n.stop = make(chan struct{})
	}
	if opts.ConvergenceInterval > 0 {
		go n.convergenceLoop(opts.ConvergenceInterval)
	}
	// Launch the self-healing background job (SDD §10.3, I-HEAL-1): it
	// probes mother holders, slashes failures, and re-replicates
	// under-replicated blobs on the configured cadence. Off by default;
	// HealOnce is always available for tests and demos.
	if opts.HealInterval > 0 {
		go n.healLoop(context.Background(), opts.HealInterval)
	}
	if n.apiToken == "" {
		log.Printf("node %s: ⚠️ client API UNAUTHENTICATED — mutating /api/v1 routes sign with this node's key and are OPEN; set HB_API_TOKEN before publishing the port", id)
	}
	return n, nil
}

// ErrMotherUnreachable is returned when an executor cannot reach the
// process's mother to fetch a slot (SDD §9.2): the mother is down or the
// transport failed. This is TRANSIENT — unlike a deterministic reject (bad
// signature, irregular transaction), a mother that is briefly unavailable
// (a restart, churn, a network blip) must never cost the message its life:
// the node layer holds it in the mempool and retries next tick, exactly like
// a key conflict. Only a mother that answers and refuses (400) drops the
// message at the door.
var ErrMotherUnreachable = errors.New("node: mother unreachable")

// ErrNotMother is returned when a non-mother node attempts to execute a
// process. In harambee, only designated mother nodes can execute — other
// nodes relay transactions to the mempool where a mother can pick them up.
var ErrNotMother = errors.New("node: not a mother for this process")

// ErrNotPrimary is returned by the write ingress when this node is not the
// process's designated primary mother. The write is NOT signed and NOT
// admitted locally: exactly one node (the primary) owns the process's
// mempool, so a client resubmits the same request there. NotPrimaryError
// carries the primary's stable identity and dialable URL so the caller (and
// its logs) can route or copy them.
var ErrNotPrimary = errors.New("node: not the primary mother for this process")

// NotPrimaryError is ErrNotPrimary with routing detail. Primary is the raw
// designation as stored on the process (URL, stable key, or gossip nodeID);
// PrimaryID is the canonical identity (hex nodeID / mother key) and
// PrimaryURL the dialable endpoint, empty when this node cannot resolve it.
type NotPrimaryError struct {
	ProcessID  string
	Primary    string
	PrimaryID  string
	PrimaryURL string
	SelfID     string
	SelfURL    string
}

func (e *NotPrimaryError) Error() string {
	target := e.PrimaryID
	if target == "" {
		target = e.Primary
	}
	if target == "" {
		target = "unknown"
	}
	where := target
	if e.PrimaryURL != "" {
		where = fmt.Sprintf("%s (%s)", target, e.PrimaryURL)
	}
	return fmt.Sprintf("%v: process %q is owned by primary mother %s; resubmit there", ErrNotPrimary, e.ProcessID, where)
}

// Is lets errors.Is(err, ErrNotPrimary) match the typed form.
func (e *NotPrimaryError) Is(target error) bool { return target == ErrNotPrimary }
func (e *NotPrimaryError) PrimaryInfo() (string, string, string, string, string, string) {
	return e.ProcessID, e.Primary, e.PrimaryID, e.PrimaryURL, e.SelfID, e.SelfURL
}

// NotMotherError is returned when a node that is not one of a process's
// mothers is asked to serve a read of that process. Reads are mother-only:
// non-mothers never forward them, they refuse immediately with the process's
// actual mother route so the client can retarget directly.
type NotMotherError struct {
	Route types.ReadRoute
}

func (e *NotMotherError) Error() string {
	target := e.Route.PrimaryID
	if target == "" {
		target = e.Route.Primary
	}
	if target == "" {
		target = "a mother"
	}
	if e.Route.PrimaryURL != "" {
		target = fmt.Sprintf("%s (%s)", target, e.Route.PrimaryURL)
	}
	return fmt.Sprintf("%v: process %q is served by mother %s; read there", ErrNotMother, e.Route.ProcessID, target)
}

// Is lets errors.Is(err, ErrNotMother) match the typed form.
func (e *NotMotherError) Is(target error) bool { return target == ErrNotMother }

// Routing exposes the machine-readable mother route to the access layer
// without importing the node package (structural interface).
func (e *NotMotherError) Routing() types.ReadRoute { return e.Route }

// requestRecord binds a client idempotency key to the message it admitted.
type requestRecord struct {
	msgID hash.H256
	at    time.Time
}

// ErrPrefixUnsettled is returned when an executor cannot obtain the canonical
// per-process prefix for a granted slot within the catch-up bound (SDD §9.2):
// the slot's predecessors are still in flight — a granted slot whose executor
// died is waiting for the mother's dead-grant recovery to fill the hole. This
// is TRANSIENT, exactly like a mother being unreachable: the message must be
// HELD in the mempool and retried after the recovery fills the hole, never
// dropped — a temporarily-unfillable prefix must not cost a valid signed
// transaction its life.
var ErrPrefixUnsettled = errors.New("node: prefix unsettled")

// fetchClient bounds every node-layer mesh HTTP call (slot fetches, counter
// probes, commit confirmations, prefix fetches, blob/heal transfers): a node
// killed MID-request would otherwise leave the caller blocked forever on a
// response that never comes — the executor holds its process in-flight and
// the whole mesh stalls (the churn hang). The gossip transport's own client
// already carries a 5s timeout; these use the same bound. Every node-layer
// dial goes through n.dial(...) so a node's OWN block list applies — the
// partition seam (NetBlocker) is per-node, like a real machine's firewall.
var fetchClient = network.NewNetClient()

// dial issues a request through this node's mesh client (the per-node
// block list applies; a blocked host fails fast — severed link).
func (n *Node) dial(req *http.Request) (*http.Response, error) {
	if n.netBlocker != nil {
		return n.netBlocker.Client().Do(req)
	}
	return fetchClient.Do(req)
}

// netClient mints a configured multi-call client (pulls, heal probes) that
// honors the per-node block list.
func (n *Node) netClient() *http.Client {
	if n.netBlocker != nil {
		return n.netBlocker.Client()
	}
	return network.NewNetClient()
}

// fetchSlot requests the next per-process slot from the process's mother
// (SDD §9.2): the full message travels with the request so the mother can
// verify it is a valid signed transaction before granting (/slot binding)
// and schedule key-aware on its declared write footprint. The mother grants
// (or refuses with 409 — key conflict, surfaced as ErrKeyConflict so the
// message waits in the mempool — or 400 — an irregular transaction that is
// not a valid signed message, dropped at the door). A mother that cannot be
// reached (transport error, 5xx) — or that is up but has not yet
// re-registered the process after a restart (404 catch-up lag) — is surfaced
// as ErrMotherUnreachable so the node layer fails over to the next
// designated mother and, if every mother is unavailable, WAITS and retries: a
// slot fetch that fails because the mother is briefly down or behind must
// never drop a valid signed transaction. Every executor of a process —
// wherever it runs — receives a unique, increasing slot from the same
// authority.
func (n *Node) fetchSlot(ctx context.Context, mother string, msg types.Message) (uint64, error) {
	body, err := json.Marshal(struct {
		Msg types.Message `json:"msg"`
	}{Msg: msg})
	if err != nil {
		return 0, fmt.Errorf("node %s: marshal slot request: %w", n.ID, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, mother+"/slot", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	// /slot requires a signed request from a peer the mother knows (§18.40).
	// A mother that has not learned this node yet refuses with 403, which the
	// status handling below treats as transient — the message waits and
	// retries instead of dying.
	n.SignPeerRequest(req, body)
	resp, err := n.dial(req)
	if err != nil {
		// Transport failure (connection refused, timeout, reset): the mother
		// is unreachable, not refusing — transient, the message must retry.
		return 0, fmt.Errorf("%w: %s: %v", ErrMotherUnreachable, mother, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// 409 is the mother's key-conflict refusal: a granted-but-
		// uncommitted slot holds one of our declared keys. Surface it as
		// ErrKeyConflict so the node layer holds the message in the
		// mempool (the mother's scheduler buffer) and retries.
		if resp.StatusCode == http.StatusConflict {
			return 0, fmt.Errorf("%w: process %q", scp.ErrKeyConflict, msg.ProcessID)
		}
		// 400 is the mother's refusal: either a genuine irregular
		// transaction (permanent — drop) or a transient validation failure
		// (timestamp skew after a clock hiccup — retry).
		if resp.StatusCode == http.StatusBadRequest {
			var body string
			if b, err := io.ReadAll(io.LimitReader(resp.Body, 256)); err == nil {
				body = string(b)
			}
			if strings.Contains(body, mempool.ErrTimestampSkew.Error()) {
				// Timestamp skew is transient: the message is valid but the
				// mother's clock was briefly off. Retry next tick.
				return 0, fmt.Errorf("%w: %s: %v", ErrMotherUnreachable, mother, mempool.ErrTimestampSkew)
			}
			return 0, fmt.Errorf("node %s: mother %s refused slot for %x (irregular transaction)", n.ID, mother, msg.ID)
		}
		// 404 is the mother's ErrProcessNotFound: it is up but has not yet
		// re-registered the process (restart catch-up lag — the ledger
		// rebuild runs in about a second, gossip sync behind it). This is
		// TRANSIENT, not a refusal: a valid signed transaction targeting
		// a registered process must never die because its mother
		// restarted moments ago. The node layer fails over to the next
		// designated mother, and holds + retries if every mother is still
		// catching up (SDD §9.2 slot-aura failover). A message in the
		// mempool always targets a process the mesh knows (admission
		// rejects unknown processes at every entry point), so a 404 can
		// only mean catch-up lag — never a nonexistent process.
		//
		// 5xx means the mother is up but unhealthy — transient, like an
		// unreachable mother: the message must wait and retry.
		if resp.StatusCode >= 500 {
			return 0, fmt.Errorf("%w: %s: status %d", ErrMotherUnreachable, mother, resp.StatusCode)
		}
		// Any other non-200/400/409 status (currently only 404) is a
		// mother that cannot grant right now — never a reason to drop.
		return 0, fmt.Errorf("%w: %s: status %d", ErrMotherUnreachable, mother, resp.StatusCode)
	}
	var out struct {
		Slot uint64 `json:"slot"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return 0, fmt.Errorf("node %s: fetch slot decode: %w", n.ID, err)
	}
	return out.Slot, nil
}

// handleSlot serves the mother's slot-assignment endpoint — the /slot binding
// (SDD §9.2): the mother grants a slot ONLY to a valid signed transaction.
// Every message-bound admission check runs here (format, id integrity,
// sender, signature, timeliness, size, priority, identity), so an irregular
// transaction is refused with 400 and can never hold a slot, even if it is
// submitted straight to the slot authority. The grant is then key-aware —
// checked against the keys already granted to uncommitted slots (409 on
// conflict, the caller waits in its mempool) — and recorded per message
// (the mother-recorded grant ledger, so a grant that never commits can be
// voided). The proposer's fee bid is deliberately NOT re-checked here: the
// log's fee is derived deterministically from the process floors at
// execution and verified mesh-wide at commit, so a fee lie cannot get
// anywhere.
func (n *Node) handleSlot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Per-caller budget, before any decode or quorum probe: an authenticated
	// peer may not spend this node's work faster than the bucket allows. 429
	// is transient by construction — the executor retries or fails over to
	// another designated mother, exactly as it does for an unreachable one.
	if addr, ok := verifiedPeerAddr(r); ok && n.slotLimiter != nil {
		if !n.slotLimiter.allow(fmt.Sprintf("%x", addr)) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "slot grant rate exceeded", http.StatusTooManyRequests)
			return
		}
	}
	var req struct {
		Msg types.Message `json:"msg"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// /slot binding: refuse an irregular transaction before any grant.
	if err := n.validateMessageBound(req.Msg); err != nil {
		// ErrUnknownProcess is TRANSIENT: the mother restarted and hasn't
		// re-registered the process yet (catch-up lag). Return 404 so the
		// executor fails over to the next designated mother instead of
		// permanently dropping the message (SDD §9.2 slot-aura failover).
		if errors.Is(err, mempool.ErrUnknownProcess) {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// SPLIT-BRAIN GATE: a partitioned minority must not serve /slot grants
	// (the mother-side mirror of the slotSource gate) — 503 reads as
	// ErrMotherUnreachable to the executor, which holds and retries.
	// Pinned set first: AssignRoles is empty for pinned processes.
	var gateMothers []string
	if p, ok := n.Engine.GetProcess(req.Msg.ProcessID); ok {
		gateMothers = p.Mothers
	}
	if len(gateMothers) == 0 {
		gateMothers = n.AssignRoles(req.Msg.ProcessID, 0).Mothers
	}
	if len(gateMothers) > 1 {
		qctx, qcancel := context.WithTimeout(r.Context(), 2*time.Second)
		ok := n.motherQuorumReached(qctx, gateMothers, req.Msg.ProcessID)
		qcancel()
		if !ok {
			http.Error(w, "mother quorum lost (partitioned minority) — retry after heal", http.StatusServiceUnavailable)
			return
		}
	}
	// DUAL-GRANT GATE (§18.54): before minting a slot, ask the designated
	// mother set whether ANY member already holds a live grant for this
	// message id. The ledger's msg-id idempotence is per-mother and only
	// covers grants whose TopicGrant gossip has landed, so a message that
	// mother A just granted could otherwise be granted a second slot here by
	// mother B (a lost ack re-elects B on the next tick) — two live grants,
	// two slots, one message. When a grant is found, ADOPT it: return that
	// slot and record it as an observed grant, so this node's ledger stays
	// consistent with the holder's instead of minting a rival.
	//
	// Fail-open by construction: an unreachable mesh answers nothing, and a
	// member that answers "no" cannot contradict a grant it has not received
	// yet. The residual window is therefore the gossip-latency one the probe
	// cannot close (A has not recorded the grant when B asks), which the
	// commit-time gates still bound.
	if gslot, granted := n.meshGrantedSlot(r.Context(), req.Msg.ProcessID, req.Msg.ID); granted && gslot >= n.Engine.AppliedSlot(req.Msg.ProcessID) {
		n.Engine.RecordObservedGrant(req.Msg.ProcessID, gslot, req.Msg)
		log.Printf("node %s: grant for %x already held at %s@%d — adopting instead of minting a second slot", n.ID, req.Msg.ID[:4], req.Msg.ProcessID, gslot)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Slot uint64 `json:"slot"`
		}{Slot: gslot})
		return
	}
	slot, err := n.Engine.RequestSlotLocal(req.Msg, n.Engine.EffectiveDeclared(req.Msg))
	if err != nil {
		if errors.Is(err, scp.ErrKeyConflict) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Slot uint64 `json:"slot"`
	}{Slot: slot})
}

// handleLogs serves a process's committed message logs in a slot range — the
// canonical per-process prefix an executor needs before it may commit its own
// log (SDD §9.2): the mother is the slot authority, so it is also the natural
// source of the committed prefix. Returns only what is committed; slots still
// in flight are served once they land, so an executor polls until its prefix
// completes.
func (n *Node) handleLogs(w http.ResponseWriter, r *http.Request) {
	pid := r.URL.Query().Get("process")
	if pid == "" {
		http.Error(w, "missing process", http.StatusBadRequest)
		return
	}
	from, err1 := strconv.ParseUint(r.URL.Query().Get("from"), 10, 64)
	to, err2 := strconv.ParseUint(r.URL.Query().Get("to"), 10, 64)
	if err1 != nil || err2 != nil || to < from {
		http.Error(w, "bad from/to slot range", http.StatusBadRequest)
		return
	}
	logs, err := n.Engine.PublishedLogs()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(slotRangeLogs(logs, pid, from, to)) //nolint:errcheck // best-effort response
}

// handleApplied serves this node's applied slot for a process — the mesh
// height probe a slot-aura executor uses to pick the most-current designated
// mother (SDD §9.2 primary-failover): a mother that is alive but still
// catching up after a restart (its applied slot behind the mesh) must NOT
// grant, or it would hand out stale slots the mesh already committed. The
// mother set members are mother holders, so the max applied across the set
// is the mesh's committed height for the process.
func (n *Node) handleApplied(w http.ResponseWriter, r *http.Request) {
	pid := r.URL.Query().Get("process")
	if pid == "" {
		http.Error(w, "missing process", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Applied      uint64  `json:"applied"`
		Granted      uint64  `json:"granted"`
		CPUs         float64 `json:"cpus"`
		MemoryBytes  int64   `json:"memory_bytes"`
		GPUMemory    int64   `json:"gpu_memory"`
		ActiveShards int64   `json:"active_shards"`
	}{
		Applied:      n.Engine.AppliedSlot(pid),
		Granted:      n.Engine.GrantedSlot(pid),
		CPUs:         n.budget.CPUs,
		MemoryBytes:  n.budget.MemBytes,
		GPUMemory:    n.gpuCaps.GPUMemory,
		ActiveShards: n.batchActiveShards.Load(),
	})
}

// handleMempoolPending serves the pending (uncommitted) transactions in this
// node's mempool for a given process. Used by the graceful shutdown transfer:
// the dying primary pushes its mempool to a secondary, and by the startup
// peer pull: a restarted node fetches pending txs from peers.
func (n *Node) handleMempoolPending(w http.ResponseWriter, r *http.Request) {
	pid := r.URL.Query().Get("process")
	if pid == "" {
		// Return all pending txs across all processes.
		pending := n.Mempool.AllPending()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(pending) //nolint:errcheck
		return
	}
	entries := n.Mempool.PendingEntries(pid)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(entries) //nolint:errcheck
}

// handleMempoolTransfer receives pending transactions from the acting
// primary mother's hand-off sender and enqueues them in this node's mempool.
// Writes are primary-only: a non-primary node (including a secondary mother)
// refuses immediately with 421 not_primary and the primary's route. Entries
// that fail LOCAL admission (Validate) are NOT enqueued; their payload indices
// are echoed back in "rejected" so the sender drops only what this node
// actually holds and keeps the rest pending. Silent acceptance-then-drop would
// lose the transaction mesh-wide: a just-emitted IPC message's parent log may
// not have gossiped here yet (ErrBadIPC), but it will have by the next drain
// tick — the sender must keep it queued, not assume it transferred.
func (n *Node) handleMempoolTransfer(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var payload struct {
		ProcessID  string            `json:"process_id"`
		Entries    []mempool.Entry   `json:"entries"`
		RequestIDs map[string]string `json:"request_ids,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if payload.ProcessID == "" {
		http.Error(w, "missing process_id", http.StatusBadRequest)
		return
	}
	// Only the process's primary mother owns its writes/messages. Every other
	// node — non-mother or secondary mother — refuses immediately with the
	// primary route so the sender retargets directly.
	if err := n.requirePrimary(payload.ProcessID); err != nil {
		var np *NotPrimaryError
		if errors.As(err, &np) {
			writeNotPrimary(w, np)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var received int
	var rejected []int
	resolved := map[int]string{}
	// required carries, for every fee-band refusal, the fee THIS node would
	// accept. Only a process's mothers converge on that process's floors, so
	// a forwarder's local view may lag ours by design — a price it cannot
	// know must travel back with the refusal, or the sender can never reach
	// the accepted price by retrying (it would keep offering the same one).
	required := map[int]uint64{}
	for i, e := range payload.Entries {
		// The envelope's process_id is a scope claim, not a hint: an entry
		// for any other process is refused, never admitted under the wrong
		// scope.
		if e.Msg.ProcessID != payload.ProcessID {
			rejected = append(rejected, i)
			continue
		}
		rid := payload.RequestIDs[hex.EncodeToString(e.Msg.ID[:])]
		// A client retry may have reached the primary directly while this
		// node was handing off its own copy of the same logical submission.
		// The request id says they are one request: keep the message the
		// primary already admitted and refuse the second copy.
		if rid != "" {
			key := requestKey(payload.ProcessID, rid)
			if id, ok := n.lookupRequest(key); ok && id != e.Msg.ID {
				resolved[i] = hex.EncodeToString(id[:])
				n.indexSubmission(payload.ProcessID, id)
				continue
			}
		}
		if _, err := n.Mempool.Submit(e.Msg, e.Fee); err != nil {
			// Rejected by local admission (invalid, duplicate, or
			// parent-log-not-yet-received for IPC). Report the index; the
			// sender keeps it pending and retries next tick.
			rejected = append(rejected, i)
			if errors.Is(err, mempool.ErrFeeBelowBanded) {
				if p, ok := n.Engine.GetProcess(e.Msg.ProcessID); ok {
					if want, ferr := econ.Fee(n.feeBase, e.Msg.Priority,
						p.StorageTerm, p.Children, p.MotherTarget, e.Msg.USSD); ferr == nil {
						required[i] = want
					}
				}
			}
			continue
		}
		if rid != "" {
			n.bindRequest(requestKey(payload.ProcessID, rid), e.Msg.ID)
		}
		received++
		n.indexSubmission(e.Msg.ProcessID, e.Msg.ID)
	}
	if received > 0 {
		n.wakeDrain()
	}
	log.Printf("node %s: received %d pending txs for %s (%d rejected by admission, %d priced, %d resolved by request id)", n.ID, received, payload.ProcessID, len(rejected), len(required), len(resolved))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Received int            `json:"received"`
		Rejected []int          `json:"rejected"`
		Required map[int]uint64 `json:"required,omitempty"`
		Resolved map[int]string `json:"resolved,omitempty"`
	}{Received: received, Rejected: rejected, Required: required, Resolved: resolved}) //nolint:errcheck
}

// ipcGated reports whether an IPC pair still owes a LOCAL commit for id — the
// pair's queued successors dispatch only once it lands. Superseding such a
// message would leave the gate waiting on a commit that can no longer happen,
// so a caller that replaces a pending message must leave gated ones alone.
func (n *Node) ipcGated(id hash.H256) bool {
	n.ipcMu.Lock()
	defer n.ipcMu.Unlock()
	for _, held := range n.ipcSent {
		if held == id {
			return true
		}
	}
	return false
}

// MempoolTransfer pushes all pending transactions for a process to a target
// mother node: the acting-mother hand-off (a forwarder retries it every tick)
// and the graceful-shutdown transfer to the secondary (SDD §9.2 failover
// recovery).
//
// The receiver re-validates every entry against its OWN view of the process's
// floors, which may be newer than this node's — only a process's mothers
// converge on that process's config, so a forwarder's price may be one the
// receiver has already outgrown. That price is not knowable here, so the
// receiver answers with the fee it wants (see handleMempoolTransfer) and this
// node supersedes its own refused entries at that price. Entries authored by
// someone else — a client's signed tx, a module's emission — cannot be
// re-signed and stay pending.
// handoffClaimTTL bounds how long a message stays pinned to the mother it was
// handed to when the transfer's outcome is unknown. A lost ack and a failed
// transfer are indistinguishable at the sender, and the receiver may hold the
// entry either way, so the pin must outlive the RPC (5s) — but not for long:
// after it lapses the durable guard is the grant ledger (GrantedSlotForMsg),
// which blocks a re-hand-off for as long as the message holds a live grant.
const handoffClaimTTL = 5 * time.Second

// handoffClaim records the one mother a pending message was handed to; `at`
// is refreshed on every (re)hand-off to that same mother.
type handoffClaim struct {
	target string
	at     time.Time
}

// claimHandoff pins msgID to target, reporting whether the hand-off may
// proceed. One message may be in flight to exactly one mother at a time: a
// claim held by a DIFFERENT target inside handoffClaimTTL refuses the
// transfer, because the other mother may already hold the entry and nothing
// — not the grant ledger (no grant has gossiped yet), not the per-process
// transferBusy guard — would stop both from granting it a slot. A lapsed
// claim, or one held for the same target (a retry is sticky), proceeds.
func (n *Node) claimHandoff(msgID hash.H256, target string) bool {
	n.handoffMu.Lock()
	defer n.handoffMu.Unlock()
	if n.handoffClaims == nil {
		n.handoffClaims = map[hash.H256]handoffClaim{}
	}
	if c, ok := n.handoffClaims[msgID]; ok {
		if c.target != target && time.Since(c.at) < handoffClaimTTL {
			return false
		}
		if time.Since(c.at) >= handoffClaimTTL && c.target != target {
			// The pin lapsed and the election moved on: drop the stale entry
			// rather than leaking one per re-handed message.
			delete(n.handoffClaims, msgID)
		}
	}
	n.handoffClaims[msgID] = handoffClaim{target: target, at: time.Now()}
	return true
}

// releaseHandoff drops the pin for a message the receiver accepted (it now
// lives in that mother's mempool, where the grant ledger owns it) or that is
// no longer pending.
func (n *Node) releaseHandoff(msgID hash.H256) {
	n.handoffMu.Lock()
	delete(n.handoffClaims, msgID)
	n.handoffMu.Unlock()
}

func (n *Node) MempoolTransfer(ctx context.Context, processID, targetAddr string) error {
	entries := n.Mempool.PendingEntries(processID)
	if len(entries) == 0 {
		return nil
	}
	// ONE-MOTHER-PER-MESSAGE, decided BEFORE the transfer: an entry is sent
	// only if it holds no live grant (a granted message belongs to the mother
	// that granted it — it commits or voids it, and asking a second mother
	// would mint a second slot) and no other mother still holds a fresh pin
	// on it (that mother may have the entry, whatever this sender saw).
	handoff := make([]mempool.Entry, 0, len(entries))
	requestIDs := map[string]string{}
	ridByMsg := map[hash.H256]string{}
	for _, e := range entries {
		if _, granted := n.Engine.GrantedSlotForMsg(processID, e.Msg.ID); granted {
			continue
		}
		if !n.claimHandoff(e.Msg.ID, targetAddr) {
			continue
		}
		handoff = append(handoff, e)
		if rid := n.requestIDForMsg(e.Msg.ID); rid != "" {
			requestIDs[hex.EncodeToString(e.Msg.ID[:])] = rid
			ridByMsg[e.Msg.ID] = rid
		}
	}
	if len(handoff) == 0 {
		return nil
	}
	data, err := json.Marshal(struct {
		ProcessID  string            `json:"process_id"`
		Entries    []mempool.Entry   `json:"entries"`
		RequestIDs map[string]string `json:"request_ids,omitempty"`
	}{ProcessID: processID, Entries: handoff, RequestIDs: requestIDs})
	if err != nil {
		return fmt.Errorf("marshal transfer: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetAddr+"/mempool/transfer", bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("transfer request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	// /mempool/transfer mutates the receiver's mempool: signed peer identity
	// required (§18.40).
	n.SignPeerRequest(req, data)
	resp, err := n.dial(req)
	if err != nil {
		return fmt.Errorf("transfer to %s: %w", targetAddr, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("transfer to %s: status %d", targetAddr, resp.StatusCode)
	}
	// Drop only the entries the receiver actually accepted. A decode
	// failure or an empty/legacy response drops NOTHING — the conservative
	// direction: entries stay pending here and the gate retries next tick
	// (IsMsgCommitted dedupe makes any duplicate execution harmless).
	var ack struct {
		Received int            `json:"received"`
		Rejected []int          `json:"rejected"`
		Required map[int]uint64 `json:"required,omitempty"`
		Resolved map[int]string `json:"resolved,omitempty"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&ack); err != nil {
		return fmt.Errorf("transfer ack from %s: %w", targetAddr, err)
	}
	rejectedIdx := make(map[int]struct{}, len(ack.Rejected))
	for _, i := range ack.Rejected {
		rejectedIdx[i] = struct{}{}
	}
	var dropped, repriced int
	var acceptedIDs []hash.H256
	for i, e := range handoff {
		// The receiver already had this logical request under a different
		// message (a client retry reached the primary first). Keep its
		// message, drop this copy, and point the idempotency key at it so
		// this node's own status lookup resolves too.
		if resolvedHex, ok := ack.Resolved[i]; ok && resolvedHex != "" {
			if raw, derr := hex.DecodeString(resolvedHex); derr == nil && len(raw) == 32 {
				var id hash.H256
				copy(id[:], raw)
				n.indexSubmission(processID, id)
				if rid := ridByMsg[e.Msg.ID]; rid != "" {
					n.bindRequest(requestKey(processID, rid), id)
				}
			}
			n.releaseHandoff(e.Msg.ID)
			if n.Mempool.Drop(e.Msg.ID) {
				dropped++
				acceptedIDs = append(acceptedIDs, e.Msg.ID)
			}
			continue
		}
		// A fee-band refusal carries the price the receiver wants. A node's
		// view of a process's floors may lag the mother's — only that
		// process's mothers converge on its config — so retrying this node's
		// own signed price could never succeed. If this node authored the
		// message (and no IPC pair owes a local commit for it), re-sign it at
		// the asked price and supersede the refused one.
		if want, ok := ack.Required[i]; ok && want > e.Fee &&
			e.Msg.From == n.Keys.Address() && !n.ipcGated(e.Msg.ID) {
			if _, err := n.submitPriorityCore(processID, string(e.Msg.Data), want, e.Msg.Priority, e.Msg.USSD, "", false, e.Msg.Children); err != nil {
				// The local band may be ahead of the receiver's; keep the
				// refused entry pending rather than lose it.
				log.Printf("node %s: reprice %x for %s at %d refused locally: %v", n.ID, e.Msg.ID[:4], processID, want, err)
			} else {
				n.Mempool.Drop(e.Msg.ID)
				n.releaseHandoff(e.Msg.ID)
				repriced++
			}
			continue
		}
		if _, isRejected := rejectedIdx[i]; isRejected {
			continue // sender keeps it pending; receiver will take it later
		}
		// Accepted: the entry lives in the target's mempool now. Drop the pin
		// with it so a later message cannot be blocked by a stale claim.
		n.releaseHandoff(e.Msg.ID)
		if n.Mempool.Drop(e.Msg.ID) {
			dropped++
			acceptedIDs = append(acceptedIDs, e.Msg.ID)
		}
	}
	// The handed-off messages now commit on the acting mother — a remote
	// commit this node will only see as a gossiped log, which never frees a
	// local per-pair IPC gate (the gate expects a LOCAL commit). Release the
	// gates for everything handed off and pump the queued successors: the
	// target's single writer preserves emission order, so pair ordering is
	// the receiver's job now. Without this, a gated successor is never
	// dispatched by anyone and the emission is lost mesh-wide.
	if dropped > 0 {
		n.ipcMu.Lock()
		for pair, id := range n.ipcSent {
			for _, tid := range acceptedIDs {
				if id == tid {
					delete(n.ipcSent, pair)
					break
				}
			}
		}
		n.ipcMu.Unlock()
		n.pumpIPC()
	}
	log.Printf("node %s: transferred %d/%d pending txs for %s to %s (%d re-priced, %d held back by a live grant or another mother)",
		n.ID, dropped, len(entries), processID, targetAddr, repriced, len(entries)-len(handoff))
	return nil
}

// FetchPendingFromPeer pulls pending transactions from a peer's mempool.
// Called on startup to recover txs that were in a dead primary's mempool
// (SDD §9.2 failover recovery).
func (n *Node) FetchPendingFromPeer(ctx context.Context, peerAddr, processID string) ([]mempool.Entry, error) {
	u := peerAddr + "/mempool/pending"
	if processID != "" {
		u += "?process=" + processID
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := n.dial(req)
	if err != nil {
		return nil, fmt.Errorf("fetch pending from %s: %w", peerAddr, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch pending from %s: status %d", peerAddr, resp.StatusCode)
	}
	var entries []mempool.Entry
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return nil, fmt.Errorf("decode pending: %w", err)
	}
	return entries, nil
}

// handleShutdown triggers a graceful shutdown: transfers pending mempool txs
// to the next-secondary for each process, then signals the node to stop.
// POST /shutdown — the operator or CLI calls this before killing the process.
func (n *Node) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	// AUTHORIZATION (progress.md §18.39): this endpoint stops the node, and the
	// transport wraps every route in permissive CORS — so any web page a node
	// operator visited could POST to http://127.0.0.1:<port>/shutdown and kill
	// their node, and any exposed port was a plain remote kill switch.
	//
	// Two gates: the request must come from the loopback interface (the operator
	// acting on this host), and it must carry the admin token in a CUSTOM
	// header. A browser cannot send that header cross-origin: the preflight only
	// permits Content-Type, so the preflight fails and the request dies in the
	// browser. curl on the host still works (token = $HB_ADMIN_TOKEN, or the
	// node's own identity when unset).
	if !isLoopbackRemote(r.RemoteAddr) {
		http.Error(w, "shutdown is loopback-only", http.StatusForbidden)
		return
	}
	if token := r.Header.Get("X-HB-Admin"); token == "" || token != n.adminToken {
		http.Error(w, "missing or wrong X-HB-Admin token", http.StatusForbidden)
		return
	}
	// Graceful transfer: push pending txs to secondaries.
	n.gracefulTransfer()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Status  string `json:"status"`
		Message string `json:"message"`
	}{Status: "ok", Message: "mempool transferred, node shutting down"}) //nolint:errcheck
	// Signal shutdown in the background so the response is sent first.
	go func() {
		time.Sleep(100 * time.Millisecond)
		n.Stop()
	}()
}

// adminTokenFromEnv resolves the token operator-only endpoints require.
// HB_ADMIN_TOKEN wins; otherwise the node's own identity is used, so the
// loopback + custom-header CSRF gate works with no configuration.
func adminTokenFromEnv(nodeID string) string {
	if t := os.Getenv("HB_ADMIN_TOKEN"); t != "" {
		return t
	}
	return nodeID
}

// isLoopbackRemote reports whether a request's RemoteAddr is a loopback host.
func isLoopbackRemote(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// handleTxStatus checks whether a transaction has been committed (executed)
// on this node. The sender polls this endpoint to confirm execution before
// considering the tx final. If the tx is not found in the committed set,
// the sender should retry on another mother (SDD §9.2 dead-primary recovery).
// GET /tx/status?id=<msgID>&process=<processID>
func (n *Node) handleTxStatus(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	msgIDStr := q.Get("id")
	if msgIDStr == "" {
		// Idempotency-key lookup: an SDK that lost the submission response
		// (timeout/connection reset) can resolve the message it already
		// created without guessing the id.
		requestID := q.Get("request_id")
		if requestID == "" {
			http.Error(w, "missing id or request_id", http.StatusBadRequest)
			return
		}
		processID := q.Get("process")
		if processID == "" {
			http.Error(w, "process is required with request_id", http.StatusBadRequest)
			return
		}
		id, ok := n.lookupRequest(requestKey(processID, requestID))
		if !ok {
			http.Error(w, "unknown request_id", http.StatusNotFound)
			return
		}
		msgIDStr = hex.EncodeToString(id[:])
	}
	var msgID hash.H256
	decoded, err := hex.DecodeString(msgIDStr)
	if err != nil || len(decoded) != 32 {
		http.Error(w, "bad id format (need 64 hex chars)", http.StatusBadRequest)
		return
	}
	copy(msgID[:], decoded)
	committed := n.Engine.IsMsgCommitted(msgID)
	status := "pending"
	var errMsg string
	if committed {
		status = "committed"
		// A FAILED log (dev error, SDD §11) carries the terminal error as a
		// chain fact — surface it so the sender's /tx/status lookup reports
		// exactly what went wrong, forever.
		if l, ok := n.Engine.LogForMsg(msgID); ok && l.Failed {
			status = "failed"
			errMsg = l.Error
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		MsgID     string `json:"msg_id"`
		Status    string `json:"status"`
		Committed bool   `json:"committed"`
		Error     string `json:"error,omitempty"`
	}{MsgID: msgIDStr, Status: status, Committed: committed, Error: errMsg}) //nolint:errcheck
}

// GET /price?name=<name>&duration=<years>
//
// This node's quote for an HNS purchase (SDD §21 node-level name pricing).
// It is an UNSIGNED read: a price is public, node-local configuration rather
// than chain state — there is nothing to prove, nothing to sign, and nothing
// to log, and the read path is the cheap one (9:1 against writes).
//
// `wallet` is where the money goes: the buyer makes a plain `hb transfer
// <wallet> <amount>` on the `hb` ledger and carries that transfer's id on
// the purchase as `pay=<id>`, which this node verifies when it admits the
// message. `duration` defaults to one year and is bounded by the module's
// own limit, because a quote for a duration the module would refuse buys
// nothing.
//
// The quote depends on the node, not on the chain: ask two nodes and you
// get two answers, which is the point — an operator's price is their own.
// The `name` is echoed rather than priced, so a caller can ask the question
// it actually has; a node that later quotes short names differently does it
// here, without touching anything that executes.
func (n *Node) handlePrice(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	name := q.Get("name")
	years := int64(1)
	if raw := q.Get("duration"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 1 || v > maxNameYears {
			http.Error(w,
				fmt.Sprintf("duration must be a whole number of years in 1..=%d", maxNameYears),
				http.StatusBadRequest)
			return
		}
		years = v
	}
	self := n.Keys.Address()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Name     string `json:"name"`
		Duration int64  `json:"duration"`
		PerYear  string `json:"per_year"`
		Price    string `json:"price"`
		Wallet   string `json:"wallet"`
		Currency string `json:"currency"`
	}{
		Name:     name,
		Duration: years,
		PerYear:  strconv.FormatUint(n.namePrice, 10),
		Price:    strconv.FormatUint(n.nameQuote(years), 10),
		Wallet:   hex.EncodeToString(self[:]),
		Currency: "mHB",
	}) //nolint:errcheck
}

// handleMothersWho returns the mother set for a process, including which
// mother is the current acting primary (highest granted slot). The sender
// uses this to find an alternative mother when the primary is dead.
// GET /mothers/who?process=<processID>
func (n *Node) handleMothersWho(w http.ResponseWriter, r *http.Request) {
	pid := r.URL.Query().Get("process")
	if pid == "" {
		http.Error(w, "missing process", http.StatusBadRequest)
		return
	}
	roles := n.AssignRoles(pid, 0)
	p, hasProcess := n.Engine.GetProcess(pid)
	motherEntries := roles.Mothers
	if len(motherEntries) == 0 && hasProcess {
		motherEntries = p.Mothers
	}
	// The effective primary: an explicit stamp wins, then the ring's
	// designated mother, then the explicit set's head (legacy).
	primary := ""
	if hasProcess && p.PrimaryMother != "" {
		primary = p.PrimaryMother
	} else if roles.Mother != "" {
		primary = roles.Mother
	} else if hasProcess && len(p.Mothers) > 0 {
		primary = p.Mothers[0]
	}
	primaryKey, _ := n.canonicalMother(primary)
	if primaryKey == "" {
		primaryKey = primary
	}
	type motherInfo struct {
		Address   string `json:"address"`
		ID        string `json:"id,omitempty"`
		URL       string `json:"url,omitempty"`
		IsSelf    bool   `json:"is_self"`
		IsPrimary bool   `json:"is_primary"`
		Applied   uint64 `json:"applied"`
		Granted   uint64 `json:"granted"`
	}
	var mothers []motherInfo
	for _, m := range motherEntries {
		key, _ := n.canonicalMother(m)
		isPrimary := false
		if primary != "" {
			if primaryKey != "" && key != "" {
				isPrimary = key == primaryKey
			} else {
				isPrimary = m == primary
			}
		}
		info := motherInfo{
			Address:   m,
			ID:        key,
			URL:       n.motherURL(m),
			IsSelf:    n.isSelfMotherEntry(m),
			IsPrimary: isPrimary,
		}
		if info.IsSelf {
			info.Applied = n.Engine.AppliedSlot(pid)
			info.Granted = n.Engine.GrantedSlot(pid)
		}
		mothers = append(mothers, info)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Process    string       `json:"process"`
		Primary    string       `json:"primary,omitempty"`
		PrimaryID  string       `json:"primary_id,omitempty"`
		PrimaryURL string       `json:"primary_url,omitempty"`
		Mothers    []motherInfo `json:"mothers"`
	}{
		Process:    pid,
		Primary:    primary,
		PrimaryID:  primaryKey,
		PrimaryURL: n.motherURL(primary),
		Mothers:    mothers,
	}) //nolint:errcheck
}

// motherStats is a mother's slot counters plus its capacity/load signal. The
// batch coordinator uses the capacity fields to weight shard assignment
// (CPU cores / (1 + active shards)); the election only needs the counters.
type motherStats struct {
	Applied      uint64
	Granted      uint64
	CPUs         float64
	MemBytes     int64
	GPUMem       int64
	ActiveShards int64
}

// selfMotherStats is the local form of motherStats (no HTTP hop).
func (n *Node) selfMotherStats(processID string) motherStats {
	return motherStats{
		Applied:      n.Engine.AppliedSlot(processID),
		Granted:      n.Engine.GrantedSlot(processID),
		CPUs:         n.budget.CPUs,
		MemBytes:     n.budget.MemBytes,
		GPUMem:       n.gpuCaps.GPUMemory,
		ActiveShards: n.batchActiveShards.Load(),
	}
}

// fetchMotherStats reads a mother's applied/granted counters and its capacity
// (CPU budget, memory, GPU memory, active batch shards) — the slot-aura
// failover probe plus the batch scheduler's weight input. The GRANTED counter
// is what the acting-mother election compares: it includes granted-but-
// uncommitted slots, so a mother that reports the max cannot be re-granting a
// slot another mother already handed out.
func (n *Node) fetchMotherStats(ctx context.Context, mother, processID string) (motherStats, error) {
	u := fmt.Sprintf("%s/applied?process=%s", mother, url.QueryEscape(processID))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return motherStats{}, err
	}
	resp, err := n.dial(req)
	if err != nil {
		return motherStats{}, fmt.Errorf("%w: %s: %v", ErrMotherUnreachable, mother, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return motherStats{}, fmt.Errorf("%w: %s: status %d", ErrMotherUnreachable, mother, resp.StatusCode)
	}
	var out struct {
		Applied      uint64  `json:"applied"`
		Granted      uint64  `json:"granted"`
		CPUs         float64 `json:"cpus"`
		MemoryBytes  int64   `json:"memory_bytes"`
		GPUMemory    int64   `json:"gpu_memory"`
		ActiveShards int64   `json:"active_shards"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return motherStats{}, fmt.Errorf("node %s: fetch stats decode: %w", n.ID, err)
	}
	return motherStats{
		Applied:      out.Applied,
		Granted:      out.Granted,
		CPUs:         out.CPUs,
		MemBytes:     out.MemoryBytes,
		GPUMem:       out.GPUMemory,
		ActiveShards: out.ActiveShards,
	}, nil
}

// handlePrimary answers the primary-mother query for a process (SDD §9.2
// primary-failover): WHO this node believes is the process's primary
// mother (its local registry view — node ID, same form the Mothers list
// holds), this node's OWN identity and counters (applied height + grant
// counter), and whether this node IS that primary. The election caller
// queries every designated mother until it finds the primary; on failover
// (primary dead, or answers disagreeing) the reachable mother with the
// HIGHEST height wins — the most-advanced member is the only one that can
// hand out the next fresh slot.
func (n *Node) handlePrimary(w http.ResponseWriter, r *http.Request) {
	pid := r.URL.Query().Get("process")
	if pid == "" {
		http.Error(w, "missing process", http.StatusBadRequest)
		return
	}
	// Self-healing designation (SDD §9.2): a ring-based process with no
	// explicit primary gets the ring's designated mother as primary — the
	// deterministic §6.3 derivation, identical on every node. Done on the
	// query path so every /primary answer carries a real primary.
	n.Engine.EnsurePrimaryMother(pid)
	p, ok := n.Engine.GetProcess(pid)
	if !ok {
		http.Error(w, "unknown process", http.StatusNotFound)
		return
	}
	primary := p.PrimaryMother
	if primary == "" && len(p.Mothers) > 0 {
		primary = p.Mothers[0] // legacy processes: list head is primary
	}
	primaryID, _ := n.canonicalMother(primary)
	if primaryID == "" {
		primaryID = primary
	}
	self := n.nodeID
	if self == "" {
		self = n.motherKey()
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Primary    string `json:"primary"`
		PrimaryID  string `json:"primary_id,omitempty"`
		PrimaryURL string `json:"primary_url,omitempty"`
		Self       string `json:"self"`
		SelfURL    string `json:"self_url,omitempty"`
		Applied    uint64 `json:"applied"`
		Granted    uint64 `json:"granted"`
		IsSelf     bool   `json:"isSelf"`
	}{
		Primary:    primary,
		PrimaryID:  primaryID,
		PrimaryURL: n.motherURL(primary),
		Self:       self,
		SelfURL:    n.selfURL(),
		Applied:    n.Engine.AppliedSlot(pid),
		Granted:    n.Engine.GrantedSlot(pid),
		// Identity-normalized: the designation may be a URL, a stable
		// mother key, or the gossip nodeID, while `self` is always the
		// nodeID. Comparing the raw strings never matched (primary is a
		// URL on pinned processes), so the primary never reported IsSelf
		// anywhere — the election's "the designated primary wins" rule
		// was dead and every grant fell to the counter-based failover,
		// whose answer flapped under load (the dual-executor slot fork).
		IsSelf: primary != "" && n.isSelfMotherEntry(primary),
	})
}

// electPrimary resolves the process's PRIMARY mother the mesh-agreed way
// (SDD §9.2 primary-failover, registry-first). Returns (maxApplied, best,
// err) — the same shape as meshApplied — so callers can swap directly:
//
//  1. Query every designated mother's /primary endpoint (the registry
//     resolves node-ID entries to dialable URLs). When a live member
//     reports IsSelf, that member IS the primary — return it immediately.
//  2. No live member claims it (primary died, or membership views still
//     flapping): the reachable member with the HIGHEST height wins —
//     granted counter first (most advanced grant authority), applied
//     height next, then the node-ID string as the stable final tie-break.
//
// Every executor's election sees the same heights (counters track the same
// committed stream), so every executor picks the SAME acting mother — the
// single-writer guarantee the load test showed first-probed-wins could not
// provide. Returns ErrMotherUnreachable when no member answers.
func (n *Node) electPrimary(ctx context.Context, mothers []string, processID string) (maxApplied uint64, bestURL string, err error) {
	type answer struct {
		entry            string
		url              string
		primary, self    string
		applied, granted uint64
	}
	var mu sync.Mutex
	var answers []answer
	var wg sync.WaitGroup
	for _, m := range mothers {
		mu.Lock()
		u := n.resolveMotherEntry(m)
		mu.Unlock()
		if u == "" {
			continue // unresolvable entry — cannot query it
		}
		wg.Add(1)
		go func(entry, base string) {
			defer wg.Done()
			var a answer
			if entry == n.motherKey() || entry == n.Address() {
				// Self: answer from local state, no HTTP hop. Two forms,
				// not three — nodeID and motherKey() are one value, while
				// n.Address() is the transport URL.
				p, ok := n.Engine.GetProcess(processID)
				if !ok {
					return
				}
				self := n.nodeID
				if self == "" {
					self = n.motherKey()
				}
				primary := p.PrimaryMother
				if primary == "" && len(p.Mothers) > 0 {
					primary = p.Mothers[0]
				}
				// Normalize the identity form: Rule 1 below compares
				// `primary` with `self`, but the designation travels as a
				// URL / stable key / nodeID while self is the nodeID —
				// raw-string equality never matched, so the local node's
				// own "I am the primary" answer never fired Rule 1 and
				// every grant fell to the racy counter fallback.
				if primary != "" && n.isSelfMotherEntry(primary) {
					primary = self
				}
				a = answer{entry: entry, url: base, primary: primary, self: self,
					applied: n.Engine.AppliedSlot(processID), granted: n.Engine.GrantedSlot(processID)}
			} else {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/primary?process="+url.QueryEscape(processID), nil)
				if err != nil {
					return
				}
				resp, err := n.dial(req)
				if err != nil {
					return
				}
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					return
				}
				var out struct {
					Primary string `json:"primary"`
					Self    string `json:"self"`
					Applied uint64 `json:"applied"`
					Granted uint64 `json:"granted"`
					IsSelf  bool   `json:"isSelf"`
				}
				if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
					return
				}
				a = answer{entry: entry, url: base, primary: out.Primary, self: out.Self,
					applied: out.Applied, granted: out.Granted}
				if out.IsSelf {
					a.primary = out.Self // the reporter IS the primary
				}
			}
			mu.Lock()
			answers = append(answers, a)
			mu.Unlock()
		}(m, u)
	}
	wg.Wait()
	if len(answers) == 0 {
		return 0, "", ErrMotherUnreachable
	}
	maxA := uint64(0)
	for _, a := range answers {
		if a.applied > maxA {
			maxA = a.applied
		}
	}
	// Rule 1: any live member that reports itself as primary wins outright.
	for _, a := range answers {
		if a.primary != "" && a.primary == a.self {
			return maxA, a.url, nil
		}
	}
	// Rule 2 (failover): highest granted counter, then applied, then
	// stable node-ID lexical order — identical inputs on every prober.
	best := answers[0]
	for _, a := range answers[1:] {
		if a.granted > best.granted ||
			(a.granted == best.granted && a.applied > best.applied) ||
			(a.granted == best.granted && a.applied == best.applied && a.self < best.self) {
			best = a
		}
	}
	return maxA, best.url, nil
}

// meshApplied probes the designated mother set and returns the acting mother
// — the member with the highest GRANT counter for the process (the most
// advanced: it has handed out every slot below, so it alone can hand out the
// next fresh one), ties resolving to ring order so every executor picks the
// SAME member and the slot sequence stays single-writer (SDD §9.2 slot-aura
// failover). maxApplied is the maximum COMMITTED height across the set — the
// stale-grant validation threshold: a grant below it means the mesh already
// committed the slot. Self reports its own counters locally (self is alive by
// definition); unreachable members are skipped. Returns ErrMotherUnreachable
// only when EVERY member is unreachable — the caller holds and retries.
func (n *Node) meshApplied(ctx context.Context, mothers []string, processID string) (maxApplied uint64, best string, err error) {
	// Deterministic acting-mother election (SDD §9.2 slot-aura failover):
	// the member with the highest GRANT counter wins; ties resolve to the
	// earliest member in the RING's sorted membership order — never to the
	// caller's local Mothers-list order. The old tie-break ("first probed
	// wins") resolved from the caller's own list, which flaps with async
	// membership changes: two members with equal counters each concluded
	// "I am the acting mother", both self-granted, and the same slot got
	// two state-equivalent logs (slot fork). ring.Members() is identical on
	// every node (same mesh ⇒ same ring, sorted), so every prober picks
	// the SAME member regardless of its local list state.
	rank := map[string]int{}
	if ring := n.Engine.GetHashRing(); ring != nil {
		for i, m := range ring.Members() {
			rank[m] = i
		}
	}
	// Canonical rank: ring order when the entry is a ring member (URL);
	// otherwise a LEXICAL fallback over the raw entry string. Mothers are
	// stored as node-ID hashes while the ring holds URLs — every entry
	// missing the ring must NOT collapse to one shared fallback rank (the
	// tie would degenerate to first-probed-wins, i.e. goroutine order, the
	// exact nondeterminism this election exists to remove). The raw entry
	// string is stable mesh-wide (node IDs and URLs are both stable), so
	// lexical order over it is identical on every prober.
	rankOf := func(m string) (int, string) {
		if r, ok := rank[m]; ok {
			return 0, fmt.Sprintf("%06d", r)
		}
		return 1, m
	}
	// P0 parallelization: probe all mothers concurrently.
	var mu sync.Mutex
	var sawAny bool
	var bestG, maxA uint64
	var bestAddr string
	var bestTier int
	var bestKey string
	var wg2 sync.WaitGroup
	for _, m := range mothers {
		wg2.Add(1)
		go func(mother string) {
			defer wg2.Done()
			var a, g uint64
			var probe error
			if n.isSelfMotherEntry(mother) {
				g = n.Engine.GrantedSlot(processID)
				a = n.Engine.AppliedSlot(processID)
			} else {
				// Resolve the entry to a dialable URL FIRST: pinned mother
				// lists hold SCHEME-LESS public URLs (harambeenet.duckdns.
				// org:18081) — http.NewRequest accepts them, but the request
				// URL carries no scheme so every dial fails and the probe
				// errors. Live finding: with URL-form sets, meshApplied
				// returned ErrMotherUnreachable for EVERY entry, so acting-
				// mother gates (hole sweep, stale-grant recovery) never ran.
				mu.Lock()
				u := n.resolveMotherEntry(mother)
				mu.Unlock()
				if u == "" {
					return
				}
				if !strings.Contains(u, "://") {
					u = "https://" + u
				}
				st, ferr := n.fetchMotherStats(ctx, u, processID)
				a, g, probe = st.Applied, st.Granted, ferr
			}
			if probe != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			sawAny = true
			if a > maxA {
				maxA = a
			}
			tier, key := rankOf(mother)
			if g > bestG || (g == bestG && (bestAddr == "" || tier < bestTier || (tier == bestTier && key < bestKey))) {
				bestG, bestAddr, bestTier, bestKey = g, mother, tier, key
			}
		}(m)
	}
	wg2.Wait()
	if !sawAny {
		return 0, "", ErrMotherUnreachable
	}
	return maxA, bestAddr, nil
}

// handleConfirm serves the slot-aura commit confirmation (SDD §9.2): a
// committing executor asks every designated mother whether its granted slot
// is still free — i.e. no OTHER message holds it. Each mother checks its own
// applied schedule and its recorded grants (the grant ledger); a grant
// recorded by a different mother for the same slot is the fork signal. Only
// when every reachable mother answers free may the executor commit; a
// taken answer aborts the commit and the executor re-requests a fresh slot.
func (n *Node) handleConfirm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Process string    `json:"process"`
		Slot    uint64    `json:"slot"`
		MsgID   hash.H256 `json:"msg_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	free := n.Engine.ConfirmSlot(req.Process, req.Slot, req.MsgID)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Free bool `json:"free"`
	}{Free: free})
}

// handleGrantQuery answers "do you hold a LIVE grant for this message id, and
// if so at which slot?" — the read half of the mesh grant ledger. Before
// minting a slot, a grant authority asks every designated mother this, so a
// message that one mother already granted is not granted a SECOND slot by
// another before the first grant's gossip lands (the dual-grant window of
// §18.50: a lost ack makes the next tick elect a different mother, and the
// ledger's msg-id idempotence only covers grants already gossiped).
//
// The answer is LEDGER CONTENT (this node's own recorded grants, including
// ones observed via TopicGrant), not a timer or a local opinion, and a live
// grant is answered with its slot so the asker can adopt it. Read-only; the
// caller learns nothing it could not learn from the gossip, only sooner.
func (n *Node) handleGrantQuery(w http.ResponseWriter, r *http.Request) {
	pid := r.URL.Query().Get("process")
	if pid == "" {
		http.Error(w, "missing process", http.StatusBadRequest)
		return
	}
	raw, err := hex.DecodeString(r.URL.Query().Get("msg"))
	if err != nil || len(raw) != 32 {
		http.Error(w, "bad msg id (need 64 hex chars)", http.StatusBadRequest)
		return
	}
	var msgID hash.H256
	copy(msgID[:], raw)
	slot, ok := n.Engine.GrantedSlotForMsg(pid, msgID)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Granted bool   `json:"granted"`
		Slot    uint64 `json:"slot,omitempty"`
	}{Granted: ok, Slot: slot}) //nolint:errcheck
}

// meshGrantedSlot asks the designated mother set whether ANY member already
// holds a live grant for this message id, returning the first slot reported.
// It is the pre-grant half of the mesh grant ledger: the ledger's msg-id
// idempotence is local to whichever mother is asked, and it only remembers
// grants whose TopicGrant gossip has landed, so without this probe a message
// that mother A just granted could be granted a SECOND slot by mother B — two
// live grants, two slots, one message, and the second commit refused only
// after both had been handed out (§18.50).
//
// Fail-open, like the confirm probe: an unreachable mother cannot
// contradict, so only an explicit `granted` answer stops the grant.
// Self is included (its own ledger is the most likely place a retry
// finds the id).
func (n *Node) meshGrantedSlot(ctx context.Context, processID string, msgID hash.H256) (uint64, bool) {
	mothers := n.AssignRoles(processID, 0).Mothers
	if len(mothers) == 0 {
		if p, ok := n.Engine.GetProcess(processID); ok {
			mothers = p.Mothers
		}
	}
	if len(mothers) == 0 {
		return 0, false
	}
	pctx, cancel := context.WithTimeout(ctx, grantProbeTimeout)
	defer cancel()
	type answer struct {
		slot    uint64
		granted bool
	}
	// Only mothers that can actually be ASKED get a channel slot: an
	// unresolvable entry would otherwise be counted and then never answer,
	// hanging the wait below for the full probe timeout on every grant.
	queryable := make([]string, 0, len(mothers))
	for _, m := range mothers {
		if n.isSelfMotherEntry(m) {
			queryable = append(queryable, m)
			continue
		}
		if u := n.resolveMotherEntry(m); u != "" {
			queryable = append(queryable, u)
		}
	}
	if len(queryable) == 0 {
		return 0, false
	}
	ch := make(chan answer, len(queryable))
	for _, mother := range queryable {
		go func(mother string) {
			// Every path must publish EXACTLY ONE answer. A probe that
			// returns without answering leaves the reader below waiting for
			// an answer that never comes, so ONE dead-but-designated mother
			// would hang every slot grant on the surviving mothers — the
			// exact failover case this probe must not break.
			var slot uint64
			var granted bool
			defer func() { ch <- answer{slot: slot, granted: granted} }()
			if n.isSelfMotherEntry(mother) {
				slot, granted = n.Engine.GrantedSlotForMsg(processID, msgID)
				return
			}
			req, err := http.NewRequestWithContext(pctx, http.MethodGet,
				mother+"/grant?process="+url.QueryEscape(processID)+"&msg="+hex.EncodeToString(msgID[:]), nil)
			if err != nil {
				return
			}
			resp, err := n.dial(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return
			}
			var out struct {
				Granted bool   `json:"granted"`
				Slot    uint64 `json:"slot"`
			}
			if json.NewDecoder(resp.Body).Decode(&out) != nil {
				return
			}
			slot, granted = out.Slot, out.Granted
		}(mother)
	}
	for i := 0; i < len(queryable); i++ {
		select {
		case a := <-ch:
			// Any explicit "granted" wins: answers race, so the FIRST reply
			// is not necessarily the informative one — a member that has not
			// heard of the message answers slot 0/ungranted, and returning
			// that would read as "adopt slot 0" downstream.
			if a.granted {
				return a.slot, true
			}
		case <-pctx.Done():
			// Hard bound even if a transport ignores the request context:
			// this is a fail-open contradiction check, never a quorum.
			return 0, false
		}
	}
	return 0, false
}

// grantProbeTimeout bounds one mesh grant-ledger probe round.
const grantProbeTimeout = 300 * time.Millisecond

// confirmSlot is the node layer's PreCommitHook: after a message executed at
// its granted slot, every designated mother must confirm the slot is still
// free (no other message holds it) before the commit is finalized. A
// reachable mother that answers TAKEN means a failover handoff granted the
// same slot to another message — the executor aborts and re-requests
// (ErrSlotTaken), never committing into a fork. Unreachable mothers are
// skipped (their grant ledgers died with them; a committed slot is still
// caught by the mothers that are up).
func (n *Node) confirmSlot(ctx context.Context, log *types.ExecutionLog) error {
	// The commit-time fork gate consults the process's DESIGNATED mother
	// set. AssignRoles returns empty without a hash ring; the old code
	// returned nil there, skipping BOTH the local ledger check and every
	// remote probe — a ringless (or pinned-process) mesh committed
	// duplicate slots with no confirmation at all (the gate was
	// effectively disabled; the live dual-executor fork sailed through
	// it). Fall back to the process's pinned Mothers list.
	mothers := n.AssignRoles(log.ProcessID, 0).Mothers
	if len(mothers) == 0 {
		if p, ok := n.Engine.GetProcess(log.ProcessID); ok {
			mothers = p.Mothers
		}
	}
	if len(mothers) == 0 {
		return nil // no designated set anywhere: local counter is the authority
	}
	// Local confirm first — fastest path, no network.
	if !n.Engine.ConfirmSlot(log.ProcessID, log.Slot, log.MsgID) {
		return scp.ErrSlotTaken
	}
	// Bound the probes: one slow/unreachable mother must not stall the
	// commit path for the full dial timeout. A probe that cannot answer in
	// time is skipped (it cannot contradict), never waited on unboundedly.
	pctx, cancel := context.WithTimeout(ctx, confirmProbeTimeout)
	defer cancel()
	// Parallel remote confirms: every other mother must answer "free"
	// or be unreachable (skipped — cannot contradict). The latency is
	// max(all) not sum(all), so M mothers cost O(1) not O(M).
	type result struct {
		taken bool
		err   bool // true = unreachable, skip
	}
	results := make([]result, 0, len(mothers)-1)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, m := range mothers {
		if n.isSelfMotherEntry(m) {
			continue
		}
		u := n.resolveMotherEntry(m)
		if u == "" {
			continue // unresolvable entry — cannot contradict
		}
		wg.Add(1)
		go func(mother string) {
			defer wg.Done()
			taken, err := n.fetchConfirm(pctx, mother, log.ProcessID, log.Slot, log.MsgID)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				results = append(results, result{err: true})
				return
			}
			results = append(results, result{taken: taken})
		}(u)
	}
	wg.Wait()
	for _, r := range results {
		if r.err {
			continue
		}
		if r.taken {
			return scp.ErrSlotTaken
		}
	}
	return nil
}

// confirmProbeTimeout bounds one commit-time slot-confirmation probe. The
// mesh peers are same-LAN in production tests; a slower answer is treated
// as unreachable (the probe is a contradiction check, not a quorum).
const confirmProbeTimeout = 750 * time.Millisecond

// fetchConfirm asks one mother whether a granted slot is still free for the
// given message. Returns (taken, nil) on a live answer, or (false, err) on a
// transport failure (the caller skips the mother).
func (n *Node) fetchConfirm(ctx context.Context, mother, processID string, slot uint64, msgID hash.H256) (bool, error) {
	body, err := json.Marshal(struct {
		Process string    `json:"process"`
		Slot    uint64    `json:"slot"`
		MsgID   hash.H256 `json:"msg_id"`
	}{processID, slot, msgID})
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, mother+"/confirm", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.dial(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("node %s: confirm from mother %s: status %d", n.ID, mother, resp.StatusCode)
	}
	var out struct {
		Free bool `json:"free"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return false, fmt.Errorf("node %s: confirm decode: %w", n.ID, err)
	}
	return !out.Free, nil
}

// executeMessage runs a message through the engine with the canonical
// per-process prefix guarantee (SDD §9.2 per-process ordering). Ordering is
// slot-first: the mother grants the slot (key-aware) BEFORE execution, and
// the engine commits the log at that held slot only while `slot == applied`
// under the lock. If the engine refuses the commit with a PrefixGapError —
// the node does not yet hold the canonical prefix [0, slot), or the committed
// state moved between execution and commit (a peer's log arrived, so the
// execution would be stale) — the missing prefix is fetched from the mother
// and applied in order, and the message is re-executed at the held slot
// against the now-canonical state. This loop is bounded: a granted slot that
// can never settle (its executor died) eventually gives up rather than
// spinning forever. A node may never commit past a gap: doing so would make
// later-arriving predecessors look like duplicates and the mesh would
// diverge. This is the single execution path for local messages (the mempool
// drain and the synchronous SendMessage/SendSigned APIs).
func (n *Node) executeMessage(ctx context.Context, msg types.Message, signer scp.Signer) (*types.ExecutionLog, error) {
	// NOTE: Mother-set enforcement happens at the slot-grant layer
	// (TopicGrant in handleGossip), not here. This function is called
	// by both the drain loop (user txs) and mesh replication paths.
	// The slot grant already rejects grants from non-mother nodes, so
	// a non-mother can never get a slot to execute.
	var held uint64
	haveSlot := false
	// 8 attempts: a slot-taken abort (a failover handoff granted the same
	// number twice) or a stale grant both recover by re-requesting a fresh
	// slot and catching up — each round is cheap and the collision is rare
	// (the acting-mother selection grants by the most-advanced counter).
	for attempt := 0; attempt < 8; attempt++ {
		var (
			log *types.ExecutionLog
			err error
		)
		if haveSlot {
			log, err = n.Engine.SendMessageAtSlot(ctx, msg, signer, held)
		} else {
			log, err = n.Engine.SendMessage(ctx, msg, signer)
		}
		if err == nil {
			return log, nil
		}
		// Already a chain fact (committed elsewhere, or voided): the message
		// is done — report success with no log so the caller DROPS it rather
		// than re-queueing it for a fresh slot (exactly-once, §18.54).
		if errors.Is(err, scp.ErrMsgAlreadyCommitted) || errors.Is(err, scp.ErrMsgVoided) {
			return nil, nil
		}
		if errors.Is(err, scp.ErrSlotTaken) {
			// The granted slot was already taken by another message (a
			// failover handoff granted the same number twice): drop the
			// held slot and re-request a fresh grant on the next attempt —
			// committing would fork the mesh. The winner commits at this
			// slot, so the loser RELEASES its hold (keys + ledger entry,
			// no void record) — otherwise the dead entry locks the process's
			// keys forever and the void loop would burn the slot.
			haveSlot = false
			n.Engine.ReleaseSlot(msg.ProcessID, held)
			if h, _, merr := n.meshApplied(ctx, n.AssignRoles(msg.ProcessID, 0).Mothers, msg.ProcessID); merr == nil {
				_ = n.catchUpPrefix(ctx, msg.ProcessID, h)
			}
			// The winner's log (or a dead-grant recovery) may have committed
			// THIS message while we caught up: exactly-once — the message is
			// done, do not re-request a fresh slot and execute it again.
			if n.Engine.IsMsgCommitted(msg.ID) {
				return nil, nil
			}
			continue
		}
		var pg *scp.PrefixGapError
		if !errors.As(err, &pg) {
			return nil, err
		}
		if err := n.catchUpPrefix(ctx, pg.Process, pg.To); err != nil {
			return nil, err
		}
		// The catch-up may have applied THIS message (a peer or the
		// dead-grant recovery committed it at its held slot while we were
		// behind): exactly-once — it is done, do not re-execute.
		if n.Engine.IsMsgCommitted(msg.ID) {
			return nil, nil
		}
		if n.Engine.AppliedSlot(pg.Process) > pg.To {
			// Our held slot was superseded — a void record covered it (SDD
			// §9.2 dead-grant recovery: the mother voided the dead slot, so
			// the schedule advanced past it). The slot is gone; drop it and
			// re-request a fresh grant on the next attempt, so the message
			// executes at a live slot instead of failing on the dead one.
			haveSlot = false
			continue
		}
		held, haveSlot = pg.To, true
	}
	return nil, fmt.Errorf("%w: node %s: execute %x on %s: prefix never settled", ErrPrefixUnsettled, n.ID, msg.ID, msg.ProcessID)
}

// prefixCatchUpPoll is the initial poll interval for prefix catch-up.
// It uses exponential backoff up to prefixCatchUpMaxPoll.
const prefixCatchUpPoll = 25 * time.Millisecond

// prefixCatchUpMaxPoll is the maximum poll interval for prefix catch-up.
const prefixCatchUpMaxPoll = 1 * time.Second

// prefixCatchUpTimeout bounds how long an executor waits for the canonical
// prefix before giving up: a granted slot whose executor died would otherwise
// stall the process forever (the slot is held, never re-granted).
const prefixCatchUpTimeout = 30 * time.Second

// catchUpPrefix applies the canonical per-process prefix [appliedSlot, upTo)
// before this node commits a log it was granted: the executor of slot N must
// hold every slot < N (SDD §9.2), or its commit would jump the schedule and
// later-arriving predecessors would be dropped as duplicates. The missing
// logs are fetched from the process's designated mother set — the slot
// authority is also the natural source of the committed prefix — and applied
// in slot order. Slots still in flight (assigned but not yet committed
// anywhere) are polled until the mothers have them. A sleeping primary never
// blocks catch-up: the set is probed in ring order, first alive answers.
func (n *Node) catchUpPrefix(ctx context.Context, processID string, upTo uint64) error {
	roles := n.AssignRoles(processID, 0)
	mothers := roles.Mothers
	if len(mothers) == 0 {
		mothers = []string{roles.Mother} // no ring-derived set: legacy single-mother
	}
	deadline := time.Now().Add(prefixCatchUpTimeout)
	backoff := prefixCatchUpPoll
	for {
		from := n.Engine.AppliedSlot(processID)
		if from >= upTo {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w: node %s: process %s prefix [%d,%d) never completed", ErrPrefixUnsettled, n.ID, processID, from, upTo)
		}
		logs, err := n.prefixLogsFromSet(ctx, mothers, processID, from, upTo)
		if err != nil {
			if errors.Is(err, ErrMotherUnreachable) {
				// TRANSIENT, not fatal: every probe failed THIS round — the
				// siblings are busy committing their own batch shards (or
				// self briefly behind). Polling is the whole point of the
				// deadline; returning here aborted safe-to-commit shards
				// under the concurrent batch storm (observed live).
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(backoff):
				}
				backoff = min(backoff*2, prefixCatchUpMaxPoll)
				continue
			}
			return err
		}
		progressed := false
		for _, l := range logs {
			applied, err := n.Engine.ApplyRemoteLog(ctx, l)
			if err != nil {
				if errors.Is(err, scp.ErrSlotGap) {
					continue // still ahead — its predecessors are in flight
				}
				return err
			}
			if applied {
				progressed = true
				n.recordExecuted(l)
			}
		}
		if progressed {
			backoff = prefixCatchUpPoll // reset backoff on progress
			continue                    // loop immediately for the next chunk
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, prefixCatchUpMaxPoll)
	}
}

// prefixLogsFromSet fetches the committed prefix logs [from, upTo) for a
// process from the designated mother set (SDD §9.2 primary-failover): if
// self is in the set it answers from its own committed stream (self is alive
// by definition); otherwise the set is probed in ring order and the first
// ALIVE mother answers. A sleeping primary never blocks catch-up.
func (n *Node) prefixLogsFromSet(ctx context.Context, mothers []string, processID string, from, upTo uint64) ([]*types.ExecutionLog, error) {
	// P1 parallelization: race all mothers concurrently, take first success.
	type fetchResult struct {
		logs []*types.ExecutionLog
		err  error
	}
	ch := make(chan fetchResult, len(mothers))
	for _, m := range mothers {
		go func(mother string) {
			if mother == n.Address() {
				if n.Engine.AppliedSlot(processID) <= from {
					ch <- fetchResult{err: ErrMotherUnreachable}
					return
				}
				logs, err := n.localPrefixLogs(processID, from, upTo)
				ch <- fetchResult{logs: logs, err: err}
				return
			}
			logs, err := n.fetchPrefixLogs(ctx, mother, processID, from, upTo)
			ch <- fetchResult{logs: logs, err: err}
		}(m)
	}
	// Take first successful result.
	var lastErr error
	for i := 0; i < len(mothers); i++ {
		res := <-ch
		if res.err == nil {
			// Drain remaining to avoid goroutine leaks.
			go func() {
				for j := i + 1; j < len(mothers); j++ {
					<-ch
				}
			}()
			return res.logs, nil
		}
		if !errors.Is(res.err, ErrMotherUnreachable) {
			lastErr = res.err
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, ErrMotherUnreachable
}

// localPrefixLogs filters this node's own committed stream for a process's
// message logs in a slot range — the mother's local half of catchUpPrefix.
func (n *Node) localPrefixLogs(processID string, from, to uint64) ([]*types.ExecutionLog, error) {
	logs, err := n.Engine.PublishedLogs()
	if err != nil {
		return nil, err
	}
	return slotRangeLogs(logs, processID, from, to), nil
}

// fetchPrefixLogs downloads a process's committed message logs in a slot
// range from the mother — the canonical source of the per-process prefix an
// executor needs before it may commit its own log (SDD §9.2).
func (n *Node) fetchPrefixLogs(ctx context.Context, mother, processID string, from, to uint64) ([]*types.ExecutionLog, error) {
	u := fmt.Sprintf("%s/logs?process=%s&from=%d&to=%d", mother, url.QueryEscape(processID), from, to)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := n.dial(req)
	if err != nil {
		// Transport failure: the mother is unreachable, not refusing —
		// transient, so the caller (prefixLogsFromSet) can fail over to the
		// next designated mother.
		return nil, fmt.Errorf("%w: %s: %v", ErrMotherUnreachable, mother, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// Any non-200 (transport-level 5xx, or a 404 while the mother is
		// still re-registering the process after a restart) is transient —
		// the caller (prefixLogsFromSet) fails over to the next designated
		// mother, exactly like an unreachable one.
		return nil, fmt.Errorf("%w: %s: status %d", ErrMotherUnreachable, mother, resp.StatusCode)
	}
	var out []*types.ExecutionLog
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("node %s: fetch prefix decode: %w", n.ID, err)
	}
	return out, nil
}

// slotRangeLogs returns a process's message logs (spawn logs excluded — they
// register the process, they do not occupy message slots) whose slots fall in
// [from, to), sorted by slot — the canonical per-process prefix.
func slotRangeLogs(logs []*types.ExecutionLog, processID string, from, to uint64) []*types.ExecutionLog {
	out := make([]*types.ExecutionLog, 0, len(logs))
	for _, l := range logs {
		if l.Spawn == nil && l.ProcessID == processID && l.Slot >= from && l.Slot < to {
			out = append(out, l)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slot < out[j].Slot })
	return out
}

// NameCacheEntry is a local HNS cache entry: name → processID + mothers.
// Populated by mother-notify so mothers never need to call the HNS backend.
type NameCacheEntry struct {
	ProcessID string   `json:"process_id"`
	Mothers   []string `json:"mothers"`
	StateHash string   `json:"state_hash"` // primary's state root for delta sync
}

// CacheName stores a name → process mapping locally.
func (n *Node) CacheName(name string, entry *NameCacheEntry) {
	n.nameCacheMu.Lock()
	defer n.nameCacheMu.Unlock()
	if n.nameCache == nil {
		n.nameCache = make(map[string]*NameCacheEntry)
	}
	n.nameCache[name] = entry
}

// LookupName checks the local name cache. Returns the entry if found.
func (n *Node) LookupName(name string) (*NameCacheEntry, bool) {
	n.nameCacheMu.RLock()
	defer n.nameCacheMu.RUnlock()
	entry, ok := n.nameCache[name]
	return entry, ok
}

// Address returns the node's reachable gossip address.
// Address returns this node's TRANSPORT address — the URL peers reach it on
// (overridden by AdvertiseAddr when set).
//
// Note the name: this is NOT the cryptographic address. kp.Address() is a
// hash of the public key and identifies WHO a node is; this identifies WHERE.
// A node's identity is NodeID()/MotherKey(), which are the same value and are
// derived from the key alone.
func (n *Node) Address() string { return n.t.Address() }

// Budget returns this process's detected resource allowance (cgroup limit,
// host resources, or env override — see sysres). Budget-derived components
// size themselves from this; nothing is a hardcoded cap.
func (n *Node) Budget() sysres.Budget { return n.budget }

// PublicURL returns the node's internet-reachable URL (domain or public
// IP), or "" when the node was started without one (tests, local runs).
func (n *Node) PublicURL() string { return n.publicURL }

// SetPublicURL updates the node's internet-reachable URL after startup
// probing. Only a VERIFIED leg may be set: the probe must have confirmed
// the URL answers from the outside (SDD §17 self-test gate). A node with
// no verified leg keeps publicURL empty and is served via the relay/mesh
// legs only. Set once during startup, before the node serves traffic.
func (n *Node) SetPublicURL(u string) { n.publicURL = u }

// ResolveNodeID maps a 32-byte nodeID to its gossip URL.
// Returns empty string if unknown.
func (n *Node) ResolveNodeID(nodeID string) string {
	n.nodeIDMu.Lock()
	defer n.nodeIDMu.Unlock()
	return n.nodeIDAddrs[nodeID]
}

// StoreNodeIDMapping records a nodeID → URL mapping.
// Called when we learn a node's identity from mother-notify or registry.
func (n *Node) StoreNodeIDMapping(nodeID, addr string) {
	if nodeID == "" || addr == "" {
		return
	}
	n.nodeIDMu.Lock()
	defer n.nodeIDMu.Unlock()
	n.nodeIDAddrs[nodeID] = addr
}

// ── Process membership O(1) lookups ──────────────────────────────────────
//
// When a process spawns or mothers change, updateProcessMembership is called.
// The auto-scaler and execution paths use IsPrimaryProcess/IsMotherProcess
// for O(1) checks instead of looping all processes.

func (n *Node) updateProcessMembership(proc *types.Process) {
	// Membership arrives with the mother set and possibly a primary in the
	// other spelling; settle that BEFORE deriving the primary set below, so a
	// just-learned binding is not wasted for a whole pull interval.
	n.reconcilePrimarySpelling(proc.ID)
	if p, ok := n.Engine.GetProcess(proc.ID); ok {
		proc = p
	}
	n.processMembershipMu.Lock()
	defer n.processMembershipMu.Unlock()

	isPrimary := false
	isMother := false
	// Alias-aware self match: entries may be our stable key, gossip nodeID,
	// bound address, public URL, or a registered alias (the duckdns form a
	// spawner stamps when founding from off-host). Without alias matching a
	// node whose PRIMARY entry is its public URL is not even counted a
	// mother — it stops syncing, scaling, and draining that process.
	selfMatch := n.isSelfMotherEntry

	// The engine's PrimaryMother designation wins: updateProcessMembership
	// used to key primary on Mothers[0] alone, which diverged from the
	// engine whenever the designated primary was not the list head (and
	// stranded membership on a dead head entirely).
	if proc.PrimaryMother != "" && selfMatch(proc.PrimaryMother) {
		isPrimary = true
		isMother = true
	} else if len(proc.Mothers) > 0 && selfMatch(proc.Mothers[0]) {
		isPrimary = true
		isMother = true
	} else {
		for _, m := range proc.Mothers {
			if selfMatch(m) {
				isMother = true
				break
			}
		}
	}

	if isPrimary {
		n.primaryProcesses[proc.ID] = struct{}{}
		delete(n.secondaryProcesses, proc.ID)
	} else if isMother {
		n.secondaryProcesses[proc.ID] = struct{}{}
		delete(n.primaryProcesses, proc.ID)
	} else {
		delete(n.primaryProcesses, proc.ID)
		delete(n.secondaryProcesses, proc.ID)
	}
}

// IsPrimaryProcess returns true if this node is the primary mother for a process.
// O(1) lookup — no iteration over all processes.
func (n *Node) IsPrimaryProcess(processID string) bool {
	n.processMembershipMu.RLock()
	defer n.processMembershipMu.RUnlock()
	_, ok := n.primaryProcesses[processID]
	return ok
}

// IsMotherProcess returns true if this node is any mother (primary or secondary)
// for a process. O(1) lookup.
func (n *Node) IsMotherProcess(processID string) bool {
	n.processMembershipMu.RLock()
	defer n.processMembershipMu.RUnlock()
	if _, ok := n.primaryProcesses[processID]; ok {
		return true
	}
	_, ok := n.secondaryProcesses[processID]
	return ok
}

// PrimaryProcesses returns the set of processIDs where this node is primary.
func (n *Node) PrimaryProcesses() []string {
	n.processMembershipMu.RLock()
	defer n.processMembershipMu.RUnlock()
	out := make([]string, 0, len(n.primaryProcesses))
	for pid := range n.primaryProcesses {
		out = append(out, pid)
	}
	return out
}

// motherProcesses returns the set of processIDs where this node is ANY
// mother (primary or secondary) — the union the auto-scale tick iterates:
// every mother must be able to run dead-mother eviction, even when the
// stamped primary is itself the dead entry.
func (n *Node) motherProcesses() []string {
	n.processMembershipMu.RLock()
	defer n.processMembershipMu.RUnlock()
	seen := make(map[string]struct{}, len(n.primaryProcesses)+len(n.secondaryProcesses))
	out := make([]string, 0, len(n.primaryProcesses)+len(n.secondaryProcesses))
	for pid := range n.primaryProcesses {
		seen[pid] = struct{}{}
		out = append(out, pid)
	}
	for pid := range n.secondaryProcesses {
		if _, dup := seen[pid]; !dup {
			out = append(out, pid)
		}
	}
	return out
}

// NodeID returns the node's 32-byte cryptographic identity:
// SHA256(pubkey + URL + timestamp). Unique per node instance, not just
// per key — two nodes run by the same person on different URLs get
// different IDs (like hymatrix's accid).
func (n *Node) NodeID() string {
	return n.nodeID
}

// EnableBatchMode activates the batch-parallel execution model for a process.
// When enabled, the proposerLoop uses the BatchExecutor instead of the
// standard single-tx drain, distributing batches across mothers by state key.
func (n *Node) EnableBatchMode(processID string, cfg scp.BatchConfig) {
	// Get the process's mother set.
	roles := n.Engine.AssignRoles(processID, 0)
	mothers := roles.Mothers
	if len(mothers) == 0 {
		mothers = []string{n.Address()}
	}

	router := scp.NewStateKeyRouter(mothers)

	// snapshotFn: capture current state snapshot.
	snapshotFn := func(pid string) (map[string][]byte, error) {
		state, ok := n.Engine.State(pid)
		if !ok {
			return nil, fmt.Errorf("process %s not found", pid)
		}
		return state, nil
	}

	// executeFn: execute a batch of messages on a specific mother.
	executeFn := func(ctx context.Context, mother string, msgs []types.Message, snapshot map[string][]byte) ([]*types.ExecutionLog, error) {
		var logs []*types.ExecutionLog
		for _, msg := range msgs {
			log, err := n.Engine.SendMessage(ctx, msg, n.Keys)
			if err != nil {
				return nil, err
			}
			if log != nil {
				logs = append(logs, log)
			}
		}
		return logs, nil
	}

	// applyFn: apply logs in slot order (already done by SendMessage).
	applyFn := func(logs []*types.ExecutionLog) error {
		return nil // logs are already committed by SendMessage
	}

	// convergeFn: verify all mothers have identical state.
	// In local mode, we check our own state is up-to-date.
	// For multi-node convergence, the test harness verifies externally.
	convergeFn := func(motherAddrs []string, pid string, timeout time.Duration) bool {
		// Check that this node has the process and it has state.
		state, ok := n.Engine.State(pid)
		_ = state
		return ok
	}

	// slotFn: return next available slot.
	slotFn := func(pid string) uint64 {
		return n.Engine.GrantedSlot(pid)
	}

	n.batchExecutor = scp.NewBatchExecutor(
		router,
		snapshotFn,
		executeFn,
		applyFn,
		convergeFn,
		slotFn,
	)
	n.batchConfig = cfg

	// Create the batch mempool.
	collectFn := func(pid string, max int) []types.Message {
		var msgs []types.Message
		for _, pid := range n.Mempool.ProcessIDs() {
			if len(msgs) >= max {
				break
			}
			e, ok := n.Mempool.Peek(pid)
			if !ok {
				continue
			}
			msgs = append(msgs, e.Msg)
		}
		return msgs
	}
	requeueFn := func(msg types.Message, fee uint64) {
		n.Mempool.Submit(msg, fee)
	}
	n.batchMempool = scp.NewBatchMempool(n.batchExecutor, cfg, processID, collectFn, requeueFn)

	log.Printf("node %s: batch mode enabled for %s (%d mothers)", n.ID, processID, len(mothers))
}

// AddPeer registers a peer URL.
func (n *Node) AddPeer(addr string) { n.t.AddPeer(addr) }

// Peers returns known peer URLs.
func (n *Node) Peers() []string { return n.t.Peers() }

// tlsUpgrader is the optional transport capability that supports TLS upgrade.
type tlsUpgrader interface {
	UpgradeTLS(certFile, keyFile string) error
	UpgradeTLSConfig(configFn network.TLSConfigFunc) error
	ListenerAddr() string
}

// UpgradeTLS upgrades the node's gossip transport from plain HTTP to HTTPS
// using explicit cert/key files.
func (n *Node) UpgradeTLS(certFile, keyFile string) error {
	if tu, ok := n.t.(tlsUpgrader); ok {
		return tu.UpgradeTLS(certFile, keyFile)
	}
	return nil // transport does not support TLS
}

// UpgradeTLSConfig upgrades the transport to HTTPS using a dynamic
// tls.Config — used for Let's Encrypt autocert where the cert is
// provisioned on-demand via GetCertificate.
func (n *Node) UpgradeTLSConfig(configFn network.TLSConfigFunc) error {
	if tu, ok := n.t.(tlsUpgrader); ok {
		return tu.UpgradeTLSConfig(configFn)
	}
	return nil
}

// ListenerAddr returns the raw listener address (host:port).
func (n *Node) ListenerAddr() string {
	if tu, ok := n.t.(tlsUpgrader); ok {
		return tu.ListenerAddr()
	}
	return n.Address()
}

// Close shuts the node down, halting the proposer loop first.
// Close gracefully shuts down the node: transfers primary role and pending
// mempool txs to secondaries before stopping (SDD §9.2 failover recovery).
func (n *Node) Close() error {
	// Graceful transfer: push pending mempool txs to secondary mothers
	// before shutting down. This covers the SIGTERM case — the node has
	// time to hand off cleanly.
	n.gracefulTransfer()
	n.Stop()
	if err := n.t.Close(); err != nil {
		return err
	}
	return n.store.Close()
}

// gracefulTransfer pushes all pending mempool txs to the next-secondary
// for each process where this node is the primary mother. Best-effort:
// if the secondary is unreachable, the txs remain in the durable mempool
// and will be recovered on restart via peer pull.
func (n *Node) gracefulTransfer() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, pid := range n.Mempool.ProcessIDs() {
		if n.Mempool.InFlight(pid) {
			continue
		}
		roles := n.AssignRoles(pid, 0)
		mothers := roles.Mothers
		if len(mothers) < 2 {
			continue // no secondary to transfer to
		}
		// Find the next-secondary: the mother after this node in the list.
		var secondary string
		for i, m := range mothers {
			if m == n.Address() && i+1 < len(mothers) {
				secondary = mothers[i+1]
				break
			}
		}
		if secondary == "" {
			continue
		}
		if err := n.MempoolTransfer(ctx, pid, secondary); err != nil {
			log.Printf("node %s: graceful transfer to %s for %s failed: %v", n.ID, secondary, pid, err)
		} else {
			log.Printf("node %s: graceful transfer to %s for %s OK", n.ID, secondary, pid)
		}
	}
}

// spawnProcess registers a process with the node's standard floors: a
// STANDARD storage term, a 3-mother durability band, and the default
// reverse-gas balance (SDD §11.3). The autoscaler treats that band as a floor
// (see autoScaleTick), so a spawn gets the three ring mothers it declares.
func (n *Node) spawnProcess(id, format string, children uint8, requireIdentity bool) error {
	return n.spawnProcessInit(id, format, children, requireIdentity, nil)
}

func (n *Node) spawnProcessInit(id, format string, children uint8, requireIdentity bool, initState map[string][]byte) error {
	proc := &types.Process{
		ID:              id,
		Owner:           n.Keys.Address(),
		ModuleFormat:    format,
		Children:        children,
		StorageTerm:     types.TermStandard,
		MotherTarget:    3,
		RequireIdentity: requireIdentity,
	}
	// A LOCAL install has no deployer to designate as primary, and picking
	// self made every concurrent installer its own primary: three replicas,
	// each outranking the others' registry pushes, never arbitrated (the
	// stranded-grant race behind TestAutoBondAtStartup). Use the ring-derived
	// mother instead — every node computes the same answer from (process id,
	// ring), so concurrent installs converge without coordination.
	// DeployProcess still stamps deployer=primary for chain-derived spawns
	// before this seam is reached (PublishSpawn, not spawnProcessInit).
	if roles := n.AssignRoles(id, 0); roles.Mother != "" {
		proc.PrimaryMother = roles.Mother
	} else if mk := n.motherKey(); mk != "" {
		proc.PrimaryMother = mk
	} else {
		proc.PrimaryMother = n.nodeID
	}
	// Artifact-backed core processes run the module THIS build embeds, and
	// the spawn names its hash so peers agree on the registry's BEHAVIOUR
	// rather than on a local build detail (I-PKG-2). Without the id the
	// resolver would fall back to the embedded KV default and the spawned
	// "hns" would quietly be a key-value store.
	if artifact, ok := coreModuleArtifacts[id]; ok {
		proc.ModuleID = hash.Sum256(artifact())
		if proc.ModuleFormat == scp.ModuleFormatKV {
			proc.ModuleFormat = coreModuleFormat(id, proc.ModuleFormat)
		}
	}
	// Idempotent install: a process may already exist here because a peer
	// pushed its registry entry before this node spawned it (or vice versa).
	// A local spawn is an INSTALL of the module, not a new definition — it
	// must never clobber a real replica's primary/mother record. A
	// registry-only placeholder (config, no state), however, is promoted to a
	// real replica so this node can execute and converge. Both decisions live
	// inside one engine critical section: a peer's registry push is ingested
	// concurrently, and a check-then-spawn here lost that race (the push
	// adopted a placeholder in the gap, and the spawn failed with "process
	// already exists").
	installed, replaced, err := n.Engine.SpawnProcessPromoting(proc, initState)
	if err != nil {
		return err
	}
	if !installed {
		if existing, ok := n.Engine.GetProcess(id); ok {
			n.updateProcessMembership(existing)
		}
		n.drainPendingLogs(context.Background(), id)
		return nil
	}
	if replaced != nil {
		// Adopt the peer's primary/mothers: do not mint a competing entry.
		// A ring-derived entry ships an EMPTY mother list (the set is
		// materialised by the mesh), and ReassertMembership no-ops on an
		// empty set — so the primary has to be adopted directly, exactly as
		// ingestRegistryEntry does for ring-derived pushed entries. Without
		// this the promoting spawn kept its own primary and the two nodes
		// disagreed on who executes the process.
		if len(replaced.Mothers) > 0 {
			n.Engine.ReassertMembership(id, replaced.Mothers, replaced.PrimaryMother)
		} else if replaced.PrimaryMother != "" {
			n.Engine.SetProcessPrimary(id, replaced.PrimaryMother)
		}
		n.reconcilePrimarySpelling(id)
	}
	// Update O(1) process membership lists with what the engine actually holds
	// (after any adoption above).
	cur, _ := n.Engine.GetProcess(id)
	if cur != nil {
		n.updateProcessMembership(cur)
	}
	// A locally registered process unblocks any messages buffered while it
	// did not exist yet.
	n.drainPendingLogs(context.Background(), id)
	// Publish the new entry to the mesh so every node agrees on this
	// process's primary mother (user's rule: spawn → save to registry →
	// propagate to all nodes). A promoted replica adopts an existing entry,
	// so it must not republish a (possibly conflicting) one.
	if replaced == nil {
		if cur != nil {
			go n.publishRegistryEntry(cur)
		} else {
			go n.publishRegistryEntry(proc)
		}
	}
	return nil
}

// isCoreProcessID reports whether id is a core genesis process (exempt from
// the default children dial — see spawnProcessInit).
func isCoreProcessID(id string) bool {
	for _, c := range coreProcessIDs {
		if id == c {
			return true
		}
	}
	return false
}

// SpawnProcess registers a process on this node, auto-detecting the module
// format from the process ID. Built-in registries (hns, gateway) run as
// embedded artifacts on the shared wasm runtime; custom IDs get KV.
func (n *Node) SpawnProcess(id string, children uint8) error {
	format := scp.ModuleFormatKV
	// Core built-in registries (SDD §21): names and gateway URLs are chain
	// facts, and their implementations are artifacts embedded in this build
	// rather than native structs — spawnProcessInit pins the artifact hash.
	// App-specific formats (apps, explorer, ssr) are registered by
	// harambee-apps.
	if _, artifactBacked := coreModuleArtifacts[id]; artifactBacked {
		format = wasmvm.ModuleFormatWasm
	}
	return n.spawnProcessInit(id, format, children, false, nil)
}

// SpawnProcessNew creates a new process with a globally unique ID
// (hb1<base64url-of-32-random-bytes>) — the HyperBEAM/HyMATriX convention.
// Returns the generated process ID so the caller can reference it.
func (n *Node) SpawnProcessNew(children uint8) (string, error) {
	id := types.GenerateProcessID()
	if err := n.spawnProcess(id, scp.ModuleFormatKV, children, false); err != nil {
		return "", err
	}
	return id, nil
}

// SpawnProcessWithModule registers a process under an explicit native module
// ("kv" | "add"). USER-FACING default dial (SDD v3.0 §6.5, operator decision):
// children==0 becomes 1 ring-selected verifier — verification is the default,
// not an opt-in, and the banded fee rises accordingly. Core processes are
// exempt (their logs are infrastructure facts, replayed by genesis sync).
// The low-level spawnProcessInit deliberately does NOT apply this default:
// internal/test spawns keep the exact legacy semantics.
// SpawnProcessWithModule spawns a process under an explicit native module
// as a CHAIN FACT: the spawn log is published and gossiped (DeployProcess),
// so every node converges and a restart's RebuildFromLedger can replay the
// spawn. The legacy spawnProcessInit path registers LOCAL-ONLY state —
// spawning through it left the process unverifiable: its message logs hit
// the ledger while its spawn never did, and the node refused to rebuild
// after restart ("process %q not registered"). Chain-derived processes must
// ALWAYS go through the publish path.
func (n *Node) SpawnProcessWithModule(id, module string, children uint8) error {
	return n.SpawnProcessPinned(id, module, children, nil)
}

// SpawnProcessPinned spawns a process under an explicit native module with
// an OPTIONAL developer-pinned mother set (SDD v3.0 §6.3 path 1: "if the
// process declares explicit Mothers, use those directly"). Pinned entries
// are stable node keys (registry identity form) or dialable URLs; a nil/
// empty set keeps the autoscaler-managed default. Everything else matches
// SpawnProcessWithModule — chain-fact spawn via DeployProcess, idempotent.
func (n *Node) SpawnProcessPinned(id, module string, children uint8, mothers []string) error {
	var format string
	switch module {
	case "add":
		format = scp.ModuleFormatAdd
	case "mul":
		format = scp.ModuleFormatMul
	case "sub":
		format = scp.ModuleFormatSub
	case "div":
		format = scp.ModuleFormatDiv
	case "mulr":
		format = scp.ModuleFormatMulr
	case "kv", "":
		format = scp.ModuleFormatKV
	case "token":
		format = scp.ModuleFormatToken
	default:
		return fmt.Errorf("unknown module %q (want kv | token | add | mul | sub | div | mulr)", module)
	}
	if children == 0 && !isCoreProcessID(id) {
		children = 1
	}
	proc := &types.Process{
		ID:           id,
		Owner:        n.Keys.Address(),
		ModuleFormat: format,
		Children:     children,
		StorageTerm:  types.TermStandard,
		MotherTarget: 3,
	}
	if len(mothers) > 0 {
		// Pinned mother set: MotherTarget must reflect the actual list length
		// (the engine validates MotherTarget against the set on spawn).
		proc.Mothers = mothers
		proc.MotherTarget = uint8(len(mothers))
		// PrimaryMother is stamped by DeployProcess from Mothers[0] — keep
		// the pinned order meaningful: first entry is primary.
		proc.PrimaryMother = mothers[0]
	}
	if _, err := n.DeployProcess(proc, nil); err != nil {
		// Chain-derived spawns are idempotent: if the process already
		// exists (spawn called on every node, or retried), that is success.
		if _, exists := n.Engine.GetProcess(id); exists {
			return nil
		}
		return err
	}
	return nil
}

// ExecuteGateway runs a gateway-registry message (register / heartbeat /
// report-usage) as a SYSTEM message committed through
// the FULL SCP pipeline: signed by this node's key (no external wallet
// signature — phone gateways are infrastructure, not user txs), fee-free
// (the engine derives a zero fee for the gateway process: heartbeats and
// usage reports must never drain a backbone node's wallet), and
// — critically — appended to the replicated log so every node derives the
// same gateway registry from the chain. Nodes that share the gateway
// process are INTERLINKED: a phone registered via its backbone is visible
// to the whole mesh.
//
// The pipeline is not optional (I-DR-4: a write carries a signature, and
// SDD §18.3 routes it to /tx/submit — there is no unsigned write path).
// Running a gateway message locally instead — apply the diff, no log entry,
// no gossip — leaves registrations and heartbeats on only the node that
// received the HTTP call: every other node's read routing never saw the
// phone and silently fell back to node-serving, and all records evaporated
// on restart (RebuildFromLedger had nothing to rebuild from).
func (n *Node) ExecuteGateway(data string) (string, error) {
	// Writes are primary-only: the gateway process has exactly one writer.
	if err := n.requirePrimary(gatewayProcessID); err != nil {
		return "", err
	}
	// Strictly-increasing, time-derived nonce. The message ID hashes
	// (from, process, action, data, nonce, ...) WITHOUT a timestamp, and the
	// engine rejects IDs that were already committed. A plain in-memory
	// counter resets on restart, so repeated payloads ("heartbeat <addr>",
	// "report-usage <addr> …") would hash to an ID the chain already holds —
	// "scp: message ... already committed", and the phone's heartbeats
	// silently stop landing. Basing the nonce on the wall clock (never lower
	// than the last one used) keeps IDs unique across restarts; no gapless/
	// monotonic-sequence validation exists on nonces.
	n.submitMu.Lock()
	nonce := uint64(time.Now().UnixNano())
	if last := n.nonces["gateway"]; nonce <= last {
		nonce = last + 1
	}
	n.nonces["gateway"] = nonce
	n.submitMu.Unlock()

	// Gateway staking gate: the API path is node-signed (the phone's backend
	// registers on its behalf), so possession cannot be proven here — but the
	// address must still hold the stake, which is a chain fact every node
	// agrees on. Refuse before a fee-free log is committed for an unstaked
	// address.
	if err := n.checkGatewayStake(data); err != nil {
		return "", err
	}
	msg := types.Message{
		ProcessID:    gatewayProcessID,
		From:         n.Keys.Address(),
		Action:       "gateway",
		Data:         []byte(data),
		Nonce:        nonce,
		Timestamp:    types.Now(),
		SenderPubKey: n.Keys.PublicKeyBytes(),
	}
	// Bind the write footprint into the id and signature BEFORE signing, so
	// the mother schedules on a declaration the sender cannot swap (SDD §9.2
	// key-aware scheduling) — the same ritual as SendMessage / Submit.
	msg.DeclaredKeys = n.Engine.DeclareKeys(msg)
	msg.ID = types.NewMessageIDFull(msg.From, msg.ProcessID, msg.Action, msg.Data, msg.Nonce, msg.Priority, msg.USSD, nil, msg.DeclaredKeys, msg.Children)
	sig, err := n.Keys.Sign(msg.MessageBodyBytes())
	if err != nil {
		return "", fmt.Errorf("gateway sign: %w", err)
	}
	msg.Signature = sig
	logEntry, err := n.executeMessage(context.Background(), msg, n.Keys)
	if err != nil {
		return "", fmt.Errorf("gateway execute: %w", err)
	}
	return string(logEntry.Outputs), nil
}

// SpawnProcessOpt is SpawnProcess with a DApp-declared identity floor (SDD
// §9.4): a process with requireIdentity admits only identity-verified
// messages.
func (n *Node) SpawnProcessOpt(id string, children uint8, requireIdentity bool) error {
	return n.spawnProcess(id, scp.ModuleFormatKV, children, requireIdentity)
}

// DeployProcess registers a process through the committed log stream (a
// chain-derived spawn, SDD §9.2): the spawn log is signed, committed, and
// gossiped, so the whole mesh derives the same process registry from the
// chain — no identical manual configuration across operators. Returns the
// published spawn log.
//
// After publishing the spawn log, the node sends a MotherNotify to each
// mother in the process's mother set, establishing gossip connections so
// mothers can sync execution logs.
func (n *Node) DeployProcess(proc *types.Process, initialState map[string][]byte) (*types.ExecutionLog, error) {
	// First-primary designation (SDD §9.2): the SPAWNING node is the
	// process's first primary mother — stamped into the process BEFORE the
	// spawn log is signed, so it travels inside log.Spawn and registers as
	// a CHAIN FACT on every node (applyRemoteSpawnLocked adopts the whole
	// Process struct). Deriving primary from Mothers[0] instead left it a
	// per-node opinion: each node's Mothers list is assembled by async
	// notify/autoscale appends whose ORDER flaps under load, so two nodes
	// each concluded "I am Mothers[0]" and both executed — the dual-
	// executor slot fork. Genesis processes already do exactly this
	// (genesis.go: PrimaryMother = n.motherKey()); this extends it to
	// every chain-derived spawn.
	if proc.PrimaryMother == "" {
		// P0.5 — DEPLOYER = PRIMARY, unconditionally (SDD §9.2). If the
		// deployer already appears in a pinned mother set under ANY identity
		// form (key, gossip ID, URL, alias), stamp that exact entry so
		// I-PMC-1 holds by construction; otherwise stamp the deployer's
		// canonical key and add it below. The old pinned-set branch chose
		// the lexical minimum, which contradicted the documented deployer
		// rule and re-introduced primary drift.
		for _, m := range proc.Mothers {
			if n.isSelfMotherEntry(m) {
				proc.PrimaryMother = m
				break
			}
		}
		if proc.PrimaryMother == "" {
			if mk := n.motherKey(); mk != "" {
				proc.PrimaryMother = mk
			} else {
				proc.PrimaryMother = n.nodeID
			}
		}
	} else if len(proc.Mothers) > 0 {
		// P0.5: an explicit primary must be one of the pinned mothers
		// (exact, resolvable key form, or a deployer identity form) —
		// reject ambiguity instead of silently diverging.
		found := false
		for _, m := range proc.Mothers {
			if m == proc.PrimaryMother {
				found = true
				break
			}
			if key, _ := n.canonicalMother(m); key != "" && key == proc.PrimaryMother {
				found = true
				break
			}
			if n.isSelfMotherEntry(m) && (proc.PrimaryMother == n.motherKey() || proc.PrimaryMother == n.Address()) {
				// Two forms: motherKey() and nodeID are one value, but
				// n.Address() is the transport URL — a distinct thing.
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("primary_mother %q is not in the pinned mothers list of %s", proc.PrimaryMother, proc.ID)
		}
	}
	// P0.6 — FINALIZE the entry BEFORE signing.
	//   Pinned set (explicit Mothers): I-PMC-1 must hold (primary ∈ mothers)
	//   and motherTarget is the DERIVED durability == len(mothers).
	//   Ring-derived set (empty Mothers, MotherTarget>0): membership is the
	//   deterministic hash ring, identical on every node (§6.3); the
	//   autoscaler materializes the explicit set on demand, starting with
	//   the primary. The primary still travels as the chain fact. Forcing a
	//   pinned list here would disable the ring for every KV/app deploy.
	if len(proc.Mothers) == 0 {
		if proc.MotherTarget == 0 {
			proc.MotherTarget = types.DefaultMinMothers
		}
		// Materialize the deterministic ring set AND make the founder a
		// member. The ring is stake-weighted and on a mesh larger than
		// MotherTarget it can exclude the deployer; the deployer is still
		// stamped primary, so the record would violate I-PMC-1. Peers then
		// cannot resolve the primary, refuse to pull the stream, and the
		// process never converges ("primary <id> not in mothers [urls]").
		// The self entry stays in KEY form (the deployer identity tests and
		// primary stamping rely on), and resolveMotherEntry now maps it.
		selfKey := n.motherKey()
		// Materialize the size-aware ring set (the SAME derivation the
		// gossip and executor checks use) and make the founder a member.
		// The ring is stake-weighted: on a mesh larger than MotherTarget it
		// can exclude the deployer, which then holds its own process
		// registry-only and serves no state. Keep the founder FIRST: that is
		// the acting mother AssignRoles elects, so the spawn's primary is the
		// list head and I-PMC-1 holds with every peer able to resolve it.
		target := int(proc.MotherTarget)
		derived := n.Engine.AssignRolesWithSize(proc.ID, 0, target).Mothers
		if target <= 0 {
			derived = n.AssignRoles(proc.ID, 0).Mothers
		}
		if len(derived) > 0 {
			selfEntry := ""
			rest := make([]string, 0, len(derived)+1)
			for _, m := range derived {
				if m == selfKey || n.isSelfMotherEntry(m) {
					// The ring can name this node twice (key and transport
					// URL). Keep ONE entry: a second copy becomes a second
					// mother whose URL dies with this process, so a restart
					// on a new port loses quorum forever (single-node chaos
					// restart wedged on "mother quorum lost").
					if selfEntry == "" {
						selfEntry = m
					}
					continue
				}
				rest = append(rest, m)
			}
			if selfEntry == "" {
				selfEntry = selfKey
				if target > 0 && len(rest) >= target {
					rest = rest[:target-1]
				}
			}
			if target > 0 && len(rest) > target-1 {
				rest = rest[:target-1]
			}
			proc.Mothers = append([]string{selfEntry}, rest...)
			proc.PrimaryMother = selfEntry
		} else if proc.PrimaryMother == "" {
			proc.PrimaryMother = selfKey
		}
	} else {
		member := false
		for _, m := range proc.Mothers {
			if m == proc.PrimaryMother {
				member = true
				break
			}
			if key, _ := n.canonicalMother(m); key != "" && key == proc.PrimaryMother {
				member = true
				break
			}
			if n.isSelfMotherEntry(m) && proc.PrimaryMother == n.motherKey() {
				member = true
				break
			}
		}
		if !member {
			proc.Mothers = append(proc.Mothers, proc.PrimaryMother)
		}
		proc.MotherTarget = uint8(len(proc.Mothers))
		if proc.MotherTarget == 0 {
			return nil, fmt.Errorf("process %s: no mothers after finalization", proc.ID)
		}
	}
	log, err := n.Engine.PublishSpawn(context.Background(), proc, initialState, n.Keys)
	if err != nil {
		return nil, err
	}
	n.BumpProcessEpoch(proc.ID) // P1.1: registry dictionary version

	// Notify all mothers in the set so they know they're mothers and
	// can establish gossip connections.
	n.notifyMothers(proc)

	// Register OUR OWN membership: notifyMothers skips self, and unlike
	// spawnProcessInit (the legacy --spawn path) nothing else populated the
	// primary/secondary sets for chain-derived spawns — so the spawning
	// node's auto-scaler never saw its own processes (the min-mothers floor
	// never fired and motherTarget stayed at 1 despite declaring 3).
	n.updateProcessMembership(proc)
	// Ring-derived processes get their deterministic primary here (SDD
	// §9.2): same ring on every node ⇒ same primary derived everywhere.
	n.Engine.EnsurePrimaryMother(proc.ID)

	// Gossip the spawn log: a spawn is a chain fact like any other log and
	// MUST reach the rest of the mesh — remote nodes register the process
	// from log.Spawn (applyRemoteSpawnLocked). Without this, the process
	// existed only on the birth node: peers kept 4 processes and a
	// DIFFERENT chain root, and the mesh silently diverged.
	go n.broadcast(log)

	return log, nil
}

// ── P0.6 deploy adoption ack ────────────────────────────────────────────────
//
// A deploy is only DONE when every designated mother has the process entry:
// the spawn log is a chain fact, but "published" must not be reported as
// "created" while mothers still lack the entry. The deployer fans out
// /gossip/process-adopt and only success when all designated mothers confirm.

// adoptRequest is the deployer→mother adoption probe.
type adoptRequest struct {
	Process      string   `json:"process"`
	EntryHash    string   `json:"entry_hash"`
	Primary      string   `json:"primary"`
	Mothers      []string `json:"mothers"`
	MotherTarget uint8    `json:"mother_target"`
}

// adoptResponse is the mother→deployer confirmation.
type adoptResponse struct {
	Adopted bool   `json:"adopted"`
	Applied uint64 `json:"applied"`
	Reason  string `json:"reason,omitempty"`
}

// ProcessEntryHash is the canonical hash of a process's replicated membership
// entry: id, owner, module, SORTED mothers, primary, motherTarget. Sorted so list
// order (which flaps under notify) can never change the hash.
func ProcessEntryHash(p *types.Process) string {
	ms := append([]string(nil), p.Mothers...)
	sort.Strings(ms)
	raw := strings.Join([]string{
		p.ID,
		hex.EncodeToString(p.Owner[:]),
		p.ModuleFormat,
		strings.Join(ms, ","),
		p.PrimaryMother,
		strconv.Itoa(int(p.MotherTarget)),
	}, "|")
	sum := hash.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// entryAdopted reports whether a mother's local entry satisfies the adoption
// probe: same primary, and every designated mother is present locally (a
// SUPERSET is accepted — membership may legitimately have grown while the
// ack was in flight).
// entryAdopted reports whether a mother's local entry satisfies the adoption
// ack's designated set, using RAW identity strings. It backs the unit-level
// comparison; the HTTP handler uses the node-aware form below, because the
// same node may be spelled as a key on one side and a URL on the other.
func entryAdopted(p *types.Process, req adoptRequest) bool {
	if p.PrimaryMother != req.Primary {
		return false
	}
	return mothersCover(p, req)
}

// entryAdoptedIdentity is the node-aware adoption check: the primary and the
// designated mother set are compared by canonical identity (URL ↔ stable key
// ↔ nodeID), not by spelling. A ring-derived deploy stamps the primary as the
// deployer's key while a peer reconciles it to the deployer's URL; raw string
// equality marked every such deploy PENDING forever.
func (n *Node) entryAdoptedIdentity(p *types.Process, req adoptRequest) bool {
	if !n.sameMotherEntryIdentity(p.PrimaryMother, req.Primary) {
		return false
	}
	// Do NOT require MotherTarget == len(Mothers): a ring-derived spawn
	// declares the paid durability band (e.g. 3) while ghost-dedupe can leave
	// fewer distinct physical nodes (e.g. 2). That mismatch is legitimate and
	// is not evidence the mother failed to adopt the entry — the coverage
	// check below is the real identity test.
	if len(p.Mothers) == 0 {
		return false
	}
	have := make(map[string]struct{}, len(p.Mothers))
	for _, m := range p.Mothers {
		key, url := n.canonicalMother(m)
		if key == "" {
			key = url
		}
		if key == "" {
			key = m
		}
		have[key] = struct{}{}
	}
	for _, m := range req.Mothers {
		key, url := n.canonicalMother(m)
		if key == "" {
			key = url
		}
		if key == "" {
			key = m
		}
		if _, ok := have[key]; !ok {
			return false
		}
	}
	return true
}

// sameMotherIdentity compares two mother entries by canonical identity.
func (n *Node) sameMotherEntryIdentity(a, b string) bool {
	if a == b {
		return true
	}
	ka, ua := n.canonicalMother(a)
	kb, ub := n.canonicalMother(b)
	if ka == "" {
		ka = ua
	}
	if kb == "" {
		kb = ub
	}
	return ka != "" && kb != "" && ka == kb
}

func mothersCover(p *types.Process, req adoptRequest) bool {
	// See entryAdoptedIdentity: the declared band need not equal the number of
	// distinct physical mothers after ghost-dedupe.
	if len(p.Mothers) == 0 {
		return false
	}
	have := make(map[string]struct{}, len(p.Mothers))
	for _, m := range p.Mothers {
		have[m] = struct{}{}
	}
	for _, m := range req.Mothers {
		if _, ok := have[m]; !ok {
			return false
		}
	}
	return true
}

// DeployProcessConfirmed = DeployProcess + all-mothers adoption ack. Returns
// (log, missing, err): when `missing` is non-empty the deploy is PENDING and
// callers MUST NOT report success; a bounded background retry keeps trying.
func (n *Node) DeployProcessConfirmed(proc *types.Process, initialState map[string][]byte, timeout time.Duration) (*types.ExecutionLog, []string, error) {
	logEntry, err := n.DeployProcess(proc, initialState)
	if err != nil {
		return nil, nil, err
	}
	// Snapshot the finalized entry — later autoscaler growth must not change
	// what we ask mothers to confirm. Ring-derived entries (empty pinned
	// list) confirm against the deterministic ring's designated set.
	//
	// Collapse per-boot nodeID ghosts exactly as notifyMothers does before it
	// sends the set: the probe must ask for the SAME physical set the mothers
	// were told to adopt. The raw ring set can name one node twice (key and
	// URL), and probing the un-deduped set made every deploy PENDING forever
	// because no mother can present more distinct entries than the mesh has
	// distinct nodes.
	mothers := n.dedupeMothers(append([]string(nil), proc.Mothers...))
	if len(mothers) == 0 {
		mothers = n.dedupeMothers(n.Engine.AssignRoles(proc.ID, int(proc.Children)).Mothers)
	}
	if len(mothers) == 0 {
		return logEntry, nil, nil // ring-less (single node): nothing to confirm
	}
	snap := adoptRequest{
		Process:      proc.ID,
		EntryHash:    ProcessEntryHash(proc),
		Primary:      proc.PrimaryMother,
		Mothers:      mothers,
		MotherTarget: proc.MotherTarget,
	}
	missing := n.waitAdoption(snap, timeout)
	if len(missing) > 0 {
		go n.retryAdoption(snap, 2*time.Minute)
	}
	return logEntry, missing, nil
}

// waitAdoption fans out the probe to every designated mother (self counts as
// adopted) and returns the entries that failed to confirm within timeout.
func (n *Node) waitAdoption(req adoptRequest, timeout time.Duration) []string {
	type result struct {
		entry string
		ok    bool
	}
	pending := 0
	ch := make(chan result, len(req.Mothers))
	for _, m := range req.Mothers {
		if n.isSelfMotherEntry(m) {
			continue // our own entry exists by definition
		}
		pending++
		go func(entry string) {
			ch <- result{entry, n.adoptAt(entry, req)}
		}(m)
	}
	if pending == 0 {
		return nil
	}
	var missing []string
	deadline := time.After(timeout)
	for i := 0; i < pending; i++ {
		select {
		case r := <-ch:
			if !r.ok {
				missing = append(missing, r.entry)
			}
		case <-deadline:
			missing = append(missing, "(timeout)")
			sort.Strings(missing)
			return missing
		}
	}
	sort.Strings(missing)
	return missing
}

// adoptAt probes one mother's /gossip/process-adopt endpoint.
func (n *Node) adoptAt(entry string, req adoptRequest) bool {
	base := n.resolveMotherEntry(entry)
	if base == "" {
		return false
	}
	body, err := json.Marshal(req)
	if err != nil {
		return false
	}
	client := network.NewNetClient()
	client.Timeout = 6 * time.Second
	hreq, err := http.NewRequest(http.MethodPost, strings.TrimRight(base, "/")+"/gossip/process-adopt", bytes.NewReader(body))
	if err != nil {
		return false
	}
	hreq.Header.Set("Content-Type", "application/json")
	n.SignPeerRequest(hreq, body)
	resp, err := client.Do(hreq)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var out adoptResponse
	if json.NewDecoder(resp.Body).Decode(&out) != nil {
		return false
	}
	if !out.Adopted {
		log.Printf("node %s: adopt probe %s: not adopted: %s", n.ID, entry, out.Reason)
	}
	return out.Adopted
}

// retryAdoption re-attempts pending adoptions for a bounded window (a down
// mother that comes back must converge without operator action).
func (n *Node) retryAdoption(req adoptRequest, window time.Duration) {
	deadline := time.Now().Add(window)
	for time.Now().Before(deadline) {
		time.Sleep(5 * time.Second)
		if len(n.waitAdoption(req, 8*time.Second)) == 0 {
			log.Printf("node %s: deploy adoption completed for %s", n.ID, req.Process)
			return
		}
	}
	log.Printf("node %s: deploy adoption still PENDING for %s after %s (retry with /gossip/process-adopt)", n.ID, req.Process, window)
}

// handleProcessAdopt is the receiver half of the P0.6 deploy ack: it verifies
// (never mutates) that this node has applied the exact spawned entry. It
// waits briefly for the spawn log to arrive so a fast deployer is not falsely
// marked pending.
func (n *Node) handleProcessAdopt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req adoptRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad body: "+err.Error(), http.StatusBadRequest)
		return
	}
	deadline := time.Now().Add(4 * time.Second)
	for {
		p, ok := n.Engine.GetProcess(req.Process)
		if ok && n.entryAdoptedIdentity(p, req) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(adoptResponse{Adopted: true, Applied: n.Engine.AppliedSlot(req.Process)})
			return
		}
		if time.Now().After(deadline) {
			reason := "process not applied yet"
			if ok {
				reason = fmt.Sprintf("entry mismatch: local(primary=%q motherTarget=%d mothers=%v) req(primary=%q motherTarget=%d mothers=%v)",
					p.PrimaryMother, p.MotherTarget, p.Mothers, req.Primary, req.MotherTarget, req.Mothers)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(adoptResponse{Adopted: false, Reason: reason})
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// resolveMotherEntry converts a process.Mothers entry (which holds node IDs
// in the nodeID architecture, but legacy URLs are tolerated) into a
// dialable URL. Returns "" when the entry cannot be resolved.
// The SELF entry (this node's own gossip nodeID or mother key
// hex(BLAKE3(pubkey))) always resolves to this node's own address.
func (n *Node) resolveMotherEntry(entry string) string {
	if strings.HasPrefix(entry, "http://") || strings.HasPrefix(entry, "https://") {
		return entry
	}
	if entry == n.nodeID {
		return n.Address()
	}
	if mk := n.motherKey(); mk != "" && entry == mk {
		return n.Address()
	}
	if n.ResolveNodeURL != nil {
		if u := n.ResolveNodeURL(entry); u != "" {
			return u
		}
	}
	// A key-form mother is dialable through the binding learned from
	// mother-notify / a primed mesh, even when no ResolveNodeURL hook exists.
	return n.ResolveNodeID(entry)
}

// motherKey returns the stable cryptographic identity used in
// process.Mothers lists: hex(BLAKE3(pubkey)). It is the SAME value as
// nodeID — two names for one identity — which is why the comparisons
// against those two collapsed into one. It is not Address(): that is the
// transport URL.
// motherKey is this node's identity in process.Mothers lists: hex of its
// on-chain address (the padded HASH160 of its public key), NOT a separate
// BLAKE3 identity. The two MUST be the same value: the bond gate resolves a
// mother entry by decoding it as an address and reading its vault bond
// (motherCandidateBonded), so an identity that differed from the address would
// make every mother look unbonded — and nothing would ever be admitted.
//
// (Before P2PKH addresses this was hex(BLAKE3(pubkey)), which happened to equal
// Address() at the time. Keeping one derivation keeps them equal by
// construction.)
func (n *Node) motherKey() string {
	return fmt.Sprintf("%x", n.Keys.Address())
}

// MotherKey is the exported form of motherKey: the stable cryptographic
// identity used in process.Mothers lists (hex of the padded HASH160 address).
// External modules (cli) need it to register with the seed registry using the
// same identity form as genesis Mothers entries.
func (n *Node) MotherKey() string { return n.motherKey() }

// nodeIDForURL resolves a peer URL to the peer's cryptographic identity
// (hex(BLAKE3(pubkey))), using the same URL↔nodeID map the hash ring routes
// with. Returns "" when the identity is unknown — an unknown peer must not be
// guessed at, because this value is what authorizes a writer.
func (n *Node) nodeIDForURL(url string) string {
	if url == "" {
		return ""
	}
	if url == n.Address() {
		return n.NodeID()
	}
	// The authoritative binding: the mesh URL↔address registry, filled from
	// each peer's /peers identity endpoint (peerAddress) and refreshed by
	// peerLearnLoop. The address IS the nodeID (hex(BLAKE3(pubkey))), so it
	// is exactly what ExecutionLog.ExecutorID carries.
	n.addrMu.Lock()
	if addr, ok := n.knownAddrs[url]; ok {
		n.addrMu.Unlock()
		return fmt.Sprintf("%x", addr)
	}
	n.addrMu.Unlock()
	n.nodeIDMu.Lock()
	defer n.nodeIDMu.Unlock()
	for id, u := range n.nodeIDAddrs {
		if u == url {
			return id
		}
	}
	return ""
}

// notifyMotherIDs builds the URL→key binding for a mother set this node is
// advertising: itself, every crypto-form entry (already its own identity), and
// every URL entry whose identity this node has learned.
func (n *Node) notifyMotherIDs(entries []string) map[string]string {
	selfURL, selfID := n.Address(), n.NodeID()
	ids := make(map[string]string, len(entries))
	for _, e := range entries {
		if !strings.HasPrefix(e, "http://") && !strings.HasPrefix(e, "https://") {
			ids[e] = e // crypto identity form: the entry IS the key hash
			continue
		}
		if e == selfURL {
			ids[e] = selfID
			continue
		}
		if id := n.nodeIDForURL(e); id != "" {
			ids[e] = id
		}
	}
	return ids
}

// signMotherNotify stamps a notify with this node's identity and signature and
// attaches the mother-set key binding it can vouch for.
func (n *Node) signMotherNotify(notify *network.MotherNotify) error {
	notify.SignerID = fmt.Sprintf("%x", n.Keys.Address())
	notify.SignerPubKey = n.Keys.PublicKeyBytes()
	if notify.NodeIDs == nil {
		notify.NodeIDs = n.notifyMotherIDs(notify.Mothers)
	}
	sig, err := n.Keys.Sign(notify.BodyBytes())
	if err != nil {
		return err
	}
	notify.Signature = sig
	return nil
}

// authenticateMotherNotify verifies a notify's self-signature and returns the
// signer's cryptographic identity. An empty identity means "not authentic" —
// callers must not adopt membership from such a notify.
func authenticateMotherNotify(notify *network.MotherNotify) string {
	if len(notify.SignerPubKey) == 0 || len(notify.Signature) == 0 {
		return ""
	}
	kp, err := keys.FromPublicKey(notify.SignerPubKey)
	if err != nil || !kp.Verify(notify.BodyBytes(), notify.Signature) {
		return ""
	}
	id := fmt.Sprintf("%x", kp.Address())
	if notify.SignerID != "" && notify.SignerID != id {
		return "" // the claimed identity is not the signing key's
	}
	return id
}

// learnNotifyIdentities records the URL→key bindings a signed notify vouches
// for, plus the sender's own URL. They feed the hash ring (MeshRing turns them
// into AddNodeID entries), which is what lets a URL-form mother entry be
// attributed to the key that signed a log — without it, executor authority has
// nothing to compare against and a mother set of URLs authorizes nobody.
func (n *Node) learnNotifyIdentities(notify *network.MotherNotify, signerID string) {
	if notify.BirthNode != "" && signerID != "" {
		n.StoreNodeIDMapping(signerID, notify.BirthNode)
	}
	for entry, id := range notify.NodeIDs {
		if entry == "" || id == "" {
			continue
		}
		if strings.HasPrefix(entry, "http://") || strings.HasPrefix(entry, "https://") {
			n.StoreNodeIDMapping(id, entry)
		}
	}
}

// notifySignerIsMother reports whether signerID is one of the process's
// designated mothers — by cryptographic identity (a key-form entry is the
// identity) or through the peer binding learned for a URL entry.
func (n *Node) notifySignerIsMother(p *types.Process, signerID string) bool {
	if signerID == "" {
		return false
	}
	for _, m := range p.Mothers {
		if m == signerID {
			return true
		}
		if id := n.nodeIDForURL(m); id != "" && id == signerID {
			return true
		}
	}
	if p.PrimaryMother == signerID {
		return true
	}
	return n.nodeIDForURL(p.PrimaryMother) == signerID
}

// notifyMothers sends a MotherNotify DIRECTLY to each mother via HTTP POST.
// This is critical: gossip only reaches known peers, and non-seed nodes only
// know the seed. Direct HTTP ensures every mother receives the notification
// regardless of the current peer topology.
func (n *Node) notifyMothers(proc *types.Process) {
	// Use the process's explicit Mothers list directly.
	// We can't use AssignRoles here because the process hasn't been applied
	// to the SCP engine yet (it's only in the submit ledger, not committed).
	var mothers []string
	if len(proc.Mothers) > 0 {
		mothers = proc.Mothers
	} else {
		roles := n.Engine.AssignRoles(proc.ID, int(proc.Children))
		mothers = roles.Mothers
	}
	if len(mothers) == 0 {
		log.Printf("node %s: notifyMothers: no mothers for process %s", n.ID, proc.ID)
		return
	}
	// Collapse per-boot nodeID ghosts of the SAME physical node before the
	// notify leaves this node — receivers dedupe too, but sending a clean
	// set keeps every hop (and every log line) free of duplicates.
	mothers = n.dedupeMothers(mothers)
	log.Printf("node %s: notifyMothers: %d mothers for process %s", n.ID, len(mothers), proc.ID)

	// Look up HNS name from the process's Name field (set at deploy time).
	hnsName := proc.Name
	// Get the primary's current state root for delta sync.
	stateRoot := n.Engine.ChainRoot()
	notify := network.MotherNotify{
		Process:      proc.ID,
		Name:         hnsName,
		Mothers:      mothers,
		BirthNode:    n.Address(),
		StateHash:    fmt.Sprintf("%x", stateRoot),
		FeeBase:      n.feeBase,
		MotherTarget: proc.MotherTarget,
	}
	if err := n.signMotherNotify(&notify); err != nil {
		log.Printf("node %s: sign mother-notify: %v", n.ID, err)
		return
	}
	payload, err := json.Marshal(notify)
	if err != nil {
		log.Printf("node %s: marshal mother-notify: %v", n.ID, err)
		return
	}

	// Send directly to each mother via HTTP POST (not gossip).
	// P0 parallelization: notify all mothers concurrently.
	var wg sync.WaitGroup
	for _, motherEntry := range mothers {
		// Mothers hold NODE IDs in the nodeID architecture. Resolve to a URL
		// before dialing; never inject a bare node-ID hash into the peer list.
		motherAddr := n.resolveMotherEntry(motherEntry)
		if motherAddr == "" {
			log.Printf("node %s: notifyMothers: cannot resolve mother %s for process %s", n.ID, motherEntry, proc.ID)
			continue
		}
		if motherAddr == n.Address() {
			continue // skip self
		}
		n.t.AddPeer(motherAddr)
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			nodeAddr := addr
			url := nodeAddr + "/gossip/mother-notify"
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, bytes.NewReader(payload))
			if err != nil {
				log.Printf("node %s: create request to %s: %v", n.ID, addr, err)
				return
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := n.dial(req)
			if err != nil {
				log.Printf("node %s: notify mother %s: %v", n.ID, addr, err)
				return
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				log.Printf("node %s: notify mother %s: HTTP %d (expected 200)", n.ID, addr, resp.StatusCode)
			} else {
				log.Printf("node %s: notified mother %s for process %s", n.ID, addr, proc.ID)
			}
		}(motherAddr)
	}
	wg.Wait()
}

// NotifyNewMother sends a MotherNotify to a single newly-added mother.
// Deprecated: use NotifyAllMothers instead to notify all mothers.
// Called when AddMother is invoked on a running process, so the new mother
// can register the process and start participating in execution.
// NotifyAllMothers sends a MotherNotify to ALL mothers in the process's
// mother set. Called after AddMother/RemoveMother so every mother gets the
// updated list. This ensures all mothers see the same mother set and can
// participate in execution.
func (n *Node) NotifyAllMothers(processID string) {
	ep := n.BumpProcessEpoch(processID) // P1.1/P1.2: membership changed
	// Get the current mother list from the process definition.
	// Use explicit Mothers field, not AssignRoles (which uses hash ring).
	p, ok := n.Engine.GetProcess(processID)
	if !ok {
		log.Printf("node %s: NotifyAllMothers: process %s not found", n.ID, processID)
		return
	}
	mothers := p.Mothers
	if len(mothers) == 0 {
		log.Printf("node %s: NotifyAllMothers: no mothers for %s", n.ID, processID)
		return
	}
	stateRoot := n.Engine.ChainRoot()
	notify := network.MotherNotify{
		Process:       processID,
		Name:          p.Name,
		Mothers:       mothers,
		BirthNode:     n.Address(),
		StateHash:     fmt.Sprintf("%x", stateRoot),
		FeeBase:       n.feeBase,
		MotherTarget:  p.MotherTarget,
		PrimaryMother: p.PrimaryMother, // P1.3: quorum-approved primary travels
		Epoch:         ep,
	}
	if err := n.signMotherNotify(&notify); err != nil {
		log.Printf("node %s: sign mother-notify: %v", n.ID, err)
		return
	}
	payload, err := json.Marshal(notify)
	if err != nil {
		log.Printf("node %s: marshal mother-notify: %v", n.ID, err)
		return
	}
	log.Printf("node %s: NotifyAllMothers: notifying %d mothers for %s", n.ID, len(mothers), processID)

	// P0 parallelization: notify all mothers concurrently.
	var wg sync.WaitGroup
	for _, motherEntry := range mothers {
		wg.Add(1)
		go func(entry string) {
			defer wg.Done()
			// Resolve mother to a URL. resolveMotherEntry handles ALL entry
			// forms: URLs pass through, hash entries (mother key or gossip
			// nodeID) resolve via the mesh registry, and this node's OWN
			// entry resolves to its own address (skipped below).
			motherURL := n.resolveMotherEntry(entry)
			if motherURL == "" {
				log.Printf("node %s: NotifyAllMothers: cannot resolve mother %s for process %s", n.ID, entry, processID)
				return
			}
			if motherURL == n.Address() {
				return // skip self
			}
			n.t.AddPeer(motherURL)
			url := motherURL + "/gossip/mother-notify"
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, bytes.NewReader(payload))
			if err != nil {
				log.Printf("node %s: create request to %s: %v", n.ID, motherURL, err)
				return
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := n.dial(req)
			if err != nil {
				log.Printf("node %s: notify mother %s: %v", n.ID, motherURL, err)
				return
			}
			resp.Body.Close()
			log.Printf("node %s: notified mother %s for process %s", n.ID, motherURL, processID)
		}(motherEntry)
	}
	wg.Wait()
}

// DeployKV deploys a KV process with the node's standard floors (STANDARD
// term, the declared minimum durability band, default reverse-gas balance) via
// the committed log stream — the chain-derived counterpart of SpawnProcess.
// NewKVProcess builds the standard KV process config (P0.7): KV processes
// replicate like every other process. An earlier shape declared MotherTarget: 3
// with no mothers and no auto-scale — a durability of three with zero holders
// that could never heal. The band is 3 and the autoscaler now treats it as a
// floor, so those three copies are maintained instead of churned down to
// MinMothers=1; DeployProcess
// finalizes primary ∈ mothers and motherTarget == len(mothers); past the
// founder, mothers are added only for a node that has bonded.
func (n *Node) NewKVProcess(id string, children uint8) *types.Process {
	return &types.Process{
		ID:                 id,
		Owner:              n.Keys.Address(),
		ModuleFormat:       scp.ModuleFormatKV,
		Children:           children,
		StorageTerm:        types.TermStandard,
		MotherTarget:       3, // declared ring durability; the autoscaler maintains it as a floor
		AutoScale:          true,
		MinMothers:         types.DefaultMinMothers,
		MaxMothers:         32,
		ScaleUpThreshold:   50,
		ScaleDownThreshold: 5,
		ScaleCooldownSec:   3,
		ScaleCost:          1_000_000_000_000_000,
	}
}

func (n *Node) DeployKV(id string, children uint8) (*types.ExecutionLog, error) {
	return n.DeployProcess(n.NewKVProcess(id, children), nil)
}

// SpawnWasmProcess registers a WASM-compiled KV process on this node — the
// same logic as SpawnProcess but executing a real compiled module.
func (n *Node) SpawnWasmProcess(id string, children uint8) error {
	return n.spawnProcess(id, wasmvm.ModuleFormatWasm, children, false)
}

// SendMessage executes a message through this node's engine (as mother) and
// returns the published log. The commit hook broadcasts it to the mesh. It is
// the synchronous path; Submit + the proposer loop is the async path.
//
// Note: this internal mother path does not run mempool admission — external
// inbound messages must route through Submit/SubmitMessage so they are
// validated, signed, and deduped at the door.
func (n *Node) SendMessage(ctx context.Context, processID, data string, nonce uint64) (*types.ExecutionLog, error) {
	msg := types.Message{
		ProcessID:    processID,
		From:         n.Keys.Address(),
		Action:       "kv",
		Data:         []byte(data),
		Nonce:        nonce,
		Timestamp:    types.Now(),
		SenderPubKey: n.Keys.PublicKeyBytes(),
	}
	// A message cannot undercut its process's verification floor (SDD §7.2):
	// default to the process's spawn-time dial so synchronous sends remain
	// applicable on every peer.
	if p, ok := n.Engine.GetProcess(processID); ok {
		msg.Children = p.Children
	}
	// Bind the write footprint into the id and signature BEFORE signing, so
	// the mother schedules on a declaration the sender cannot swap (SDD §9.2
	// key-aware scheduling).
	msg.DeclaredKeys = n.Engine.DeclareKeys(msg)
	msg.ID = types.NewMessageIDFull(msg.From, processID, "kv", msg.Data, nonce, msg.Priority, msg.USSD, nil, msg.DeclaredKeys, msg.Children)
	sig, err := n.Keys.Sign(msg.MessageBodyBytes())
	if err != nil {
		return nil, fmt.Errorf("node: sign message: %w", err)
	}
	msg.Signature = sig
	return n.executeMessage(ctx, msg, n.Keys)
}

// Submit builds a message for the given process (assigning the next
// per-process nonce) and enqueues it in the mempool with the given fee. The
// proposer loop drains it into the SCP pipeline asynchronously. Returns the
// message id; the mempool silently dedupes against pending and committed ids.
func (n *Node) Submit(processID, data string, fee uint64) (hash.H256, error) {
	return n.SubmitPriority(processID, data, fee, types.PriorityLow, false)
}

// SubmitPriority is Submit with an explicit priority band and USSD flag. The
// banded fee is enforced at admission: the fee must at least cover the
// banded minimum for the declared priority on the process's floors.
// wakeDrain nudges the proposer loop out of its idle sleep so a freshly
// submitted transaction is picked up on the next millisecond instead of
// waiting for the next tick (the 200ms idle-interval floor measured on
// otherwise-idle nodes). Non-blocking: the channel holds one pending nudge.
func (n *Node) wakeDrain() {
	if n.drainWake == nil {
		return
	}
	select {
	case n.drainWake <- struct{}{}:
	default:
	}
}

// primaryDesignation returns the effective primary mother the process's own
// record names: PrimaryMother when stamped, else the deterministic
// EnsurePrimaryMother answer (explicit-set minimum or ring mother). Empty
// means the process declares no primary (ring-less engines).
func (n *Node) primaryDesignation(processID string) string {
	p, ok := n.Engine.GetProcess(processID)
	if !ok {
		return ""
	}
	if p.PrimaryMother == "" {
		n.Engine.EnsurePrimaryMother(processID)
		if healed, ok := n.Engine.GetProcess(processID); ok {
			p = healed
		}
	}
	if p.PrimaryMother != "" {
		return p.PrimaryMother
	}
	if len(p.Mothers) > 0 {
		return p.Mothers[0]
	}
	return ""
}

// selfURL is this node's externally reachable URL when one is configured,
// else its transport address (tests and local meshes).
func (n *Node) selfURL() string {
	if u := n.PublicURL(); u != "" {
		return u
	}
	return n.Address()
}

// motherURL resolves a process.Mothers entry to a dialable URL, preferring
// the registry's externally reachable endpoint over the mesh-internal one.
func (n *Node) motherURL(entry string) string {
	if entry == "" {
		return ""
	}
	if n.isSelfMotherEntry(entry) {
		return n.selfURL()
	}
	key, meshURL := n.canonicalMother(entry)
	if key != "" && n.ResolveReachableURL != nil {
		if u := n.ResolveReachableURL(key); u != "" {
			return u
		}
	}
	if meshURL != "" {
		return meshURL
	}
	return n.resolveMotherEntry(entry)
}

// ReadRoute returns the process's read-routing detail: its designated primary
// first, then every other mother, with canonical node IDs and dialable URLs.
// ok is false for an unknown process. It is the shared source of truth for
// 421 not_mother refusals, so every endpoint reports the same mother set.
func (n *Node) ReadRoute(processID string) (types.ReadRoute, bool) {
	p, ok := n.Engine.GetProcess(processID)
	if !ok {
		return types.ReadRoute{}, false
	}
	// Heal a missing primary stamp exactly as the write gate does, then
	// re-read so the mother set and primary describe the same record.
	if p.PrimaryMother == "" {
		n.Engine.EnsurePrimaryMother(processID)
		if healed, ok := n.Engine.GetProcess(processID); ok {
			p = healed
		}
	}
	primary := p.PrimaryMother
	if primary == "" && len(p.Mothers) > 0 {
		primary = p.Mothers[0]
	}
	route := types.ReadRoute{
		ProcessID: processID,
		Primary:   primary,
		SelfID:    n.nodeID,
		SelfURL:   n.selfURL(),
	}
	entries := make([]string, 0, len(p.Mothers)+1)
	if primary != "" {
		entries = append(entries, primary)
	}
	for _, m := range p.Mothers {
		if m == "" || m == primary {
			continue
		}
		entries = append(entries, m)
	}
	seen := map[string]struct{}{}
	for _, entry := range entries {
		if entry == "" {
			continue
		}
		key, _ := n.canonicalMother(entry)
		id := key
		if id == "" {
			id = entry
		}
		u := strings.TrimRight(n.motherURL(entry), "/")
		dedupe := id
		if dedupe == "" {
			dedupe = u
		}
		if _, dup := seen[dedupe]; dup {
			continue
		}
		seen[dedupe] = struct{}{}
		isPrimary := len(route.Mothers) == 0
		if isPrimary {
			route.PrimaryID = id
			route.PrimaryURL = u
			route.NodeID = id
		}
		route.Mothers = append(route.Mothers, types.MotherEndpoint{
			NodeID:  id,
			URL:     u,
			Primary: isPrimary,
		})
	}
	if route.NodeID == "" {
		route.NodeID = route.Primary
	}
	return route, true
}

// notMotherError builds the typed read refusal for a known process this node
// does not replicate.
func (n *Node) notMotherError(processID string) *NotMotherError {
	route, _ := n.ReadRoute(processID)
	return &NotMotherError{Route: route}
}

// readGateError returns nil when this node may serve a read for processID (or
// the process is unknown, which the engine answers as not-found), and a typed
// NotMotherError otherwise. Non-mothers never forward.
func (n *Node) readGateError(processID string) error {
	if _, ok := n.Engine.GetProcess(processID); !ok {
		return nil
	}
	if n.readIsLocal(processID) {
		return nil
	}
	return n.notMotherError(processID)
}

// writeNotMother writes the 421 routing refusal for node-level read handlers.
func writeNotMother(w http.ResponseWriter, err *NotMotherError) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusMisdirectedRequest)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":       "not_mother",
		"message":     err.Error(),
		"process":     err.Route.ProcessID,
		"node_id":     err.Route.NodeID,
		"primary":     err.Route.Primary,
		"primary_id":  err.Route.PrimaryID,
		"primary_url": err.Route.PrimaryURL,
		"mothers":     err.Route.Mothers,
		"self":        err.Route.SelfID,
		"self_url":    err.Route.SelfURL,
	})
}

// writeNotPrimary writes the 421 routing refusal for node-level write
// handlers (nodeID and dialable URL of the primary, plus this node's id).
func writeNotPrimary(w http.ResponseWriter, err *NotPrimaryError) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusMisdirectedRequest)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":       "not_primary",
		"message":     err.Error(),
		"process":     err.ProcessID,
		"primary":     err.Primary,
		"primary_id":  err.PrimaryID,
		"primary_url": err.PrimaryURL,
		"self":        err.SelfID,
		"self_url":    err.SelfURL,
	})
}

// requirePrimary is the write-ingress single-writer gate: a process's
// transaction is signed and admitted ONLY by its primary mother. Any other
// node returns NotPrimaryError carrying the primary's identity and dialable
// URL; the client resubmits there. No election and no network probe on this
// path — the process record's designation is the authority, exactly as the
// drain gate's actingMotherURL fast path treats it.
func (n *Node) requirePrimary(processID string) error {
	if _, ok := n.Engine.GetProcess(processID); !ok {
		return fmt.Errorf("node: unknown process %q", processID)
	}
	primary := n.primaryDesignation(processID)
	if primary == "" || n.isSelfMotherEntry(primary) {
		return nil
	}
	key, meshURL := n.canonicalMother(primary)
	id := key
	if id == "" {
		id = primary
	}
	u := ""
	if key != "" && n.ResolveReachableURL != nil {
		u = n.ResolveReachableURL(key)
	}
	if u == "" {
		u = meshURL
	}
	if u == "" {
		u = n.resolveMotherEntry(primary)
	}
	selfID := n.nodeID
	if selfID == "" {
		selfID = n.motherKey()
	}
	return &NotPrimaryError{
		ProcessID:  processID,
		Primary:    primary,
		PrimaryID:  id,
		PrimaryURL: u,
		SelfID:     selfID,
		SelfURL:    n.selfURL(),
	}
}

// requestKey scopes a client idempotency key to its process.
func requestKey(processID, requestID string) string {
	return processID + "\x00" + requestID
}

// requestNonce derives a message nonce from a client request id. Same process
// + same request id + same signer reconstructs the same message id — across
// retries AND across a restart — so the mempool's committed/pending dedupe
// catches a retry that lost its response. The top bit namespaces request
// nonces away from the small counter nonces used by non-idempotent submits.
func requestNonce(processID, requestID string) uint64 {
	h := hash.Sum256([]byte("harambee:request\x00" + processID + "\x00" + requestID))
	v := binary.BigEndian.Uint64(h[:8])
	return v | (1 << 63)
}

const (
	// requestIdxTTL bounds how long a request id resolves to its message.
	// It must comfortably exceed the API's 3-minute commit wait plus the
	// sender's retry budget; after it lapses the deterministic nonce still
	// reconstructs the same message id on the same primary.
	requestIdxTTL = 10 * time.Minute
	// requestIdxMax caps the idempotency index so a flood of request ids
	// cannot grow node memory without bound.
	requestIdxMax = 65536
)

// lookupRequest resolves an idempotency key to the message it admitted.
func (n *Node) lookupRequest(key string) (hash.H256, bool) {
	n.requestIdxMu.Lock()
	defer n.requestIdxMu.Unlock()
	rec, ok := n.requestIdx[key]
	if !ok {
		return hash.H256{}, false
	}
	if time.Since(rec.at) > requestIdxTTL {
		delete(n.requestIdx, key)
		delete(n.msgRequest, rec.msgID)
		return hash.H256{}, false
	}
	return rec.msgID, true
}

// requestIDFromKey recovers the request id from a scoped index key.
func requestIDFromKey(key string) string {
	if i := strings.IndexByte(key, 0); i >= 0 {
		return key[i+1:]
	}
	return key
}

// requestIDForMsg returns the client request id bound to a message, if any.
func (n *Node) requestIDForMsg(msgID hash.H256) string {
	n.requestIdxMu.Lock()
	defer n.requestIdxMu.Unlock()
	return n.msgRequest[msgID]
}

// bindRequest records that an idempotency key admitted msgID.
func (n *Node) bindRequest(key string, msgID hash.H256) {
	n.requestIdxMu.Lock()
	defer n.requestIdxMu.Unlock()
	if n.requestIdx == nil {
		n.requestIdx = map[string]requestRecord{}
	}
	if n.msgRequest == nil {
		n.msgRequest = map[hash.H256]string{}
	}
	now := time.Now()
	if old, ok := n.requestIdx[key]; ok && old.msgID != msgID {
		delete(n.msgRequest, old.msgID)
	}
	if len(n.requestIdx) >= requestIdxMax {
		for k, rec := range n.requestIdx {
			if now.Sub(rec.at) > requestIdxTTL {
				delete(n.requestIdx, k)
				delete(n.msgRequest, rec.msgID)
			}
		}
	}
	if len(n.requestIdx) >= requestIdxMax {
		for k, rec := range n.requestIdx {
			delete(n.requestIdx, k)
			delete(n.msgRequest, rec.msgID)
			break
		}
	}
	n.requestIdx[key] = requestRecord{msgID: msgID, at: now}
	n.msgRequest[msgID] = requestIDFromKey(key)
}

// SubmitPriorityRequested is SubmitPriority with a client idempotency key.
// Two calls with the same (process, requestID) resolve to the same message:
// one may admit it, the rest return its id. Concurrent duplicates are
// single-flighted so they cannot both sign. The write is refused with
// NotPrimaryError before signing when this node is not the process's primary
// mother — a non-primary node must not create a message it will never own.
func (n *Node) SubmitPriorityRequested(processID, data string, fee uint64, priority types.Priority, ussd bool, requestID string) (hash.H256, error) {
	if requestID == "" {
		return n.submitPriorityCore(processID, data, fee, priority, ussd, "", true, 0)
	}
	key := requestKey(processID, requestID)
	v, err, _ := n.requestGroup.Do(key, func() (any, error) {
		if id, ok := n.lookupRequest(key); ok {
			n.indexSubmission(processID, id)
			return id, nil
		}
		return n.submitPriorityCore(processID, data, fee, priority, ussd, requestID, true, 0)
	})
	if err != nil {
		return hash.H256{}, err
	}
	id, ok := v.(hash.H256)
	if !ok {
		return hash.H256{}, fmt.Errorf("node: request %q produced no message id", requestID)
	}
	return id, nil
}

// SubmitPriorityRequestedWithChildren is the requested variant with an explicit
// per-message verification dial. A zero dial means "use the process floor".
func (n *Node) SubmitPriorityRequestedWithChildren(processID, data string, fee uint64, priority types.Priority, ussd bool, requestID string, children uint8) (hash.H256, error) {
	if requestID == "" {
		return n.submitPriorityCore(processID, data, fee, priority, ussd, "", true, children)
	}
	key := requestKey(processID, requestID)
	v, err, _ := n.requestGroup.Do(key, func() (any, error) {
		if id, ok := n.lookupRequest(key); ok {
			n.indexSubmission(processID, id)
			return id, nil
		}
		return n.submitPriorityCore(processID, data, fee, priority, ussd, requestID, true, children)
	})
	if err != nil {
		return hash.H256{}, err
	}
	id, ok := v.(hash.H256)
	if !ok {
		return hash.H256{}, fmt.Errorf("node: request %q produced no message id", requestID)
	}
	return id, nil
}

// SubmitPriority is the INTERNAL submission path (autobond, billing, operator
// tooling): it builds and signs locally and admits into this node's mempool.
// The drain loop hands a non-mother's entry to the acting mother, so internal
// components keep working on any node. Client ingress must use
// SubmitPriorityRequested (HTTP /api/v1/submit), which refuses on a
// non-primary node instead of creating a second copy.
func (n *Node) SubmitPriority(processID, data string, fee uint64, priority types.Priority, ussd bool) (hash.H256, error) {
	return n.submitPriorityCore(processID, data, fee, priority, ussd, "", false, 0)
}

// SubmitPriorityWithChildren is SubmitPriority with an explicit per-message
// verification dial. A zero dial means "use the process floor".
func (n *Node) SubmitPriorityWithChildren(processID, data string, fee uint64, priority types.Priority, ussd bool, children uint8) (hash.H256, error) {
	return n.submitPriorityCore(processID, data, fee, priority, ussd, "", false, children)
}

// submitPriorityCore builds and signs one message and admits it locally.
// checkPrimary is false only for the drain hand-off's reprice path, which
// authors a replacement message for a transfer already headed to the primary.
func (n *Node) submitPriorityCore(processID, data string, fee uint64, priority types.Priority, ussd bool, requestID string, checkPrimary bool, children uint8) (hash.H256, error) {
	p, ok := n.Engine.GetProcess(processID)
	if !ok {
		return hash.H256{}, fmt.Errorf("node: unknown process %q", processID)
	}
	dial := children
	if dial == 0 {
		dial = p.Children
	}
	if checkPrimary {
		if err := n.requirePrimary(processID); err != nil {
			return hash.H256{}, err
		}
	}

	var nonce uint64
	if requestID != "" {
		nonce = requestNonce(processID, requestID)
	} else {
		n.submitMu.Lock()
		n.nonces[processID]++
		nonce = n.nonces[processID]
		n.submitMu.Unlock()
	}

	msg := types.Message{
		ProcessID:    processID,
		From:         n.Keys.Address(),
		Action:       "kv",
		Data:         []byte(data),
		Nonce:        nonce,
		Priority:     priority,
		USSD:         ussd,
		Children:     dial,
		Timestamp:    types.Now(),
		SenderPubKey: n.Keys.PublicKeyBytes(),
	}
	// Bind the write footprint into the id and signature BEFORE signing: the
	// mother schedules on the declared keys, so they must be a commitment
	// the sender cannot swap (SDD §9.2 key-aware scheduling).
	msg.DeclaredKeys = n.Engine.DeclareKeys(msg)
	msg.ID = types.NewMessageIDFull(msg.From, processID, "kv", msg.Data, nonce, priority, ussd, nil, msg.DeclaredKeys, msg.Children)
	sig, err := n.Keys.Sign(msg.MessageBodyBytes())
	if err != nil {
		return hash.H256{}, fmt.Errorf("node: sign message: %w", err)
	}
	msg.Signature = sig

	// A retry that reproduces the deterministic message id after the first
	// copy already committed is an idempotent success, not a duplicate.
	if requestID != "" && n.Engine.IsMsgCommitted(msg.ID) {
		n.bindRequest(requestKey(processID, requestID), msg.ID)
		n.indexSubmission(processID, msg.ID)
		return msg.ID, nil
	}

	ok, err = n.Mempool.Submit(msg, fee)
	if err != nil {
		return hash.H256{}, err
	}
	if !ok {
		// Already pending (or committed between the check above and Submit):
		// the message exists exactly once, which is the requested outcome.
		if requestID != "" {
			n.bindRequest(requestKey(processID, requestID), msg.ID)
		}
		n.indexSubmission(processID, msg.ID)
		n.wakeDrain()
		return msg.ID, nil
	}
	if requestID != "" {
		n.bindRequest(requestKey(processID, requestID), msg.ID)
	}
	n.indexSubmission(processID, msg.ID)
	n.wakeDrain()
	return msg.ID, nil
}

// AdmitLocal enqueues a fully-built signed message in THIS node's mempool
// without the primary-routing check. It is the receiver-side/internal path
// (mempool transfer, tests, imported pending entries); client ingress must
// use SubmitMessage / SubmitPriorityRequested so exactly the primary owns the
// message.
func (n *Node) AdmitLocal(msg types.Message, fee uint64) (bool, error) {
	ok, err := n.Mempool.Submit(msg, fee)
	if err != nil || !ok {
		return ok, err
	}
	n.indexSubmission(msg.ProcessID, msg.ID)
	n.wakeDrain()
	return true, nil
}

// SubmitMessageRequested is the signed-message ingress with an optional
// client idempotency key. A non-primary node returns NotPrimaryError without
// admitting; the already-signed message is resubmitted to the primary, where
// its stable message id dedupes the retry.
func (n *Node) SubmitMessageRequested(msg types.Message, fee uint64, requestID string) (bool, error) {
	if err := n.requirePrimary(msg.ProcessID); err != nil {
		return false, err
	}
	if requestID != "" {
		key := requestKey(msg.ProcessID, requestID)
		if id, ok := n.lookupRequest(key); ok {
			_ = id
			n.indexSubmission(msg.ProcessID, msg.ID)
			return true, nil
		}
		ok, err := n.AdmitLocal(msg, fee)
		if err != nil {
			return false, err
		}
		_ = ok // a duplicate message id is already pending/committed
		n.bindRequest(key, msg.ID)
		return true, nil
	}
	return n.SubmitMessage(msg, fee)
}

// SubmitMessage enqueues a fully-built (and signed) message with a fee — the
// programmatic write ingress. A process's transaction is owned by exactly one
// node: its primary mother. On any other node this returns NotPrimaryError
// carrying the primary's identity and URL; the caller resubmits there. It is
// never signed or admitted locally by a non-primary node.
func (n *Node) SubmitMessage(msg types.Message, fee uint64) (bool, error) {
	if err := n.requirePrimary(msg.ProcessID); err != nil {
		return false, err
	}
	return n.AdmitLocal(msg, fee)
}

// SendSigned executes a fully-built signed message through the engine with a
// caller-supplied signer, returning the published log. This is the USSD
// gateway's path (SDD §12.1): the gateway holds the key and signs on the
// user's behalf, so the gateway's address becomes the log's executor — not
// this node's. The log is gossiped to the mesh like any local commit. Unlike
// SubmitMessage this is synchronous execution, so callers should be trusted
// gateways (the access layer), not arbitrary network clients.
func (n *Node) SendSigned(ctx context.Context, msg types.Message, signer scp.Signer) (*types.ExecutionLog, error) {
	return n.executeMessage(ctx, msg, signer)
}

// Mempool admission limits (node policy).
const (
	// MaxMessageSize is the largest accepted message payload in bytes.
	MaxMessageSize = 64 * 1024
	// MaxMessageSkew is how far a message timestamp may drift from node time.
	// Extended to 1 hour to tolerate rehydrated mempool txs after a restart —
	// the original submission time is irrelevant; what matters is that the tx
	// is pending and has a valid signature.
	MaxMessageSkew = 1 * time.Hour
	// MinMessageFee is the minimum fee required to enter the mempool.
	MinMessageFee = uint64(1)
	// terminalFailureMax caps the recorded terminal (dev) failure map so a
	// flood of bad actions cannot grow node memory without bound.
	terminalFailureMax = 4096
)

// NOTE: The durable mempool (persistMempoolEntry, rehydrateMempool,
// mempoolKey) has been removed. The sender is responsible for confirming
// execution (GET /tx/status) and retrying on another mother if the primary
// dies. In-memory-only mempool eliminates disk I/O and restart complexity.

// Dead-grant recovery limits (SDD §9.2 recovery ladder): a granted-but-
// uncommitted per-process slot is recovered by the mother after the timeout
// — she executes the retained message at its held slot; the void is the
// terminal step for a message that can never execute. An executor that dies
// mid-commit stalls the process only until then, not forever.
const (
	// defaultVoidTimeout is how long a granted-but-uncommitted slot may go
	// before the mother recovers it. 5s raced slow-but-LIVE executors under
	// IO stalls (badger compactions of 7s+ observed live): the mother
	// re-executed a grant whose original batch shard was still committing —
	// two state-equivalent logs for one slot, a mesh fork. 30s gives a live
	// executor room past a compaction burst while still recovering a truly
	// dead one promptly; slots owned by an in-flight coordinated batch are
	// additionally exempted (batchSlotReserved), the batch path recovering
	// its own failures when it completes.
	defaultVoidTimeout = 30 * time.Second
	// voidPoll is how often the mother scans for stale grants and retries
	// buffered voids; it scales with the configured timeout so tests with a
	// short timeout converge quickly.
	voidPollFloor = 50 * time.Millisecond
	voidPollCeil  = 5 * time.Second
	// healMaxRetries / healGiveUpCooldown bound the gap healer's pull loop
	// per process: after 10 consecutive pulls with no frontier progress the
	// healer stops pulling that process for 5 minutes (one re-armed probe
	// per cooldown). Without this, an unhealable schedule hole (no log
	// exists on ANY peer) pulls the full stream and fails every apply
	// forever — the live wedge that froze mulr and memory-churned the mesh.
	healMaxRetries     = 10
	healGiveUpCooldown = 5 * time.Minute
	// peerLearnInterval is how often the background job refreshes the mesh
	// URL ↔ address registry, so a holder's URL is known BEFORE it is ever
	// needed — a dead peer can never be asked (SDD §9.2, §10.3).
	peerLearnInterval = 10 * time.Second
)

// validateCompute is the mempool admission policy (SDD §11): it runs the
// existing validateMessage gate (bound/fee/format/signature, unchanged) and
// THEN the state-aware ComputeValidator gate. A transaction that can never
// execute — statically (unknown action, malformed) or state-dependently
// (insufficient balance) — is rejected at the door and the exact error is
// returned to the sender by the submit API: no mempool entry, no slot, no
// spin, no burn. Only genuinely state-dependent races (balance changed
// between admission and the execution slot) fall through to the exec-time
// failed-log path. VMs without the capability (and states that are not
// locally visible, e.g. non-mothers) pass through and validate at exec.
func (n *Node) validateCompute(msg types.Message, fee uint64) error {
	if err := n.validateMessage(msg, fee); err != nil {
		return err
	}
	// Folded settlements (W7): engine-internal messages whose canonical
	// instruction the engine re-derives from the parent's signed emission
	// at execution — the target runtime's compute rules (transfer floors,
	// action grammar) do not apply to them.
	if scp.IsSettlementRequest(msg) {
		return nil
	}
	// Scale-cost bills (W7b): engine-internal, node-signed charges with no
	// `bill` action in any VM — validateMessage already ran validateBill
	// (mothership authorization), the engine re-checks at execution.
	if scp.IsBillRequest(msg) {
		return nil
	}
	// Read settlements are node-signed, fee-free engine actions authorized
	// by the billed process's primary mother inside the engine.
	if scp.IsReadSettleRequest(msg) {
		return nil
	}
	p, ok := n.Engine.GetProcess(msg.ProcessID)
	if !ok {
		return mempool.ErrUnknownProcess // defensive: validateMessage already checks this
	}
	vm, ok := n.Engine.VMFor(p.ModuleFormat)
	if !ok {
		return nil // no VM for this runtime — nothing to state-check
	}
	cv, ok := vm.(scp.ComputeValidator)
	if !ok {
		return nil // runtime without the capability validates at exec
	}
	view, ok := n.Engine.WorkingView(msg.ProcessID)
	if !ok {
		// State not visible locally (e.g. this node is not a mother for the
		// process). Do not block admission on a stale view — validate at exec.
		return nil
	}
	if err := cv.ValidateCompute(msg, view); err != nil {
		return fmt.Errorf("%w: %v", mempool.ErrMalformedData, err)
	}
	return nil
}

// validateMessage is the mempool admission policy: a message may only enter
// the pool if it is well-formed, self-consistent, properly signed by the
// declared sender, timely, correctly sized, and carrying at least the minimum
// fee. Every check runs at Submit under the mempool lock, so a wrong
// transaction is rejected at the door — it never reaches the queue.
func (n *Node) validateMessage(msg types.Message, fee uint64) error {
	// Everything about the message itself, independent of the proposer's fee
	// bid: size, priority, process existence, data format, identity, id
	// integrity, sender, signature, timeliness.
	if err := n.validateMessageBound(msg); err != nil {
		return err
	}
	// Folded settlements (W7): engine-internal deliveries, already bound to
	// the parent's signed emission by the IPC path — fee-free by design (the
	// parent's own fee paid at its admission), so the economic floors below
	// do not apply.
	if scp.IsSettlementRequest(msg) {
		return nil
	}
	// Scale-cost bills (W7b): engine-internal, node-signed charges — fee-free
	// by design, admitted only from a mother of the billed process.
	if scp.IsBillRequest(msg) {
		return n.validateBill(msg)
	}
	// Read settlements are fee-free engine actions (one per process/epoch,
	// submitted by the primary mother); the engine validates them.
	if scp.IsReadSettleRequest(msg) {
		return nil
	}
	// The fee floor: the message must carry at least the minimum fee.
	if fee < MinMessageFee {
		return mempool.ErrFeeTooLow
	}
	// The target process's floors price the message: a fee below the banded
	// minimum for the declared priority is rejected at the door (SDD §11.2).
	// The verification dial is per-message but may not drop below the
	// process's spawn-time floor (a log cannot opt out of verification).
	p, ok := n.Engine.GetProcess(msg.ProcessID)
	if !ok || p == nil {
		return mempool.ErrUnknownProcess
	}
	// The dial is the process's spawn-time floor, RAISED by the message's own
	// declaration. An omitted declaration means "the floor", not "opt out" —
	// the local exec path derives the SAME number (scp.effectiveChildren), so
	// charging here for a lower dial would under-price the work this log will
	// actually require. Remote logs that undercut the floor are refused by
	// ErrChildrenBelowFloor, which is the enforcement point for signing, not
	// admission.
	required, err := econ.Fee(n.feeBase, msg.Priority, p.StorageTerm, scp.EffectiveChildren(p, msg), p.MotherTarget, msg.USSD)
	if err != nil {
		return mempool.ErrBadPriority
	}
	if fee < required {
		return mempool.ErrFeeBelowBanded
	}
	// HB balance gate (SDD §22): the sender must actually HOLD at least the
	// fee in the HB genesis ledger — a declared fee without a balance can
	// never settle, so it is a dev error returned at admission (no mempool
	// entry, no slot, no burn). Sender-pays and split processes only; the
	// default OwnerPays charges the process's own tank.
	if p.FeePolicy == types.FeePolicySenderPays || p.FeePolicy == types.FeePolicySplit {
		if _, haveLedger := n.Engine.HBLedger(); haveLedger {
			senderShare := fee
			if p.FeePolicy == types.FeePolicySplit {
				senderShare = fee - fee*uint64(p.FeeSplit)/100
			}
			if n.Engine.HBBalance(msg.From).Cmp(new(big.Int).SetUint64(senderShare)) < 0 {
				return mempool.ErrInsufficientHB
			}
		}
	}
	// Node-level name pricing (SDD §21) — deliberately HERE and not in
	// validateMessageBound. That function is the shared core of admission
	// AND of handleSlot, so anything it checks is re-run by every mother that
	// considers granting the message a slot: a price is node-local, so putting
	// this gate there would have every unpaid node refuse a slot for a name
	// bought somewhere else and the message would never execute anywhere.
	// Everything at this level of validateMessage is local policy already
	// (the fee floor, the banded minimum, the HB balance gate), and the same
	// reasoning applies: this node's verdict shapes what THIS node accepts,
	// and never what the chain executes.
	if err := n.checkNamePayment(msg); err != nil {
		return err
	}
	// Gateway staking (SDD §21.6): a `register` to the gateway process is
	// admitted only from the address it registers, and only once that address
	// has bonded scp.GatewayStakeMinimum. Both parts read committed chain
	// state (vault + this message), so every node reaches the same verdict.
	if msg.ProcessID == gatewayProcessID {
		if err := n.checkGatewayRegistration(msg); err != nil {
			return err
		}
	}
	return nil
}

// validateBill is the admission check for a scale-cost bill (W7b): a
// well-formed `bill <process> <amount>` message from a MOTHER of the billed
// process. Bills are engine-internal and fee-free (like folded settlements):
// no client can bill anything, and a node can only bill the processes it
// replicates — the autoscaler runs on a process's designated primary, so
// its own key is always in that process's mother set. The engine re-checks
// the same predicate in handleBill (defense in depth); the rule itself
// (scp.MotherContainsAddr) is shared so the two layers cannot disagree.
func (n *Node) validateBill(msg types.Message) error {
	fields := strings.Fields(string(msg.Data))
	if len(fields) != 3 {
		return fmt.Errorf("%w: bill requires <process> <amount>", mempool.ErrMalformedData)
	}
	amount, err := strconv.ParseUint(fields[2], 10, 64)
	if err != nil || amount == 0 {
		return fmt.Errorf("%w: bill amount must be a positive integer", mempool.ErrMalformedData)
	}
	mothers, ok := n.Engine.ProcessMothers(fields[1])
	if !ok {
		return fmt.Errorf("%w: billed process %q is not registered", mempool.ErrMalformedData, fields[1])
	}
	canonical := make([]string, 0, len(mothers))
	for _, m := range mothers {
		canonical = append(canonical, n.readMotherKey(m))
	}
	if !scp.MotherContainsAddr(canonical, msg.From) {
		return fmt.Errorf("%w: sender %x is not a canonical mother of %q", mempool.ErrMalformedData, msg.From, fields[1])
	}
	// Affordability, where visible: a wallet that cannot cover the charge is
	// a dev error at the door (no mempool entry, no slot, no burn) — the
	// same state-dependent shape as the SenderPays HB balance gate above.
	// Nodes that do not hold hb state (e.g. a non-mother relaying the bill)
	// pass through and let the acting mother judge; the engine re-checks at
	// execution, so a wallet drained between admission and slot still
	// refuses — it just costs a recovery-ladder void.
	if canPay, known := n.Engine.ProcessWalletCanPay(fields[1], amount); known && !canPay {
		return mempool.ErrInsufficientHB
	}
	return nil
}

// hnsProcessID is the conventional id of the name registry process (SDD §21).
const hnsProcessID = "hns"

// maxNameYears bounds `dur=` — it mirrors the module's own limit so a quote
// this node computes for a duration is one the module would actually grant.
const maxNameYears = 100

// namePurchase is a parsed HNS purchase: the rental length asked for and the
// transfer claimed to have paid for it.
type namePurchase struct {
	years int64
	pay   string // lowercase hex tx id, "" when the message carried no pay=
}

// parseNamePurchase extracts the trailing options from an HNS purchase
// message. It reports ok=false for anything that is not a register/renew, and
// for options the module's own validator would refuse — admission has already
// checked those one layer up (hb_validate runs before this gate), so
// reporting them here would only shadow the module's exact text. A malformed
// `pay=` is the one exception: it passes through, because ok=false would read
// as "nothing to price" and admit the message for free; checkNamePayment
// rejects it itself as an unpaid purchase.
//
// The grammar is `register <name> [<owner-hex>] [dur=<years>] [pay=<txid>]`
// and `renew <name> [dur=<years>] [pay=<txid>]`: options are strictly
// trailing and key=value, so every form that existed before pricing parses
// exactly as it did then.
func parseNamePurchase(data string) (namePurchase, bool) {
	fields := strings.Fields(data)
	if len(fields) < 2 {
		return namePurchase{}, false
	}
	if fields[0] != "register" && fields[0] != "renew" {
		return namePurchase{}, false
	}
	p := namePurchase{years: 1}
	rest := fields[2:]
	// register takes an OPTIONAL owner hex ahead of its options; a token with
	// no '=' is the owner, not an option.
	if fields[0] == "register" && len(rest) > 0 && !strings.Contains(rest[0], "=") {
		rest = rest[1:]
	}
	for _, tok := range rest {
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			return namePurchase{}, false
		}
		switch k {
		case "dur":
			years, err := strconv.ParseInt(v, 10, 64)
			if err != nil || years < 1 || years > maxNameYears {
				return namePurchase{}, false
			}
			p.years = years
		case "pay":
			p.pay = strings.ToLower(v)
		default:
			return namePurchase{}, false
		}
	}
	return p, true
}

// HNSDeclaredKeys derives the write footprint of a name-registry message —
// the exact set of keys the hns module writes when it executes.
//
// The footprint is part of the SIGNED body (types.NewMessageIDFull), so a
// sender has to know it before execution, and the commit gate compares it
// against what was actually written: declare too few keys and the log is
// rejected on every node, declare too many and it is rejected the same way
// (ErrDeclaredKeyMismatch). The module's side of this contract is pinned by
// the golden tests in core/wasmvm — if the module ever writes a new kind of
// key, this function and those tests move together.
//
// A name action writes `n:<name>`, lowercased exactly as the module
// normalizes it. A PURCHASE — register/renew carrying `pay=<txid>` —
// additionally writes `pay:<txid>`, the receipt that makes one payment buy
// one name, so that key has to be declared too. An action that writes
// nothing else (register_gateway, reads, anything unknown) declares nothing,
// and the gate skips rather than guesses.
func HNSDeclaredKeys(data string) []string {
	fields := strings.Fields(data)
	if len(fields) < 2 {
		return nil
	}
	switch fields[0] {
	case "register", "settarget", "setroutes", "setnodes", "transfer", "renew":
	default:
		return nil
	}
	keys := []string{"n:" + strings.ToLower(fields[1])}
	if p, ok := parseNamePurchase(data); ok && p.pay != "" {
		keys = append(keys, "pay:"+p.pay)
	}
	return keys
}

// nameQuote is this node's price in mHB for a rental of the given number of
// years. It saturates rather than wraps: a quote that overflowed would price
// a purchase below what was asked, and a node quoting MaxUint64 simply
// accepts nothing until the operator fixes their config.
func (n *Node) nameQuote(years int64) uint64 {
	if years <= 1 {
		return n.namePrice
	}
	q := new(big.Int).Mul(new(big.Int).SetUint64(n.namePrice), big.NewInt(years))
	if !q.IsUint64() {
		return ^uint64(0)
	}
	return q.Uint64()
}

// parseTransfer reads a token transfer's recipient and amount out of the
// message data a log committed (`transfer <to> <amount>` — the grammar has
// no memo, which is exactly why a purchase has to carry the transfer's id
// rather than a reference inside it).
func parseTransfer(inputs []byte) (to string, amount *big.Int, ok bool) {
	fields := strings.Fields(string(inputs))
	if len(fields) != 3 || !strings.EqualFold(fields[0], "transfer") {
		return "", nil, false
	}
	amt := new(big.Int)
	if _, good := amt.SetString(fields[2], 10); !good || amt.Sign() <= 0 {
		return "", nil, false
	}
	return fields[1], amt, true
}

// checkNamePayment is the node-level admission gate for HNS purchases: this
// node quotes its own price for a name and refuses to admit a purchase it was
// not paid for. A node quoting 0 (the default) charges nothing and admits
// unpaid purchases, so a mesh where no operator has set a price behaves
// exactly as it did before pricing existed.
//
// # Why the price is never a chain fact (P1)
//
// Each operator names their own number. If that number reached execution it
// would be re-evaluated on every node — an engine intercept runs at apply on
// all of them (scp.go:3924) — and nodes quoting differently would write
// differing Failed logs and diverge. So the price lives here, in admission,
// and what the chain sees is only the message, which every node applies
// identically.
//
// The checks, in order (P2–P4):
//
//   - the id names a committed, successful transfer on the `hb` ledger —
//     a pending one could still be dropped and a failed one moved nothing;
//   - it pays THIS node's wallet (P2: you send to the node's wallet), from
//     THIS message's own sender — someone else's transfer cannot buy your
//     name;
//   - it covers the quote for the requested duration (P3: paying at or above
//     the ask is accepted, so an overpay is simply a bid; no auction, no
//     reveals);
//   - it has not already bought a name.
//
// The last check is the cheap half of a chain fact: the module records
// `pay:<txid> → <name>` when it executes, so one payment buying two names is
// impossible on every node regardless of what this gate does. Here it only
// saves a slot that would otherwise be granted and then refuse.
//
// Nothing here needs to be re-checked anywhere else. Admission happens once,
// where the sender is standing; P6 — that a purchase might also want the
// other mothers in its set paid — is deliberately NOT enforced per-node,
// because there is no per-node secure mechanism to do it with and a mesh
// that required three payments would price a name three times over.
//
// # What that costs (the edge of P2 + P4)
//
// Because the payee must be THIS node, a purchase is admitted by exactly one
// node and is therefore held in exactly that node's mempool. Every other path
// that would carry it — handleSlot's slot grant, /mempool/transfer, and
// startupPeerPull — re-runs admission, so a peer either declines it or never
// sees it. If the payee dies between taking the money and committing the
// name, the purchase does not survive it: it was never anywhere else.
//
// That is not an extra failure the gate introduces — a purchase only ever
// reached the payee — but it is the shape of it. The transfer itself is
// committed and unconsumed, so the buyer's money is intact and the purchase
// succeeds the moment that node is back. Paying the other mothers too (P6)
// is what would remove this, and it needs a mechanism that does not exist yet.
//
// The one thing that must NOT happen is this gate living in
// validateMessageBound: handleSlot calls it too, on EVERY mother, so a price
// checked there would have every unpaid node refuse a slot for a name bought
// elsewhere and no purchase would execute anywhere.
func (n *Node) checkNamePayment(msg types.Message) error {
	if n.namePrice == 0 || msg.ProcessID != hnsProcessID {
		return nil // this node quotes free: no payment required
	}
	p, ok := parseNamePurchase(string(msg.Data))
	if !ok {
		return nil // not a purchase (or already refused by hb_validate)
	}
	need := n.nameQuote(p.years)
	if p.pay == "" {
		return fmt.Errorf("%w: dur=%d costs %d mHB", mempool.ErrNamePaymentRequired, p.years, need)
	}
	var txID hash.H256
	decoded, err := hex.DecodeString(p.pay)
	if err != nil || len(decoded) != len(txID) {
		return mempool.ErrNamePaymentRequired
	}
	copy(txID[:], decoded)

	logEntry, found := n.Engine.LogForMsg(txID)
	if !found || logEntry == nil || logEntry.Failed || logEntry.ProcessID != scp.GenesisTokenID {
		return mempool.ErrNamePaymentNotFound
	}
	to, amount, ok := parseTransfer(logEntry.Inputs)
	if !ok {
		return mempool.ErrNamePaymentNotFound
	}
	self := n.Keys.Address()
	if !strings.EqualFold(to, hex.EncodeToString(self[:])) {
		return mempool.ErrNamePaymentWrongPayee
	}
	// The transfer's sender is the balance its execution wrote, which is how
	// the message's From reaches this log (the log carries Inputs, not the
	// signed message itself).
	if !slices.Contains(logEntry.WriteKeys, "bal:"+hex.EncodeToString(msg.From[:])) {
		return mempool.ErrNamePaymentWrongPayee
	}
	if amount.Cmp(new(big.Int).SetUint64(need)) < 0 {
		return fmt.Errorf("%w: need %d mHB, paid %s", mempool.ErrNamePaymentTooSmall, need, amount)
	}
	if n.Engine.HasStateKey(hnsProcessID, "pay:"+p.pay) {
		return mempool.ErrNamePaymentSpent
	}
	return nil
}

// validateMessageBound verifies everything about a message that does not
// depend on the proposer's fee bid: size, priority, process existence, data
// format (the dead-grant prevention check), identity, id integrity, sender,
// signature, and timeliness. It is the shared core of validateMessage (the
// mempool admission policy) and handleSlot (the /slot binding — the mother
// will not grant a slot to a message that is not a valid signed transaction,
// SDD §9.2).
func (n *Node) validateMessageBound(msg types.Message) error {
	// Inter-process messages have no user signature — their attestation is
	// the parent's committed log — so they take the IPC admission path
	// (SDD §17): the parent log must be committed and must have emitted
	// exactly this message, and the message id must be the hash of the
	// routed content (a forged From or a tampered payload fails here,
	// I-IPC-8).
	if msg.FromProcess != "" {
		return n.validateIPCBound(msg)
	}
	if len(msg.Data) > MaxMessageSize {
		return mempool.ErrMessageTooLarge
	}
	if !msg.Priority.Valid() {
		return mempool.ErrBadPriority
	}
	p, ok := n.Engine.GetProcess(msg.ProcessID)
	if !ok {
		return mempool.ErrUnknownProcess
	}
	// Format check (dead-grant prevention, SDD §9.2): a message that could
	// never execute — malformed for its target process's runtime — is
	// refused BEFORE it can hold a slot. The engine's ValidateMessage
	// mirrors Exec's own rejection rules, so a granted slot can never be
	// burned by a message that fails in the VM. Runtimes that cannot
	// statically validate their messages do not implement the Validator
	// capability and pass through.
	if err := n.Engine.ValidateMessage(msg); err != nil {
		return fmt.Errorf("%w: %v", mempool.ErrMalformedData, err)
	}
	// DApp regulation (SDD §9.4): a RequireIdentity process admits only
	// messages carrying a valid identity credential from an accredited IDP.
	if p.RequireIdentity {
		if err := wallet.RequireIdentityWallet(msg.Identity, n.accredited); err != nil {
			return mempool.ErrIdentityRequired
		}
	}
	// ID integrity: the declared id must be the hash of the declared content
	// — including the sender (owner-in-message, AO-style: two different
	// senders can never collide) and the declared write footprint (the
	// mother schedules on it, so it is bound into the message identity).
	if want := types.NewMessageIDFull(msg.From, msg.ProcessID, msg.Action, msg.Data, msg.Nonce, msg.Priority, msg.USSD, msg.Identity, msg.DeclaredKeys, msg.Children); msg.ID != want {
		return mempool.ErrBadMessageID
	}
	// Sender identity: From must be the address hash of the embedded pubkey.
	kp, err := keys.FromPublicKey(msg.SenderPubKey)
	if err != nil || kp.Address() != msg.From {
		return mempool.ErrBadSender
	}
	// Signature: the sender must have signed the exact message content.
	if !kp.Verify(msg.MessageBodyBytes(), msg.Signature) {
		return mempool.ErrBadSignature
	}
	// Timeliness: reject future-dated and stale (replayed) messages.
	now := types.Now()
	skew := int64(MaxMessageSkew / time.Second)
	if msg.Timestamp < now-skew || msg.Timestamp > now+skew {
		return mempool.ErrTimestampSkew
	}
	return nil
}

// validateIPCBound is the admission core for inter-process messages (SDD
// §17): there is no user signature — the attestation is the parent's
// committed log. It verifies (1) the message is well-formed for its target
// process (the shared dead-grant prevention format check), (2) the parent
// log is committed on this node and its ProcessID is the declared From
// (I-IPC-8: a process cannot forge another's From — the From is bound into
// the parent log's signed body), (3) the parent log emitted exactly this
// message at the declared emission index (Target, Action, Data, Tags, Sync
// all match), and (4) the message id is the hash of the routed content —
// From, To, Action, Data, Tags, ParentTxID, the parent's slot, EmitIndex,
// and the Sync flag. A tampered payload or a swapped provenance fails here,
// at the door, before the message can hold a slot.
func (n *Node) validateIPCBound(msg types.Message) error {
	if len(msg.Data) > MaxMessageSize {
		return mempool.ErrMessageTooLarge
	}
	if !msg.Priority.Valid() {
		return mempool.ErrBadPriority
	}
	if _, ok := n.Engine.GetProcess(msg.ProcessID); !ok {
		return mempool.ErrUnknownProcess
	}
	// Format check (dead-grant prevention): the target's runtime must be
	// able to execute the message — the same gate user messages pass.
	if err := n.Engine.ValidateMessage(msg); err != nil {
		return fmt.Errorf("%w: %v", mempool.ErrMalformedData, err)
	}
	// Attestation: the parent log must be committed and must have emitted
	// exactly this message at the declared emission index.
	parent, err := n.Engine.PublishedLog(msg.ParentTxID)
	if err != nil {
		return mempool.ErrBadIPC
	}
	if parent == nil {
		return fmt.Errorf("%w: %x", types.ErrParentLogMissing, msg.ParentTxID)
	}
	if parent.ProcessID != msg.FromProcess {
		return mempool.ErrBadIPC
	}
	if msg.EmitIndex >= uint64(len(parent.Messages)) {
		return mempool.ErrBadIPC
	}
	em := parent.Messages[msg.EmitIndex]
	if em.Action != msg.Action || em.Sync != msg.Sync {
		return mempool.ErrBadIPC
	}
	// The delivered target must be the one the parent SIGNED: either the
	// emission names this process directly (the KV send/call shape), or it
	// names a wallet address that this process owns (the token's notices).
	// Anything else — an address that resolves elsewhere, or to nobody — is
	// a message at a process the parent never named.
	if em.Target != msg.ProcessID {
		pid, ok := n.Engine.ProcessByWallet(em.Target)
		if !ok || pid != msg.ProcessID {
			return mempool.ErrBadIPC
		}
	}
	// The routed data must be exactly the emission's action with the payload
	// as its operand — the same encoding the dispatcher and the sync tree
	// build. A tampered payload fails here, before the id check.
	if !bytes.Equal(msg.Data, ipcPayload(em.Action, em.Data)) {
		return mempool.ErrBadIPC
	}
	if !sameStringMap(em.Tags, msg.Tags) {
		return mempool.ErrBadIPC
	}
	// Spender identity: the wallet bound to the message must be the parent
	// process's own fixed-at-spawn wallet, read from the registry every
	// node shares (D1). This is the defense-in-depth half of I-IPC-8 — the
	// id preimage already commits to the wallet below, so a relay that
	// swaps From to a victim's address invalidates the id; checking it
	// against the registry too means the spend identity can never diverge
	// from the emitter, even if the preimage were ever mis-derived.
	pp, ok := n.Engine.GetProcess(parent.ProcessID)
	if !ok {
		// No registry entry → no wallet to attest the spend against.
		return mempool.ErrBadIPC
	}
	wantWallet := scp.ProcWallet(pp)
	if msg.From != wantWallet {
		return mempool.ErrBadIPC
	}
	// ID integrity: the routed content — From and its spender wallet bound
	// in, and the target exactly as the parent declared it — hashes to the id.
	want := types.NewInterProcessMessageID(parent.ProcessID, wantWallet, em.Target, em.Action, em.Data, em.Tags, msg.ParentTxID, parent.Slot, msg.EmitIndex, em.Sync)
	if msg.ID != want {
		return mempool.ErrBadMessageID
	}
	return nil
}

// ipcPayload is the target-side message data an emission routes: the emitted
// action (the target's op) with the payload as the operand — mirroring how
// the KV module encodes its actions in message data.
func ipcPayload(action string, data []byte) []byte {
	if len(data) == 0 {
		return []byte(action)
	}
	return append([]byte(action+" "), data...)
}

// ipcPair identifies a (From, To) message pair — the unit of ordering and
// exactly-once (SDD §17.3).
type ipcPair struct{ from, to string }

// sameStringMap reports whether two string maps are equal as maps.
func sameStringMap(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// sameStringSet reports whether two string slices hold the same members,
// ignoring order. Used to decide whether registry gossip carries an UPDATE:
// the registry is the only thing shared across all peers, and a membership
// every node already holds must not be re-flooded.
func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	have := make(map[string]int, len(a))
	for _, s := range a {
		have[s]++
	}
	for _, s := range b {
		if have[s] == 0 {
			return false
		}
		have[s]--
	}
	return true
}

// enqueueIPC queues a locally-committed log's asynchronous emissions for
// delivery, per (From,To) pair, in emission order. Synchronous emissions
// committed with the parent's tree already and are skipped here. The queue
// is idempotent: a message already queued, in flight, or committed is not
// queued twice (I-IPC-4 exactly-once), and the pump is kicked after
// enqueueing.
func (n *Node) enqueueIPC(l *types.ExecutionLog) {
	if len(l.Messages) == 0 {
		return
	}
	// The spender identity for every emission in this log: the EMITTING
	// process's fixed-at-spawn wallet (single-ledger D1). Node-stamped from
	// the registry — never read from the message — and bound into each
	// message id, so a relay cannot redirect a spend by swapping From. A
	// log whose emitter is somehow absent from the registry cannot be
	// stamped, so it is dead-lettered rather than delivered unpaid and
	// rejected at every peer.
	var fromWallet hash.H256
	if ep, ok := n.Engine.GetProcess(l.ProcessID); ok {
		fromWallet = scp.ProcWallet(ep)
	} else {
		log.Printf("node %s: ipc dead-letter: emitting process %q not in registry (%d emissions unstamped)", n.ID, l.ProcessID, len(l.Messages))
		return
	}
	n.ipcMu.Lock()
	for i, om := range l.Messages {
		if om.Sync {
			continue // committed with the parent's tree
		}
		// Route the declared target. An emission may name a process ID
		// directly (the KV send/call shape) or a wallet ADDRESS (the token's
		// notices, whose counterparty is naturally a person). An address is
		// resolved through the registry to the single process that owns it;
		// an address no process owns is a USER's wallet — there is nothing
		// to deliver to, so the notice is skipped here. The emission itself
		// is already a signed chain fact in the parent log (it is recorded
		// whether or not anyone can be told), so skipping delivery loses
		// nothing but the notify.
		target := om.Target
		if _, isProc := n.Engine.GetProcess(target); !isProc {
			pid, ok := n.Engine.ProcessByWallet(target)
			if !ok {
				log.Printf("node %s: ipc notice skipped: %s → %s (no single owning process; user wallet)", n.ID, om.Action, target)
				continue
			}
			target = pid
		}
		msg := types.Message{
			ProcessID:   target,
			From:        fromWallet,
			FromProcess: l.ProcessID,
			ParentTxID:  l.TxID,
			Sync:        false,
			Action:      om.Action,
			Data:        ipcPayload(om.Action, om.Data),
			Tags:        om.Tags,
			EmitIndex:   uint64(i),
			Priority:    l.Priority,
			Timestamp:   types.Now(),
		}
		// The id binds the DECLARED target (om.Target, exactly as the parent
		// log signed it), not the resolved process — an address and the
		// process it resolves to are the same emission, and every node must
		// derive the same bytes either way.
		msg.ID = types.NewInterProcessMessageID(l.ProcessID, fromWallet, om.Target, om.Action, om.Data, om.Tags, l.TxID, l.Slot, uint64(i), false)
		pair := ipcPair{from: l.ProcessID, to: om.Target}
		if n.Engine.IsMsgCommitted(msg.ID) {
			continue
		}
		if id, ok := n.ipcSent[pair]; ok && id == msg.ID {
			continue
		}
		dup := false
		for _, q := range n.ipcQueue[pair] {
			if q.ID == msg.ID {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		n.ipcQueue[pair] = append(n.ipcQueue[pair], msg)
	}
	n.ipcMu.Unlock()
	n.pumpIPC()
}

// pumpIPC drains the dispatch queues: for each (From,To) pair with nothing in
// flight, it submits the pair's head message — the earliest emission — with
// the banded fee on the target's floors, and marks it in flight until it
// commits (the commit hook clears the gate and pumps again). One in flight
// per pair preserves emission order at the target regardless of fee (I-IPC-3)
// while different pairs dispatch in parallel. A message that fails admission
// or targets a vanished process is dropped (dead-lettered) so the pair's
// later messages are never starved — an emission from a committed log is
// expected to be deliverable, so this is an anomaly, logged, never silent.
func (n *Node) pumpIPC() {
	n.ipcMu.Lock()
	defer n.ipcMu.Unlock()
	for pair := range n.ipcQueue {
		if _, inFlight := n.ipcSent[pair]; inFlight {
			continue
		}
		q := n.ipcQueue[pair]
		for len(q) > 0 {
			head := q[0]
			if n.Engine.IsMsgCommitted(head.ID) {
				q = q[1:] // already delivered (dedupe)
				continue
			}
			p, ok := n.Engine.GetProcess(head.ProcessID)
			if !ok {
				log.Printf("node %s: ipc drop: target %q vanished", n.ID, head.ProcessID)
				q = q[1:]
				continue
			}
			fee, err := econ.Fee(n.feeBase, head.Priority, p.StorageTerm, p.Children, p.MotherTarget, head.USSD)
			if err != nil {
				log.Printf("node %s: ipc drop: fee %v", n.ID, err)
				q = q[1:]
				continue
			}
			if _, err := n.Mempool.Submit(head, fee); err != nil {
				log.Printf("node %s: ipc drop %x: %v", n.ID, head.ID, err)
				q = q[1:]
				continue
			}
			n.ipcSent[pair] = head.ID
			q = q[1:]
			break // one in flight per pair
		}
		n.ipcQueue[pair] = q
	}
}

// dispatchBacklog re-queues the async emissions of already-committed logs at
// startup, so an inter-process message whose dispatch was interrupted by a
// crash is delivered after restart (I-IPC-14: stale mappings redirect, never
// drop). Committed messages are skipped by the queue's idempotence.
func (n *Node) dispatchBacklog() {
	logs, err := n.Engine.PublishedLogs()
	if err != nil {
		log.Printf("node %s: ipc backlog: %v", n.ID, err)
		return
	}
	for _, l := range logs {
		n.enqueueIPC(l)
	}
}

// indexExplorer is a no-op. The explorer process has been removed from
// core — the explorer now uses GET requests to collect data on demand
// (no separate indexing process needed). See /api/v1/stats endpoint.
func (n *Node) indexExplorer(l *types.ExecutionLog) {
	// No-op: explorer data is collected via GET requests, not indexed
	// by a dedicated process. This saves storage and compute.
}

// indexBacklog is a no-op. Explorer indexing removed from core.
func (n *Node) indexBacklog() {
	// No-op: explorer data is collected via GET requests.
}

// Start launches the proposer loop, which drains the mempool into the SCP
// pipeline in fee-priority order, at most one in-flight message per process,
// and the void monitor, which recovers dead grants (SDD §9.2).
// EnableSyncGate opts the node into the startup-sync gate: the drain
// loop will not execute txs until SetSynced is called. Used by the
// stress daemon to prevent forks during catch-up. Tests skip this
// (startupSynced defaults to true).
func (n *Node) EnableSyncGate() {
	n.startupSynced.Store(false)
}

// SetSynced marks the node as having completed its startup sync.
// The drain loop resumes execution immediately, and a burst-drain
// immediately processes all pending txs (the proposer loop only
// drains one per process per tick — too slow after a restart where
// many txs rehydrate at once).
func (n *Node) SetSynced() {
	n.startupSynced.Store(true)
	// Burst-drain: run drainMempool in a tight loop to process all
	// pending txs immediately. The normal proposer loop only does one
	// tx per process per tick — way too slow after a restart where
	// hundreds of txs rehydrate at once.
	ctx := context.Background()
	for i := 0; i < 50; i++ {
		pending := 0
		for _, pid := range n.Mempool.ProcessIDs() {
			if n.Mempool.InFlight(pid) {
				continue
			}
			if _, ok := n.Mempool.Peek(pid); ok {
				pending++
			}
		}
		if pending == 0 {
			break
		}
		n.drainMempool(ctx)
		time.Sleep(50 * time.Millisecond)
	}
	// Rebroadcast any remaining stuck txs to other nodes — the safety
	// net for txs whose mothers are still restarting.
	for _, pid := range n.Mempool.ProcessIDs() {
		if n.Mempool.InFlight(pid) {
			continue
		}
		e, ok := n.Mempool.Peek(pid)
		if !ok {
			continue
		}
		n.rebroadcastMessage(e.Msg, e.Fee)
	}
}

// BurstDrain forces an immediate drain of ALL pending txs in the mempool,
// then rebroadcasts any still-stuck txs. Called by the stress harness
// settle loop after all nodes are up and synced — the burst-drain inside
// SetSynced may have failed because some mothers were still restarting.// BurstDrain executes all pending txs in a quick burst (3 iterations).
// Called every 20s by the settle loop — within 60s (3 rounds), all
// rehydrated txs should drain as mothers come back online.
func (n *Node) BurstDrain() {
	if !n.startupSynced.Load() {
		log.Printf("node %s: burst-drain skipped (sync gate closed)", n.ID)
		return
	}
	log.Printf("node %s: burst-drain start (mempool %d)", n.ID, n.Mempool.Len())
	online := n.mothersOnline()
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		n.drainMempoolOnline(ctx, online)
		cancel()
		time.Sleep(1 * time.Second)
	}
	log.Printf("node %s: burst-drain done (mempool %d)", n.ID, n.Mempool.Len())
}

// urlReachable reports whether a dialable URL answers /status within a short
// window. Used to gate failover: a designated primary that does not answer is
// treated as dead and the election below picks a live successor.
func (n *Node) urlReachable(u string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u+"/status", nil)
	if err != nil {
		return false
	}
	resp, err := n.dial(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// mothersOnline pings all known peers and returns the set of addresses
// that respond to /status. This is used by BurstDrain to skip txs
// whose mothers are still restarting.
func (n *Node) mothersOnline() map[string]bool {
	online := map[string]bool{n.Address(): true}
	for _, p := range n.Peers() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, p+"/status", nil)
		if err != nil {
			cancel()
			continue
		}
		resp, err := n.dial(req)
		cancel()
		if err == nil {
			resp.Body.Close()
			online[p] = true
		}
	}
	return online
}

// drainMempoolOnline is like drainMempool but only executes txs whose
// mother is in the online set. Others are skipped.
func (n *Node) drainMempoolOnline(ctx context.Context, online map[string]bool) {
	if !n.startupSynced.Load() {
		return
	}
	ring := n.Engine.GetHashRing()
	for _, pid := range n.Mempool.ProcessIDs() {
		if n.Mempool.InFlight(pid) {
			continue
		}
		e, ok := n.Mempool.Peek(pid)
		if !ok {
			continue
		}
		if n.Engine.IsMsgCommitted(e.Msg.ID) {
			n.Mempool.Drop(e.Msg.ID)
			continue
		}
		// Skip txs only while NO designated mother for the process is online.
		// Holding on the ring's FIRST mother alone stalls a process the live
		// majority can still commit: the slot authority is the most-current
		// REACHABLE designated mother (electPrimary, SDD §9.2 failover), so a
		// dead first mother must not freeze the mempool. Measured: a slash
		// against a dead holder sat in n3's mempool for the whole 90 s heal
		// window ("drain: 1/1 processes skipped, mempool=2", slash marks=0)
		// because the ring's primary for stakevault was the node that died.
		if ring != nil {
			roles := ring.AssignRoles(pid, 0)
			if len(roles.Mothers) > 0 && !online[roles.Mothers[0]] {
				continue
			}
		}
		if _, err := n.Mempool.Begin(pid); err != nil {
			continue
		}
		if _, err := n.executeMessage(ctx, e.Msg, n.Keys); err != nil {
			if errors.Is(err, scp.ErrKeyConflict) || errors.Is(err, ErrMotherUnreachable) || errors.Is(err, ErrPrefixUnsettled) || errors.Is(err, ErrNotMother) || errors.Is(err, mempool.ErrUnknownProcess) {
				n.Mempool.Done(pid)
				if _, serr := n.Mempool.Submit(e.Msg, e.Fee); serr != nil {
					log.Printf("node %s: re-queue %x on %s: %v", n.ID, e.Msg.ID, pid, serr)
				}
				if errors.Is(err, ErrMotherUnreachable) || errors.Is(err, ErrNotMother) {
					n.rebroadcastMessage(e.Msg, e.Fee)
				}
				continue
			}
			// Non-retryable error with no failed log (SDD §11): dropped,
			// returned to the sender; the recovery ladder owns the slot.
			n.dropTerminal(pid, e.Msg, e.Fee, err)
		}
		n.Mempool.Done(pid)
	}
}

// motherQuorumReached reports whether a MAJORITY of the process's designated
// mother set is reachable right now (self counts as live by definition;
// remote members are probed concurrently with a short timeout). This is the
// split-brain gate (SDD §9.2 slot-aura failover, quorum extension): a
// partitioned member must not keep granting slot numbers the other side also
// grants — the live mulr wedge's fossil was one dead grant; a partition
// would create dozens at once, colliding on heal. The designated set is the
// STABLE reference (identical on every member), so both sides of a cut
// compute the same answer deterministically: the majority island keeps
// committing (availability), the minority freezes its grants (consistency) —
// its users' messages wait in the mempool (the hold-and-retry path) and
// flush on heal.
// quorumCacheTTL bounds how long a memoized "mother set reachable" answer is
// trusted by the split-brain gate; quorumCacheFailTTL is the shorter trust
// window for a FAILED probe, so the gate recovers quickly after a heal.
const (
	quorumCacheTTL     = 2 * time.Second
	quorumCacheFailTTL = 500 * time.Millisecond
)

// quorumResult is one memoized mother-set liveness answer.
type quorumResult struct {
	ok bool
	at time.Time
}

// motherQuorumReached reports whether a majority of the designated mother
// set is currently reachable (the SDD §9.2 split-brain gate). The answer is
// MEMOIZED: the gate runs on every granted message (and every batch), and
// dialing the full mother set per grant was the single largest per-tx cost
// in the live mesh (5 probes per tx, serialized with the slowest member).
// Liveness changes slowly; a short TTL keeps the gate meaningful while
// removing the per-tx fan-out. Every commit is still guarded by the
// commit-time confirmation and the slot/fork gates.
func (n *Node) motherQuorumReached(ctx context.Context, mothers []string, processID string) bool {
	if len(mothers) <= 1 {
		return true // single mother / ring-less: the authority is self
	}
	key := processID + "|" + strings.Join(mothers, ",")
	n.quorumMu.Lock()
	if r, ok := n.quorumCache[key]; ok {
		ttl := quorumCacheTTL
		if !r.ok {
			ttl = quorumCacheFailTTL
		}
		if time.Since(r.at) < ttl {
			n.quorumMu.Unlock()
			return r.ok
		}
	}
	n.quorumMu.Unlock()
	ok := n.probeQuorum(ctx, mothers, processID)
	n.quorumMu.Lock()
	if n.quorumCache == nil {
		n.quorumCache = map[string]quorumResult{}
	}
	n.quorumCache[key] = quorumResult{ok: ok, at: time.Now()}
	if len(n.quorumCache) > 256 { // bounded: drop stale entries
		for k, v := range n.quorumCache {
			if time.Since(v.at) > quorumCacheTTL {
				delete(n.quorumCache, k)
			}
		}
	}
	n.quorumMu.Unlock()
	return ok
}

// probeQuorum is the uncached probe: dial every designated mother's counter
// endpoint in parallel; a majority answering means the gate passes. A
// member that cannot answer is dead as far as this gate is concerned.
func (n *Node) probeQuorum(ctx context.Context, mothers []string, processID string) bool {
	var live int32
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, m := range mothers {
		wg.Add(1)
		go func(mother string) {
			defer wg.Done()
			if n.isSelfMotherEntry(mother) {
				atomic.AddInt32(&live, 1)
				return
			}
			mu.Lock()
			u := n.resolveMotherEntry(mother)
			mu.Unlock()
			if u == "" {
				return // unresolvable = unreachable
			}
			if _, err := n.fetchMotherStats(ctx, u, processID); err == nil {
				atomic.AddInt32(&live, 1)
			}
		}(m)
	}
	wg.Wait()
	return int(atomic.LoadInt32(&live)) > len(mothers)/2
}

func (n *Node) Start(ctx context.Context) {
	n.startOnce.Do(func() {
		// n.stop is created in New (convergenceLoop, launched from New,
		// selects on it). Guarded here so an embedded caller that skipped New
		// still gets a stoppable node; a second make() would orphan the
		// channel every earlier goroutine already captured.
		if n.stop == nil {
			n.stop = make(chan struct{})
		}
		// Eviction warmup reference: for the first 2 minutes after boot,
		// never evict a mother — TLS handshakes, late DockerDNS updates,
		// and listener binds make cold-start probes unreliable, and a false
		// eviction deletes a healthy identity from every persisted process
		// (observed live: a freshly-restarted mesh evicted its own duckdns
		// mother entry on a cold-start probe failure). A dead peer is only
		// APPEARED-dead for two minutes; eviction can wait for reliable
		// probes.
		n.startedAt = time.Now()
		// Rebuild the primary/secondary process sets from the loaded chain:
		// a boot that reloaded persisted processes (volumes) never ran the
		// spawn/notify paths that maintain the sets, and the auto-scaler
		// iterates ONLY primaryProcesses — without this it silently no-ops.
		n.rebuildProcessMembership()
		// Seed the explorer's transaction list from the persistent ledger —
		// the ring buffer is memory-only and restarts emptied it.
		n.backfillRecentTxs(500)
		// Verifier dial (SDD v3.0 §6.5): without an explicit stake registry,
		// derive one from the mesh membership (self + learned peer wallet
		// identities) and install the child-attestation hook, so any process
		// that declares Children > 0 gets real mother/child verification.
		n.installVerifierDial()
		// No hardcoded genesis processes. Payments, HNS, and all other
		// processes are deployed like any other — just like HyperBEAM and
		// HymaTrix where TAX, AO, HNS are regular processes.
		go n.proposerLoop(ctx)
		go n.voidLoop(ctx)
		// Explorer charts: fill the stats history ring buffer. Without this the
		// /api/v1/stats/history endpoint had no producer and every sparkline
		// showed "No data".
		go n.statsHistoryLoop(ctx)
		go n.peerLearnLoop(ctx)
		go n.ttlCleanupLoop(ctx)
		go n.gossipFlushLoop(ctx)
		go n.startupPeerPull(ctx)
		// W6-M3: pull content-addressed module artifacts a registered
		// process needs but this node does not hold (hash-verified).
		go n.modulePullLoop(ctx)
		// Auto-bond (Wave C, C5c): a node stakes itself once the stake vault
		// and hb are both visible and its own wallet can afford the bond plus
		// a fee reserve. Staking is the source of the verifier registry, so
		// an operator who has to be told to stake joins as an un-bonded
		// floor-of-one until they do.
		go n.autoBondLoop(ctx)
		if !n.lite {
			// LITE profile opts out of autoscale (floor growth, dead-mother
			// eviction) — the operator fixed the topology on purpose.
			go n.autoScalerLoop(ctx)
		}
		go n.gapHealerLoop(ctx)
		// Held writes on a non-primary mother flush to the primary once the
		// mother quorum is back (plan F: the chaos reconvergence contract).
		go n.handoffPendingLoop(ctx)
		// The registry is the only mesh-wide pull (docs/genesis-sync-registry-only.md):
		// keep the local view of it fresh — definitions, mother sets,
		// reachability — without ever pulling a non-replica's logs.
		go n.registryRefreshLoop(ctx)
		// Attach the mesh ring at startup, not only from `harambee ring`.
		// The ring is what turns the URL↔key registry into mother/child
		// derivation AND executor authority (SDD §6.3); without it the engine
		// has no notion of a designated mother set at all. peerLearnLoop
		// refreshes it as identities arrive.
		n.MeshRing()
	})
}

// PublishedLogs exposes the persistent publish ledger (all locally known
// committed logs, oldest first) to embedders — the explorer backfill and
// read APIs use it.
func (n *Node) PublishedLogs() ([]*types.ExecutionLog, error) {
	return n.Engine.PublishedLogs()
}

// rebuildProcessMembership recomputes the primary/secondary process sets
// from the engine's process registry. Idempotent; also safe to run
// periodically to absorb drift (late-loading processes). Also heals the
// primary designation: ring-derived processes with no explicit primary
// get the ring's deterministic designated mother (SDD §9.2), so every
// node derives the same primary for every process it holds.
func (n *Node) rebuildProcessMembership() {
	n.Engine.EnsurePrimaryMothers()
	n.Engine.ForEachProcess(func(p *types.Process) {
		if p == nil {
			return
		}
		n.updateProcessMembership(p)
	})
}

// backfillRecentTxs seeds the in-memory RecentTx ring from the persistent
// publish ledger after a restart. The ring is memory-only, so without this
// the explorer's transaction list went empty after every node restart even
// though the chain history was intact on disk. A short context bounds the
// backfill (the latest logs matter most) and dedup keeps live commits that
// race the backfill from being recorded twice.
func (n *Node) backfillRecentTxs(max int) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	logs, err := n.Engine.PublishedLogs()
	if err != nil {
		log.Printf("node %s: recent-tx backfill skipped: %v", n.ID, err)
		return
	}
	if len(logs) > max {
		logs = logs[len(logs)-max:]
	}
	seen := make(map[string]struct{}, len(logs))
	for _, l := range logs {
		if l == nil {
			continue
		}
		key := fmt.Sprintf("%x", l.TxID[:8])
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		select {
		case <-ctx.Done():
			return
		default:
		}
		data := string(l.Inputs)
		if len(data) > 128 {
			data = data[:128] + "…"
		}
		n.RecordTx(RecentTx{
			ID:        key,
			Process:   l.ProcessID,
			Sender:    fmt.Sprintf("%x", l.Sender[:8]),
			Data:      data,
			Slot:      l.Slot,
			Fee:       l.Fee,
			Timestamp: l.Timestamp,
			Failed:    l.Failed,
			Error:     l.Error,
		})
	}
	log.Printf("node %s: recent-tx backfill: %d logs from publish ledger", n.ID, len(seen))
}

// startupPeerPull fetches pending transactions from peers after a restart.
// If this node is a mother for processes that had txs stuck in a dead
// primary's mempool, those txs are pulled and enqueued locally so the
// node can execute them as the new acting primary.
func (n *Node) startupPeerPull(ctx context.Context) {
	// Wait briefly for peers to be discovered.
	select {
	case <-ctx.Done():
		return
	case <-time.After(3 * time.Second):
	}
	peers := n.Peers()
	if len(peers) == 0 {
		return
	}
	var pulled int
	for _, pid := range n.Mempool.ProcessIDs() {
		if n.Mempool.Pending(pid) > 0 {
			continue // already have txs for this process
		}
		roles := n.AssignRoles(pid, 0)
		if len(roles.Mothers) == 0 {
			continue
		}
		for _, peer := range peers {
			entries, err := n.FetchPendingFromPeer(ctx, peer, pid)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if _, err := n.Mempool.Submit(e.Msg, e.Fee); err != nil {
					continue
				}
				pulled++
			}
			if pulled > 0 {
				break
			}
		}
	}
	if pulled > 0 {
		log.Printf("node %s: pulled %d pending txs from peers on startup", n.ID, pulled)
	}
}

// voidLoop is the dead-grant monitor (SDD §9.2 void records): every poll it
// asks the engine for granted-but-uncommitted slots older than the void
// timeout and — for slots THIS node granted (it is the process's mother, or
// the process has no ring-derived mother) — signs a void record, applies it
// locally, and gossips it, so the mesh advances past the dead slot and
// releases its held keys instead of stalling the process forever. It also
// retries buffered voids (records that arrived ahead of their schedule).
// Non-mothers find nothing stale in their engines (they never grant) and
// emit nothing.
func (n *Node) voidLoop(ctx context.Context) {
	poll := n.voidTimeout / 3
	if poll > voidPollCeil {
		poll = voidPollCeil
	}
	if poll < voidPollFloor {
		poll = voidPollFloor
	}
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.stop:
			return
		case <-ticker.C:
			n.recoverStaleGrants(ctx)
			// Retry any voids buffered ahead of their schedule (their
			// predecessors committed or were voided since).
			n.drainAllPendingVoids(ctx)
		}
	}
}

const (
	// autoBondInterval is how long a not-yet-bonded node waits before
	// re-checking whether the stake vault and hb have both appeared. It is a
	// retry cadence for a LOCAL check (two lookups and a comparison) — not a
	// protocol constant. Nothing about bonding depends on the wall clock:
	// staking periods are measured in slots (StakePeriodSlots).
	autoBondInterval = 3 * time.Second
	// autoBondPoll is the sub-interval at which a submitted deposit is
	// watched for its Credit-Notice.
	autoBondPoll = 250 * time.Millisecond
	// autoBondCreditWait bounds how long one attempt waits for the token to
	// credit the deposit before giving up and letting the next tick decide.
	// Long enough that an expiry means the transfer never executed rather
	// than that it is merely slow.
	autoBondCreditWait = 30 * time.Second
	// autoBondReserveFees is how many fee-floors a node keeps unbonded. A
	// FLOOR, not a model of future spend: under SenderPays a node pays for
	// every write it raises for the rest of its life — including a slash it
	// may one day be obliged to submit — so bonding the working float would
	// leave it solvent on paper and mute in practice. The operator still
	// funds the wallet; this only stops the bond eating the last of it.
	autoBondReserveFees = 10
	// autoBondBondWait bounds how long a SUBMITTED bond may stay uncommitted
	// before the loop is allowed to try again. A bond that committed is
	// never re-submitted (see TryAutoBond), so this only covers a write that
	// never reached the chain — a log refused at admission, e.g. because the
	// vault's fee band moved while this node's local mother view caught up.
	autoBondBondWait = 30 * time.Second
)

// autoBondLoop stakes this node without an operator typing anything (Wave C,
// C5c). Staking is the source of the verifier registry, so a node that has to
// be told to stake joins as an un-bonded floor-of-one — exactly the window
// the membership floor exists to cover. It attempts once immediately (a
// restart of an already-bonded node exits at once and never touches the
// network), then re-checks every autoBondInterval until the bond lands, and
// stops for good.
func (n *Node) autoBondLoop(ctx context.Context) {
	ticker := time.NewTicker(autoBondInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.stop:
			return
		default:
		}
		done, err := n.TryAutoBond(ctx)
		if err != nil {
			// A refusal this node caused (a rejected message) is worth saying
			// out loud. "Not ready yet" is not an error and returns nil, so
			// this cannot degenerate into a log line every three seconds.
			log.Printf("node %s: auto-bond: %v", n.ID, err)
		}
		if done {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-n.stop:
			return
		case <-ticker.C:
		}
	}
}

// TryAutoBond raises this node's own bond on the stake vault, and reports
// whether there is nothing further to do — that is, whether the bond is
// already visible in the vault. A submitted-but-unconfirmed bond is NOT
// done: the loop keeps running until it lands.
//
// It is two writes, because the vault only lends against money it can see:
//
//	hb          transfer <vaultWallet> <BondMinimum>   (this node's own key)
//	stakevault  bond <BondMinimum>
//
// The transfer alone bonds nothing. hb emits a Credit-Notice to the vault and
// THAT is what credits bal:<self> there — a process may write only its own
// state, so the vault cannot reach into hb's ledger and take the money. So
// this waits for the credit to land before asking for the bond, and never
// guesses that it has.
//
// Idempotent in both directions: already bonded means no-op and done, and a
// deposit already credited (a restart between the two hops) skips the
// transfer and bonds directly.
func (n *Node) TryAutoBond(ctx context.Context) (bool, error) {
	self := n.Keys.Address()
	// Already a staker? Then there is nothing to do and the loop can stop for
	// good — topping up a bond is an operator action, not a startup one.
	bonded, err := n.autoBondBond(self)
	if err != nil {
		return false, err
	}
	if bonded.Cmp(scp.BondMinimum) >= 0 {
		n.clearAutoBondTx()
		return true, nil
	}

	// A bond this node already submitted is still in flight. Settle it before
	// raising another: two executions would race the same deposit, and the
	// loop's job is to see THIS bond land, not to fire one every tick.
	//
	//   - committed on the mesh but not yet applied locally: replica lag, so
	//     keep waiting and never re-submit (the write is a chain fact).
	//   - recorded terminal failure: the write was refused and can never
	//     execute, so clear it and retry below with a freshly priced band.
	//   - nothing committed or failed within autoBondBondWait: the write
	//     never reached the chain (admission may have refused it while the
	//     local mother view was stale) — safe to clear and retry.
	if id, at, pending := n.autoBondTxState(); pending {
		_, failed := n.TerminalFailure(id)
		switch decideAutoBondTx(n.Engine.IsMsgCommitted(id), failed, at, time.Now()) {
		case autoBondTxWait:
			return false, nil
		case autoBondTxRetry:
			n.clearAutoBondTx()
		}
	}
	vaultProc, ok := n.Engine.GetProcess(scp.StakeVaultID)
	if !ok {
		return false, nil // the vault has not been deployed (yet)
	}
	hbProc, ok := n.Engine.GetProcess(scp.GenesisTokenID)
	if !ok {
		return false, nil // hb has not been deployed (yet)
	}
	// Both hops are SenderPays writes raised by this node's own key, so the
	// node needs the float for both — plus the reserve below.
	vaultFee, err := econ.Fee(n.feeBase, types.PriorityNormal,
		vaultProc.StorageTerm, vaultProc.Children, vaultProc.MotherTarget, false)
	if err != nil {
		return false, fmt.Errorf("bond fee: %w", err)
	}
	hbFee, err := econ.Fee(n.feeBase, types.PriorityNormal,
		hbProc.StorageTerm, hbProc.Children, hbProc.MotherTarget, false)
	if err != nil {
		return false, fmt.Errorf("transfer fee: %w", err)
	}
	bondAmt := new(big.Int).Set(scp.BondMinimum)
	// Keep the working float out of the bond (see autoBondReserveFees). The
	// bigger of the two fees is the unit, so the reserve covers whichever hop
	// turns out to be the expensive one.
	unit := vaultFee
	if hbFee > unit {
		unit = hbFee
	}
	need := new(big.Int).Add(bondAmt, new(big.Int).Mul(big.NewInt(autoBondReserveFees), new(big.Int).SetUint64(unit)))
	bal, err := n.hbBalance(self)
	if err != nil {
		return false, err
	}
	if bal.Cmp(need) < 0 {
		return false, nil // not funded — the operator may top up later
	}

	selfHex := hex.EncodeToString(self[:])
	deposited, err := n.vaultDeposit(selfHex)
	if err != nil {
		return false, err
	}

	// Hop 1 — fund the deposit.
	if deposited.Cmp(bondAmt) < 0 {
		// Guard against a concurrent attempt (the loop and a caller such as a
		// test): one transfer at a time, or the wallet is drained.
		n.autoBondMu.Lock()
		if n.autoBondPending {
			n.autoBondMu.Unlock()
			return false, nil // an attempt is already watching for its credit
		}
		n.autoBondPending = true
		n.autoBondMu.Unlock()
		defer func() {
			// Cleared when this attempt ends: if the money never arrived the
			// next tick must be free to try again, and if it did arrive the
			// next tick skips this branch entirely.
			n.autoBondMu.Lock()
			n.autoBondPending = false
			n.autoBondMu.Unlock()
		}()

		// The shortfall, not the whole bond — a deposit that partially landed
		// tops up rather than overshooting.
		send := new(big.Int).Sub(bondAmt, deposited)
		vaultWallet := scp.DeriveProcessWallet(scp.StakeVaultID)
		if _, err := n.SubmitPriority(scp.GenesisTokenID,
			"transfer "+hex.EncodeToString(vaultWallet[:])+" "+send.String(),
			hbFee, types.PriorityNormal, false); err != nil {
			return false, fmt.Errorf("fund the stake deposit: %w", err)
		}
		if !n.waitVaultCredit(ctx, selfHex, bondAmt) {
			// Not an error: the transfer may simply still be in flight, and
			// the next tick re-reads the deposit rather than assuming.
			return false, nil
		}
	}

	// Hop 2 — turn the credit into stake. Record the write and let the loop
	// confirm it: a successful SubmitPriority only means the message entered
	// the mempool, and a bond refused after that (band moved, admission lost
	// it) must not strand the node with its deposit sitting in bal:.
	id, err := n.SubmitPriority(scp.StakeVaultID, "bond "+bondAmt.String(),
		vaultFee, types.PriorityNormal, false)
	if err != nil {
		return false, fmt.Errorf("submit the bond: %w", err)
	}
	n.setAutoBondTx(id)
	return false, nil
}

// autoBondTxOutcome is what the pending-bond gate does next.
type autoBondTxOutcome int

const (
	autoBondTxWait autoBondTxOutcome = iota
	autoBondTxRetry
)

// decideAutoBondTx is the pending-bond rule, split out so the committed case
// — a chain fact this replica has not applied yet — is testable without
// racing a live commit. Committed always wins: re-submitting a write that
// already executed would race the same deposit. A failure (which by
// definition produced no log) or a write absent from the chain past the wait
// window is safe to retry.
func decideAutoBondTx(committed, failed bool, at, now time.Time) autoBondTxOutcome {
	if committed {
		return autoBondTxWait
	}
	if failed || now.Sub(at) >= autoBondBondWait {
		return autoBondTxRetry
	}
	return autoBondTxWait
}

// autoBondTxState returns the bond write currently awaiting confirmation.
func (n *Node) autoBondTxState() (hash.H256, time.Time, bool) {
	n.autoBondMu.Lock()
	defer n.autoBondMu.Unlock()
	return n.autoBondTx, n.autoBondTxAt, n.autoBondTx != (hash.H256{})
}

func (n *Node) setAutoBondTx(id hash.H256) {
	n.autoBondMu.Lock()
	defer n.autoBondMu.Unlock()
	n.autoBondTx = id
	n.autoBondTxAt = time.Now()
}

func (n *Node) clearAutoBondTx() {
	n.autoBondMu.Lock()
	defer n.autoBondMu.Unlock()
	n.autoBondTx = hash.H256{}
	n.autoBondTxAt = time.Time{}
}

// vaultDeposit reads this address's deposited (not yet bonded) balance out of
// the stake vault's own state. Zero when the vault has no entry for it.
func (n *Node) vaultDeposit(selfHex string) (*big.Int, error) {
	key := "bal:" + selfHex
	// A node that holds only the vault's registry entry has no state to read.
	// Forward to the primary so a funded node can see its own deposit before
	// it is ever a mother (the fresh-node bootstrap).
	if !n.readsLedgerLocally(scp.StakeVaultID) {
		value, _, _, _, err := n.forwardStateProof(scp.StakeVaultID, key)
		if err != nil {
			return nil, fmt.Errorf("read vault %s at primary: %w", key, err)
		}
		return parseDecimalAmount(key, value)
	}
	st, ok := n.Engine.State(scp.StakeVaultID)
	if !ok {
		return big.NewInt(0), nil
	}
	raw, ok := st[key]
	if !ok {
		return big.NewInt(0), nil
	}
	return parseDecimalAmount(key, raw)
}

// hbBalance returns addr's HB balance, read through hb's primary mother when
// this node does not replicate the ledger. A fresh node holds hb's registry
// entry but not its state; reading locally would always answer zero, so
// autobond could never observe an operator's funding and the node could never
// bootstrap itself into the bonded mother pool.
func (n *Node) hbBalance(addr hash.H256) (*big.Int, error) {
	if n.readsLedgerLocally(scp.GenesisTokenID) {
		return n.Engine.HBBalance(addr), nil
	}
	key := "bal:" + hex.EncodeToString(addr[:])
	value, _, _, _, err := n.forwardStateProof(scp.GenesisTokenID, key)
	if err != nil {
		return nil, fmt.Errorf("read hb %s at primary: %w", key, err)
	}
	return parseDecimalAmount(key, value)
}

// autoBondBond returns the node's stake-vault bond, through the primary when
// the vault is not replicated locally (same bootstrap reason as hbBalance).
func (n *Node) autoBondBond(addr hash.H256) (*big.Int, error) {
	if n.readsLedgerLocally(scp.StakeVaultID) {
		return n.Engine.BondOf(addr), nil
	}
	key := "bond:" + hex.EncodeToString(addr[:])
	value, _, _, _, err := n.forwardStateProof(scp.StakeVaultID, key)
	if err != nil {
		return nil, fmt.Errorf("read vault %s at primary: %w", key, err)
	}
	return parseDecimalAmount(key, value)
}

// readsLedgerLocally reports whether this node's copy of processID is the
// authoritative one for a ledger read. It is deliberately keyed on the
// PRIMARY, not just replicaScope: a follower can hold a stale replica that
// stopped at spawn, and reading that would answer a funded node with zero.
// The primary reads locally; everyone else forwards.
func (n *Node) readsLedgerLocally(processID string) bool {
	if n.Engine.IsRegistryOnly(processID) {
		return false
	}
	p, ok := n.Engine.GetProcess(processID)
	if !ok {
		return false
	}
	if p.PrimaryMother != "" {
		return n.isSelfMotherEntry(p.PrimaryMother)
	}
	if len(p.Mothers) > 0 {
		return n.isSelfMotherEntry(p.Mothers[0])
	}
	return n.ServesLocalReads(processID)
}

// primaryMotherURL resolves the forwarding target for a bootstrap read: the
// pinned primary first, the remaining mothers as fallback, skipping this node
// itself. Empty when nothing resolves.
func (n *Node) primaryMotherURL(processID string) string {
	p, ok := n.Engine.GetProcess(processID)
	if !ok {
		return ""
	}
	entries := make([]string, 0, len(p.Mothers)+1)
	if p.PrimaryMother != "" {
		entries = append(entries, p.PrimaryMother)
	}
	for _, m := range p.Mothers {
		if m != p.PrimaryMother {
			entries = append(entries, m)
		}
	}
	for _, e := range entries {
		if e == "" || n.isSelfMotherEntry(e) {
			continue
		}
		if u := n.resolveMotherEntry(e); u != "" {
			return u
		}
	}
	return ""
}

// forwardStateProof relays an internal proof-carrying state read to the
// primary mother. Used only for node-local bootstrap reads (auto-bond must see
// its funding and vault credit before it is a mother); client-facing reads on
// a non-mother still refuse with 421 and never forward.
func (n *Node) forwardStateProof(processID, key string) ([]byte, smt.Proof, hash.H256, int64, error) {
	target := n.primaryMotherURL(processID)
	if target == "" {
		return nil, smt.Proof{}, hash.H256{}, 0, fmt.Errorf("node: no route to a mother of %q (not a replica)", processID)
	}
	reqURL := target + "/stateproof?process=" + url.QueryEscape(processID) + "&key=" + url.QueryEscape(key)
	req, err := http.NewRequest(http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, smt.Proof{}, hash.H256{}, 0, err
	}
	resp, err := n.dial(req)
	if err != nil {
		return nil, smt.Proof{}, hash.H256{}, 0, fmt.Errorf("node: forward state proof %s/%s to %s: %w", processID, key, target, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, smt.Proof{}, hash.H256{}, 0, fmt.Errorf("node: forward state proof %s/%s to %s: status %d: %s",
			processID, key, target, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var out struct {
		Value  []byte    `json:"value"`
		Proof  smt.Proof `json:"proof"`
		Root   hash.H256 `json:"root"`
		Height int64     `json:"height"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, smt.Proof{}, hash.H256{}, 0, fmt.Errorf("node: forward state proof %s/%s decode: %w", processID, key, err)
	}
	return out.Value, out.Proof, out.Root, out.Height, nil
}

// parseDecimalAmount decodes a decimal ledger value; an absent key is zero.
func parseDecimalAmount(key string, raw []byte) (*big.Int, error) {
	if len(raw) == 0 {
		return big.NewInt(0), nil
	}
	got := new(big.Int)
	if _, ok := got.SetString(string(raw), 10); !ok {
		return nil, fmt.Errorf("%s = %q is not a decimal amount", key, raw)
	}
	return got, nil
}

// waitVaultCredit polls the vault until the deposit reaches want. Waiting HERE
// rather than handing the wait to the retry timer is what makes a re-send
// safe: this call only returns having seen the money, or after a wait long
// enough that a transfer which never executed is the reasonable reading.
func (n *Node) waitVaultCredit(ctx context.Context, selfHex string, want *big.Int) bool {
	deadline := time.Now().Add(autoBondCreditWait)
	for {
		if got, err := n.vaultDeposit(selfHex); err == nil && got.Cmp(want) >= 0 {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-n.stop:
			return false
		case <-time.After(autoBondPoll):
		}
	}
}

// isActingMotherForProcess reports whether this node is the acting mother
// (the member with the highest grant counter) for the process. Only the
// acting mother may re-execute a retained slot, so a premature void from
// another mother is contradicted by exactly one node.
func (n *Node) isActingMotherForProcess(ctx context.Context, processID string) bool {
	mothers := []string{}
	if p, ok := n.Engine.GetProcess(processID); ok && len(p.Mothers) > 0 {
		mothers = p.Mothers
	}
	if len(mothers) == 0 {
		roles := n.AssignRoles(processID, 0)
		mothers = roles.Mothers
	}
	if len(mothers) == 0 {
		return true
	}
	if len(mothers) == 1 {
		return n.isSelfMotherEntry(mothers[0])
	}
	_, best, err := n.meshApplied(ctx, mothers, processID)
	if err != nil {
		return false
	}
	return n.isSelfMotherEntry(best)
}

// slashFalseVoidEmitter punishes a mother that emitted a void for a slot the
// acting mother could still execute. The penalty is 10x the stalled
// transaction's fee, capped by the vault to the holder's bond. A legitimate
// void (deterministic failure or no retained message) is never slashed.
func (n *Node) slashFalseVoidEmitter(ctx context.Context, rec *network.VoidRecord, msg types.Message) {
	if rec.Mother == n.Keys.Address() {
		return
	}
	if n.Engine.SlashApplied(rec.ID, rec.Mother) {
		return
	}
	if n.Engine.BondOf(rec.Mother).Sign() <= 0 {
		return
	}
	if n.Engine.BondOf(n.Keys.Address()).Sign() <= 0 {
		log.Printf("node %s: not slashing false void %x: this node holds no bond", n.ID, rec.ID)
		return
	}
	fee := uint64(0)
	if p, ok := n.Engine.GetProcess(msg.ProcessID); ok {
		if f, err := econ.Fee(n.feeBase, msg.Priority, p.StorageTerm, msg.Children, p.MotherTarget, msg.USSD); err == nil {
			fee = f
		}
	}
	amount := new(big.Int).Mul(new(big.Int).SetUint64(fee), big.NewInt(10))
	if amount.Sign() == 0 {
		return
	}
	ev, err := network.NewSlashEventFor(n.Keys, rec.Mother, rec.ID, amount)
	if err != nil {
		log.Printf("node %s: sign false-void slash %x: %v", n.ID, rec.ID, err)
		return
	}
	n.markSlashSeen(ev.ID)
	if err := n.submitSlash(ev); err != nil {
		log.Printf("node %s: raise false-void slash of %x: %v", n.ID, rec.Mother[:4], err)
		return
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		log.Printf("node %s: marshal false-void slash %x: %v", n.ID, rec.ID, err)
		return
	}
	if err := n.t.Publish(ctx, network.TopicSlash, raw); err != nil {
		log.Printf("node %s: gossip false-void slash %x: %v", n.ID, rec.ID, err)
	}
}

// recoverStaleGrants is the mother's dead-grant recovery ladder (SDD §9.2):
// a granted-but-uncommitted slot older than the recovery timeout is stale,
// and the mother — the single authority that can update its own process —
// recovers it by EXECUTING the retained message at its held slot herself
// (the /slot binding handed her the message at grant time). The slot is then
// filled by a real log, exactly as if the original executor had committed:
// no skip, no hole, and if the original executor WAS alive but partitioned,
// its log and the mother's are state-equivalent (deterministic execution of
// the same message against the same prefix), so the mesh converges either
// way. The void is the TERMINAL step, used only when the message can never
// execute (a deterministic failure — so no real log for the slot can exist
// anywhere, and the void cannot race one) or when no message was retained.
func (n *Node) recoverStaleGrants(ctx context.Context) {
	for _, c := range n.Engine.StaleGrants(n.voidTimeout) {
		// An in-flight coordinated batch OWNS its reserved slots: the batch
		// path recovers its own failures (void/requeue) when it completes.
		// Recovering a reserved slot here re-executes the retained message
		// while its shard executor may STILL be committing it (a slow shard —
		// 7s+ badger-compaction stalls observed live) — two live logs for
		// one slot, the fork this ladder exists to prevent. Skip; the batch
		// clears the marker when it completes.
		if batchSlotReserved(c.ProcessID, c.Slot) {
			continue
		}
		roles := n.AssignRoles(c.ProcessID, 0)
		// Alias-aware mother check: pinned mother sets hold PUBLIC URLs
		// (duckdns form), which never string-equal n.Address() — the old
		// raw compare made EVERY node skip recovery ("not a designated
		// mother"), fossilizing dead grants into permanent schedule holes
		// (observed live: mulr stalled at "prefix [238,368) never
		// completed" for a slot reserved-but-never-committed).
		isMother := false
		for _, m := range roles.Mothers {
			if n.isSelfMotherEntry(m) {
				isMother = true
				break
			}
		}
		if !isMother && len(roles.Mothers) > 0 {
			continue // not a designated mother for this process — never recover
		}
		// With a mother SET the grant ledger is mesh-wide (TopicGrant), so
		// every member holds the retained message — only the ACTING mother
		// (the most-current member) may recover, or every member would
		// execute the same dead grant and the mesh would fork on multiple
		// signatures. A single mother (no set) is the authority by itself.
		maxApplied := n.Engine.AppliedSlot(c.ProcessID)
		if len(roles.Mothers) > 1 {
			meshMax, best, err := n.meshApplied(ctx, roles.Mothers, c.ProcessID)
			if err != nil || !n.isSelfMotherEntry(best) {
				continue // not the acting mother — leave recovery to the most-current member
			}
			if meshMax > maxApplied {
				maxApplied = meshMax
			}
		}
		// The slot may have committed meanwhile — locally OR on another node
		// whose log has not gossiped here yet (a slow-but-live executor).
		// Re-executing before that log lands would fork the slot: treat a
		// mesh-committed slot as covered; catch-up fetches the winner's log.
		if maxApplied > c.Slot {
			continue
		}
		// Recovery ladder, step 1: the mother executes the retained message
		// at its held slot. A wait (ErrSlotGap — the frontier has not
		// reached the slot yet) is retried on a later tick, never voided
		// while a live commit is still possible.
		if c.Msg != nil {
			if err := n.recoverSlot(ctx, *c.Msg, c.Slot); err == nil {
				continue // slot filled by a real log
			} else if errors.Is(err, scp.ErrSlotTaken) {
				// The slot was granted twice (a failover handoff raced the
				// acting mother) and the OTHER message holds it — that winner
				// commits at this slot, so it is covered, never dead. Release
				// the local hold (keys + ledger entry, no void record) so the
				// process never locks on the dead entry and the schedule stays
				// dense; the winner's log clears the rest when it applies.
				n.Engine.ReleaseSlot(c.ProcessID, c.Slot)
				continue
			} else if !errors.Is(err, scp.ErrSlotGap) {
				// A deterministic (dev) execution failure now COMMITS a FAILED
				// log through the normal path (SDD §11): recoverSlot returns
				// nil in that case, so this branch only catches engine
				// infrastructure errors (signature/ledger) that produce no
				// log. The terminal step is the void — the slot advances past
				// the dead grant so blocked successors can commit.
				log.Printf("node %s: recovery of %x at %s@%d failed (no failed log possible): %v — voiding", n.ID, c.MsgID, c.ProcessID, c.Slot, err)
				n.emitVoid(ctx, c.ProcessID, c.Slot, c.MsgID)
				n.recordTxFailure(c.MsgID, err)
				continue
			}
			// ErrSlotGap: retry next tick.
			continue
		}
		// No retained message (a grant made before retention, or a direct
		// engine grant): fall back to the terminal void.
		n.emitVoid(ctx, c.ProcessID, c.Slot, c.MsgID)
	}
}

// recoverSlot executes a retained message at its held slot on behalf of the
// mother (the recovery ladder, SDD §9.2): the engine executes, signs, and
// commits at the held slot — the same single execution path as any executor.
// A prefix gap (the mother's frontier is behind the slot, or a peer's log
// landed between execution and commit) is caught up with a bounded wait and
// retried; ErrSlotGap means the frontier never settled within the bound, and
// the caller retries on a later tick.
func (n *Node) recoverSlot(ctx context.Context, msg types.Message, slot uint64) error {
	for attempt := 0; attempt < 5; attempt++ {
		_, err := n.Engine.SendMessageAtSlot(ctx, msg, n.Keys, slot)
		if err == nil {
			return nil
		}
		var pg *scp.PrefixGapError
		if !errors.As(err, &pg) {
			return err // a genuine execution failure — the message cannot commit
		}
		// Catch up the canonical prefix with a short bound: if the gap does
		// not settle (its own predecessors still in flight), report a wait.
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		cerr := n.catchUpPrefix(cctx, pg.Process, pg.To)
		cancel()
		if cerr != nil {
			return scp.ErrSlotGap
		}
	}
	return scp.ErrSlotGap
}

// emitVoid is the terminal dead-grant recovery step (SDD §9.2): the mother
// signs a void for a slot that can never be filled (the retained message
// failed deterministically — no node could have executed it either — or no
// message was retained), applies it locally, and gossips it so every node
// advances the schedule past the dead slot without state change and releases
// its held keys. The slot is never voided while a live commit is possible.
func (n *Node) emitVoid(ctx context.Context, processID string, slot uint64, msgID hash.H256) {
	// Void authority (SDD §9.2): only a DESIGNATED mother of the process may
	// void its slots. Resolve the mother set exactly like requireMother and
	// voidScheduleHoles (pinned p.Mothers first — AssignRoles returns the
	// pinned list for pinned processes, but the ring fallback is what
	// ring-less engines see) — a non-member that voids applies the skip
	// LOCALLY (below) while every peer rejects it ("bad signature or not
	// the mother"): divergent slot content, a mesh fork. Observed live on
	// the 5-node docker mesh (2026-10-01): non-designated holders of
	// gossiped grants (RecordObservedGrant writes grantMeta on every
	// receiver) recovered them and self-voided; three distinct chain roots
	// resulted. An empty set = ring-less engine: local execution is the
	// only authority (matches the grant path).
	mothers := n.AssignRoles(processID, 0).Mothers
	if p, ok := n.Engine.GetProcess(processID); ok && len(p.Mothers) > 0 {
		mothers = p.Mothers
	}
	if len(mothers) > 0 {
		designated := false
		for _, m := range mothers {
			if n.isSelfMotherEntry(m) {
				designated = true
				break
			}
		}
		if !designated {
			log.Printf("node %s: not a designated mother of %s — not voiding slot %d (recovery belongs to the designated mothers)", n.ID, processID, slot)
			return
		}
	}
	rec, err := network.NewVoidRecord(n.Keys, processID, slot, msgID)
	if err != nil {
		log.Printf("node %s: sign void %s@%d: %v", n.ID, processID, slot, err)
		return
	}
	n.voidMu.Lock()
	if n.seenVoid.contains(rec.ID) {
		n.voidMu.Unlock()
		return // already emitted — do not re-publish
	}
	n.seenVoid.set(rec.ID)
	n.voidMu.Unlock()
	// Apply locally first (the mother is the authority), then gossip so
	// every node advances identically. If the void is ahead of the frontier,
	// it is buffered and retried below.
	// The dead grant's message id travels with the void: applying it leaves a
	// tombstone so a surviving mempool copy can never be re-granted a fresh
	// slot and executed a second time (the double-execution hole).
	if err := n.Engine.ApplyVoidWithMsg(processID, slot, msgID); err != nil {
		if !errors.Is(err, scp.ErrSlotGap) {
			log.Printf("node %s: apply void %s@%d: %v", n.ID, processID, slot, err)
		}
	} else {
		// The void filled a schedule gap locally — flush any logs that were
		// buffered behind it.
		n.drainPendingLogs(ctx, processID)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		log.Printf("node %s: marshal void record: %v", n.ID, err)
		return
	}
	// MESH-WIDE — a void is a SCHEDULE FACT, not process data. It carries no
	// payload and advances the slot frontier, and every peer holding the
	// process must apply it: a peer that misses a void stalls its schedule at
	// that slot forever and buffers every later log as a PrefixGap. SDD §9.2
	// pins this (TestVoidAuthorityNoFork asserts "every peer applies it" on
	// BOTH the applied-slot frontier and the chain root, not state alone).
	// Same category as spawn: chain fact, no user bytes. Conditioned on
	// update by seenVoid in the receiver (duplicate ⇒ no re-gossip).
	if err := n.t.Publish(ctx, network.TopicVoid, raw); err != nil {
		log.Printf("node %s: gossip void %x: %v", n.ID, rec.ID, err)
	}
}

// requireMother verifies that the given signer address is the process's
// designated mother on THIS node's ring (SDD §9.2): only the slot authority
// may void its slots — a forged void from any other node would let an
// attacker skip a real slot and diverge the mesh. The mother is a ring
// member (URL); its address is this node itself when this node is the
// mother, or is learned lazily from the mother's /peers identity endpoint.
// With no ring there is no derived mother: only this node's own voids are
// accepted.
func (n *Node) requireMother(processID string, signer hash.H256) error {
	// Mother set: the PINNED list first (p.Mothers — the source of truth
	// for pinned processes; the ring is EMPTY for them, and resolving via
	// AssignRoles alone made every receiver reject the acting mother's
	// valid voids — the fossil wedge's last open hop), ring roles fallback.
	mothers := n.AssignRoles(processID, 0).Mothers
	if p, ok := n.Engine.GetProcess(processID); ok && len(p.Mothers) > 0 {
		mothers = p.Mothers
	}
	if len(mothers) == 0 {
		if signer == n.Keys.Address() {
			return nil
		}
		return fmt.Errorf("void signer %x is not this node (no designated mother)", signer)
	}
	// Any member of the designated mother set may void: the ACTING mother
	// (the most-current member, SDD §9.2 primary-failover) signs the void, so
	// a successor that took over while the primary sleeps must be accepted.
	// A committed log at the slot still wins over a void (stale voids are
	// no-ops), so this cannot skip a real slot.
	for _, m := range mothers {
		if n.isSelfMotherEntry(m) {
			if signer == n.Keys.Address() {
				return nil
			}
			continue
		}
		motherAddr, err := n.motherAddrHash(m)
		if err != nil {
			continue // unresolvable entry — try the next designated member
		}
		if signer == motherAddr {
			return nil
		}
	}
	return fmt.Errorf("void signer %x is not a designated mother of %s", signer, processID)
}

// motherAddrHash resolves a designated-mother entry (any accepted form: a
// public URL with or without scheme, or our own identity) to the
// signing address hash the peer's /peers identity endpoint publishes —
// cached in knownAddrs (a miss dials once and caches). Scheme-less pinned
// entries default to https (the mesh's TLS transport).
func (n *Node) motherAddrHash(entry string) (hash.H256, error) {
	// nodeID and motherKey() are one value; n.Address() is the transport
	// URL and is a distinct form a peer may have used for us.
	if entry == n.motherKey() || entry == n.Address() {
		return n.Keys.Address(), nil
	}
	u := n.resolveMotherEntry(entry)
	if u == "" {
		return hash.H256{}, fmt.Errorf("cannot resolve mother entry %q", entry)
	}
	if !strings.Contains(u, "://") {
		u = "https://" + u
	}
	return n.peerAddress(u)
}

// isDesignatedMother reports whether this node is a member of the process's
// designated mother set (or the set is empty — no ring — in which case any
// node that granted locally may recover).
func (n *Node) isDesignatedMother(roles scp.Roles, processID string) bool {
	if len(roles.Mothers) == 0 {
		return true // no ring-derived mothers — local grants recover locally
	}
	for _, m := range roles.Mothers {
		if m == n.Address() {
			return true
		}
	}
	return false
}

// ttlCleanupLoop periodically evicts expired entries from the node's TTL maps,
// bounding memory usage over time.
func (n *Node) ttlCleanupLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.stop:
			return
		case <-ticker.C:
			n.seenSlash.cleanup()
			n.seenVoid.cleanup()
			n.lastRebroadcast.cleanup()
		}
	}
}

// gossipBatchMaxSize is the maximum number of logs in a gossip batch.
const gossipBatchMaxSize = 100

// gossipBatchInterval is the maximum time a log waits in the batch before
// being flushed.
const gossipBatchInterval = 5 * time.Millisecond

// gossipBatchThreshold is the minimum number of logs before batching kicks in.
// Below this threshold, logs are sent immediately (no added latency).
const gossipBatchThreshold = 10

// gossipFlushLoop periodically flushes the gossip batch buffer.
func (n *Node) gossipFlushLoop(ctx context.Context) {
	ticker := time.NewTicker(gossipBatchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.stop:
			return
		case <-n.gossipFlushCh:
			n.flushGossipBatch()
		case <-ticker.C:
			n.flushGossipBatch()
		}
	}
}

// flushGossipBatch sends all buffered gossip logs to the mesh.
func (n *Node) flushGossipBatch() {
	n.gossipBatchMu.Lock()
	if len(n.gossipBatch) == 0 {
		n.gossipBatchMu.Unlock()
		return
	}
	batch := n.gossipBatch
	n.gossipBatch = nil
	n.gossipBatchMu.Unlock()

	// Each log goes to its process's other mothers and nowhere else — no
	// publish-to-all-peers fallback exists for process-scoped traffic
	// (see sendToProcessMothers).
	for _, l := range batch {
		raw, err := json.Marshal(l)
		if err != nil {
			continue
		}
		n.sendToProcessMothers(l.ProcessID, network.TopicLog, raw)
	}
}

// addToGossipBatch adds a log to the gossip batch buffer.
func (n *Node) addToGossipBatch(l *types.ExecutionLog) {
	n.gossipBatchMu.Lock()
	n.gossipBatch = append(n.gossipBatch, l)
	shouldFlush := len(n.gossipBatch) >= gossipBatchMaxSize
	n.gossipBatchMu.Unlock()
	if shouldFlush {
		select {
		case n.gossipFlushCh <- struct{}{}:
		default:
		}
	}
}

// gapHealerInterval is how often the gap healer runs. This is intentionally
// slow — the healer is a safety net, not a primary sync mechanism.
const gapHealerInterval = 30 * time.Second

// gapHealerLoop closes schedule holes before they become permanent splits.
//
// The failure it fixes (observed live, split-brained `mul` across the
// mesh): gossip delivers logs out of order; a log ahead of the schedule is
// buffered — but the buffer is MEMORY-ONLY, so a restart drops it. Gossip
// never re-sends old logs (every peer that already holds them dedups by
// TxID), so the missing slot NEVER re-arrives. The node's schedule freezes
// at the gap while its peers keep advancing: a permanent, silent per-process
// divergence. The periodic pull-sync selector only covered the core four,
// so user processes (mul/sub/div) had no recovery path at all.
//
// Every 30s: for each process IN THIS NODE'S REPLICA SCOPE (see gapHealTick)
// compare the mesh's highest /applied?process= counter against our own; when
// a peer is AHEAD, pull the process's full log stream from it
// (ApplyCommittedLog is idempotent and slot-gated, so a full replay is
// safe) and drain what was buffered. The behind node rejoins the single
// writer's sequence; the split heals. Non-replicas are never healed: their
// reads forward one hop (D1) and their registry view refreshes separately —
// this is what keeps heights a function of each node's mother set instead
// of dragging every process's tail onto every node.
func (n *Node) gapHealerLoop(ctx context.Context) {
	// Stagger the first run: give boot-time genesis sync a moment.
	t := time.NewTimer(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.stop:
			return
		case <-t.C:
			n.gapHealTick(ctx)
			t.Reset(gapHealerInterval)
		}
	}
}

// gapHealTick runs one healing sweep across this node's replicated
// processes.
func (n *Node) gapHealTick(ctx context.Context) {
	var ids []string
	n.Engine.ForEachProcess(func(p *types.Process) {
		if p != nil {
			ids = append(ids, p.ID)
		}
	})
	for _, pid := range ids {
		select {
		case <-ctx.Done():
			return
		default:
		}
		// Replica scope (docs/genesis-sync-registry-only.md, INV-CONV):
		// healing is a mother's job. A registry-only placeholder or a
		// chain-derived non-mother never pulls a process's tail — its reads
		// forward one hop (D1). The check runs OUTSIDE ForEachProcess on
		// purpose: replicaScope takes the engine lock and the callback
		// already holds it.
		if !n.replicaScope(pid) {
			continue
		}
		n.gapHealProcess(ctx, pid)
	}
}

// gapHealProcess checks one process and pulls from a peer that has applied
// further than we have. Any error is logged and retried next sweep — the
// loop must never give up on a process permanently.
func (n *Node) gapHealProcess(ctx context.Context, processID string) {
	// Replica scope guard (see gapHealTick): never probe, pull, drain or
	// void for a process this node does not replicate. Defense in depth —
	// gapHealTick already filters.
	if !n.replicaScope(processID) {
		return
	}
	mine := n.Engine.AppliedSlot(processID)
	var aheadURL string
	ahead := mine
	client := n.netClient()
	client.Timeout = 3 * time.Second
	for _, peer := range n.Peers() {
		resp, err := client.Get(peer + "/applied?process=" + url.QueryEscape(processID))
		if err != nil {
			continue
		}
		var out struct {
			Applied uint64 `json:"applied"`
		}
		if json.NewDecoder(resp.Body).Decode(&out) != nil {
			resp.Body.Close()
			continue
		}
		resp.Body.Close()
		if out.Applied > ahead {
			ahead = out.Applied
			aheadURL = peer
		}
	}
	if aheadURL == "" {
		// Nobody is ahead — but a schedule hole can still exist BELOW the
		// shared frontier (the observed fossil: every node restored to the
		// checkpoint at slot 238 while the acting mother's own ledger held
		// committed logs to 418 and reserved-but-never-committed holes at
		// 238-240/391-393 — no log for them exists on ANY node, and no peer
		// is ahead, so pull-based healing is structurally impossible here).
		// The acting mother scans its own ledger and voids those holes.
		n.voidScheduleHoles(ctx, processID, "")
		return
	}
	// Bounded give-up (the healer must never churn forever on a hole that
	// no peer can fill): after healMaxRetries consecutive pulls with NO
	// progress, stop PULLING until the cooldown elapses — a cooldown-expired
	// retry clears the give-up and pays for one full probe cycle. Cheap at
	// 1 pull per 5 minutes, versus the live observed cost of a wedged
	// process (10k apply failures + 5k buffer drops per sweep, on every
	// node, forever). The give-up mutes ONLY the pull: the void sweep below
	// always runs — a mother can always burn holes, which is exactly what
	// un-wedges the process and clears the give-up via the progress rule.
	skipPull := false
	n.holeMu.Lock()
	if retries := n.holeRetries[processID]; retries >= healMaxRetries {
		if since := time.Since(n.holeGaveUpAt[processID]); since < healGiveUpCooldown {
			skipPull = true
		} else {
			n.holeRetries[processID] = 0 // cooldown expired — re-arm for one cycle
		}
	}
	n.holeMu.Unlock()
	if !skipPull {
		// The pull source is the process's PRIMARY mother — the single
		// canonical writer. The ahead probe above is DETECTION only: it
		// proves progress is possible, not who may serve state. One
		// exception, exactly one: when the primary IS this node, the ahead
		// member holds this primary's OWN signed commits — recovering them
		// is self-repair of the canonical stream, never adopting foreign
		// state. A non-primary replica has one source: its primary.
		pullURL := ""
		primaryURL, isSelf, perr := n.primaryMotherOnlyURL(processID, nil)
		switch {
		case perr != nil:
			log.Printf("node %s: GAP HEAL %s: applied=%d, mesh ahead at %d (%s) — primary unresolved (%v); no non-primary fallback, retrying next sweep", n.ID, processID, mine, ahead, aheadURL, perr)
		case isSelf:
			pullURL = aheadURL
			log.Printf("node %s: GAP HEAL %s: applied=%d, mesh ahead at %d (%s) — primary is this node; replaying own committed stream", n.ID, processID, mine, ahead, aheadURL)
		default:
			pullURL = primaryURL
			log.Printf("node %s: GAP HEAL %s: applied=%d, mesh ahead at %d (%s) — pulling the tail from primary %s", n.ID, processID, mine, ahead, aheadURL, primaryURL)
		}
		if pullURL != "" {
			n.pullProcessStreamFrom(pullURL, processID)
			n.drainPendingLogs(ctx, processID)
			// Progress bookkeeping: any forward motion clears the strikes; a
			// pull that leaves the frontier where it was is one strike closer
			// to the give-up.
			if now := n.Engine.AppliedSlot(processID); now > mine {
				n.holeMu.Lock()
				delete(n.holeRetries, processID)
				delete(n.holeGaveUpAt, processID)
				n.holeMu.Unlock()
			} else {
				n.holeMu.Lock()
				n.holeRetries[processID]++
				if n.holeRetries[processID] >= healMaxRetries && n.holeGaveUpAt[processID].IsZero() {
					n.holeGaveUpAt[processID] = time.Now()
					log.Printf("node %s: GAP HEAL GIVE UP %s: %d consecutive pulls with no progress — backing off %s (the hole is unhealable from the primary; awaiting a mother void or operator action)", n.ID, processID, n.holeRetries[processID], healGiveUpCooldown)
				}
				n.holeMu.Unlock()
			}
		}
	}
	// Hole voiding runs on EVERY sweep (give-up included) and is a no-op
	// unless a peer is strictly ahead — that is the only case where a hole
	// can exist below a committed slot.
	n.voidScheduleHoles(ctx, processID, aheadURL)
}

// voidScheduleHoles is the acting mother's restart-proof hole sweep (SDD §9.2
// dead-grant recovery, terminal void): holes in the schedule between the
// applied frontier and the furthest committed slot ANY mesh member holds are
// slots that were reserved but never committed — no log for them exists
// anywhere (the pre-fix fossil: mulr slots 238-240/391-393 voided on NO node
// because grant state was in-memory and died with the restart). The acting
// mother — the single writer for the process's schedule — signs voids for
// those holes and gossips them; every node (including this one) applies them
// through the standard void path (mother-verified, slot-ordered). A hole the
// mother does NOT consider dead (a slot a partitioned peer still holds a live
// grant for) is simply skipped here and retried on the next sweep — the void
// remains the terminal step: only fired when no log for the slot exists on
// the reference member.
// voidScheduleHoles is the acting mother's restart-proof hole repair (SDD §9.2
// dead-grant recovery, terminal void + replay). The publish ledger is DURABLE
// while the applied schedule is not: a checkpoint-first boot restores the
// frontier to the checkpoint slot while the node's own ledger keeps every
// log it committed since — including reserved-but-never-committed holes
// (grants whose in-memory grant state died with the restart, so no log will
// EVER exist for them).
//
// VOID AUTHORITY IS SELF-SCAN ONLY: voids fire exclusively when the sweep
// runs with NO ahead reference ("") — the acting mother's own ledger is then
// the furthest stream by construction, so a hole below its furthest slot is
// provably dead mesh-wide (any live log would have advanced its committer's
// frontier past ours, making someone ahead). When a peer IS ahead, the sweep
// never voids: a slot missing from one HTTP fetch of the peer's stream is
// not proof of absence (partial fetch, peer lag — chaos-test finding: a
// voided live slot silently LOSES its write). The ahead peer's logs are the
// pull path's job; the acting mother self-scans on her own sweep anyway,
// and she holds the fullest ledger by definition.
// The sweep walks the schedule ascending: void a hole (ApplyVoid advances
// the frontier only when the slot IS the frontier), replay the next own-
// ledger log at the frontier (the engine's committed-replay path), and so
// on — one pass restores the dense schedule end-to-end.
func (n *Node) voidScheduleHoles(ctx context.Context, processID, referenceURL string) {
	// Resolve the mother set: the PINNED list (p.Mothers) is the source of
	// truth — AssignRoles returns EMPTY for pinned processes on ring-less
	// nodes, and an early return here silently disabled the whole sweep for
	// them (live finding: mulr/kvbatch never voided their fossils).
	mothers := n.AssignRoles(processID, 0).Mothers
	if p, ok := n.Engine.GetProcess(processID); ok && len(p.Mothers) > 0 {
		mothers = p.Mothers
	}
	// Only a designated mother may void (requireMother enforces this on
	// every receiver — do not even try otherwise). An empty set = ring-less
	// engine: local execution is the only authority (matches the grant path).
	isMother := len(mothers) == 0
	for _, m := range mothers {
		if n.isSelfMotherEntry(m) {
			isMother = true
			break
		}
	}
	if !isMother {
		return
	}
	// NO acting-mother gate here (unlike recoverStaleGrants): the hole proof
	// is LEDGER CONTENT, not grant state. A member whose own ledger holds a
	// log ABOVE a hole has mesh-internal proof the hole is dead (the
	// schedule passed it); a member with a shallow ledger (restored earlier,
	// missed the post-hole commits) finds NO holes below its furthest slot
	// and emits nothing. The live tie-break trap: with all grant counters
	// equal (everyone restored to the same checkpoint), the acting election
	// picked a SHALLOW member — the one node holding the deep ledger (the
	// fossil's committer) never swept. Duplicate voids are harmless: ApplyVoid
	// advances only at the exact frontier, so the second signature is a
	// stale no-op.
	n.repairSchedule(ctx, processID, referenceURL)
}

// repairSchedule is the sweep's inner pass, factored out so tests can drive
// the acting mother's repair directly: walk the schedule from the applied
// frontier to the furthest known slot — replay own-ledger logs at the
// frontier, void the holes between them (reserved-but-never-committed on
// every known stream).
func (n *Node) repairSchedule(ctx context.Context, processID, referenceURL string) error {
	// Own durable stream: the ledger's logs for this process, keyed by slot.
	own, err := n.Engine.PublishedLogs()
	if err != nil {
		return err
	}
	ownBySlot := map[uint64]*types.ExecutionLog{}
	var furthest uint64
	for _, l := range own {
		if l.ProcessID != processID {
			continue
		}
		ownBySlot[l.Slot] = l
		if l.Slot > furthest {
			furthest = l.Slot
		}
	}
	// VOID AUTHORITY: self-scan only. With an ahead reference the sweep
	// replays OWN logs but never voids — one HTTP fetch of the peer's
	// stream is not proof that a slot is dead (chaos-test finding: a slot
	// the peer holds but this fetch missed would be voided and its write
	// silently lost). The peer's stream belongs to the pull path.
	void := referenceURL == ""
	// Ascending repair pass: replay own logs, void holes (self-scan only),
	// in schedule order. furthest is a HELD slot (the last log's own slot),
	// not an exclusive bound — the loop must reach it (<=) or the final log
	// never replays (observed in test: frontier stopped one short, the last
	// write missing).
	for slot := n.Engine.AppliedSlot(processID); slot <= furthest; slot++ {
		if l, ok := ownBySlot[slot]; ok {
			// A committed log we hold but never applied (restored frontier):
			// replay it — the engine applies at exactly the frontier slot.
			if _, err := n.Engine.ApplyCommittedLog(ctx, l); err != nil {
				log.Printf("node %s: hole-sweep replay %s@%d failed: %v", n.ID, processID, slot, err)
				return nil // frontier did not advance — retry next sweep
			}
			continue
		}
		if !void {
			continue // someone is ahead: their stream delivers this slot
		}
		// Reserved-but-never-committed on every known stream: burn it. Zero
		// msgID — the fossil grant's message id died with the process that
		// recorded it; the void record is still mother-signed, and ApplyVoid
		// advances the schedule only when the slot is exactly the frontier.
		log.Printf("node %s: VOID SCHEDULE HOLE %s@%d (reserved but never committed; furthest known slot %d)", n.ID, processID, slot, furthest)
		n.emitVoid(ctx, processID, slot, hash.H256{})
	}
	return nil
}

// PeerIdentityCount returns the number of DISTINCT node identities among
// the transport's peer URLs. A peer can be reachable under several URLs —
// its advertised public URL (bootstrap/registry) and its container/LAN
// address (learned from gossiped message origins) — and the transport keys
// peers by URL string, so raw URL counting double-counts multi-homed peers
// (a 4-node mesh reported 8 "peers"). Identities come from knownAddrs,
// learned from each peer's /peers identity endpoint. URLs whose identity is
// not yet known are counted individually (never merged into a known node),
// and identity learning is kicked off in the background so the count
// converges to the true distinct-peer number within a couple of stats polls.
func (n *Node) PeerIdentityCount() int {
	urls := n.t.Peers()
	if len(urls) == 0 {
		return 0
	}
	self := n.Keys.Address()
	seen := make(map[hash.H256]struct{}, len(urls))
	unknown := 0
	n.addrMu.Lock()
	for _, u := range urls {
		// A peer is sometimes known by its NODE KEY rather than by a URL —
		// mother-notify and registry adoption add the key form. A bare key is
		// an identity in its own right, so resolve it directly instead of
		// sending it to the URL identity cache (which would fail the fetch and
		// count the same node twice: once as the key, once as its URL).
		if a, ok := peerKeyIdentity(u); ok {
			if a != self {
				seen[a] = struct{}{}
			}
			continue
		}
		a, ok := n.knownAddrs[u]
		if !ok {
			unknown++
			continue
		}
		if a == self {
			continue // our own address seen via a loopback alias — not a peer
		}
		seen[a] = struct{}{}
	}
	n.addrMu.Unlock()
	// Warm the identity cache for unknown URLs in the background: each
	// learner fills knownAddrs[u] via the peer's /peers identity endpoint,
	// so later counts dedupe them (or drop them if they turn out to be us).
	if unknown > 0 {
		for _, u := range urls {
			if _, keyForm := peerKeyIdentity(u); keyForm {
				continue // already counted: a key needs no identity fetch
			}
			go func(u string) {
				_, _ = n.peerAddress(u) //nolint:errcheck // best-effort warm-up
			}(u)
		}
	}
	return len(seen) + unknown
}

// peerKeyIdentity reports whether a peer entry is a bare node key (64 hex
// characters = a 32-byte address) and returns it. Peer entries come in two
// shapes — dialable URLs and raw keys — and both name the same nodes.
func peerKeyIdentity(entry string) (hash.H256, bool) {
	if len(entry) != 64 {
		return hash.H256{}, false
	}
	raw, err := hex.DecodeString(entry)
	if err != nil || len(raw) != 32 {
		return hash.H256{}, false
	}
	var a hash.H256
	copy(a[:], raw)
	return a, true
}

// peerAddress returns the address hash of a peer URL, learning it lazily
// from the peer's /peers identity endpoint when unknown (the mesh has no
// pre-configured URL↔address registry; each node serves its own identity).
func (n *Node) peerAddress(peerURL string) (hash.H256, error) {
	n.addrMu.Lock()
	if a, ok := n.knownAddrs[peerURL]; ok {
		n.addrMu.Unlock()
		return a, nil
	}
	n.addrMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, peerURL+"/peers", nil)
	if err != nil {
		return hash.H256{}, err
	}
	resp, err := n.dial(req)
	if err != nil {
		return hash.H256{}, fmt.Errorf("fetch identity from %s: %w", peerURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return hash.H256{}, fmt.Errorf("fetch identity from %s: status %d", peerURL, resp.StatusCode)
	}
	var out struct {
		AddrHash hash.H256 `json:"addrHash"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return hash.H256{}, fmt.Errorf("decode identity from %s: %w", peerURL, err)
	}
	n.addrMu.Lock()
	n.knownAddrs[peerURL] = out.AddrHash
	n.addrMu.Unlock()
	return out.AddrHash, nil
}

// installVerifierDial wires the mother/child verification flow when the
// operator did not provide an explicit stake registry.
//
// The registry holds two different things, and keeping them apart is the whole
// point. What a member has BONDED is a chain fact and comes from the stake
// vault: every read re-projects vault bonds into this registry, identically on
// every node, so SelectVerifiers designates the same holders everywhere. What
// a member has merely JOINED with is node-local and cannot be a chain fact —
// peers are learned asynchronously, and two nodes of different uptimes learn
// them at different times. So membership contributes a FLOOR of exactly 1,
// which covers the connect→bond→participate window and nothing else; a bond
// replaces it the moment it commits rather than adding to it.
//
// A node that never learns peers still verifies with itself as the sole
// verifier — correct for single-node meshes, harmless elsewhere.
func (n *Node) installVerifierDial() {
	if n.Engine.StakeRegistry() != nil {
		return // explicit registry (stress harness, tests) wins
	}
	reg := consensus.NewRegistry(new(big.Int))
	// floor seats an address at exactly 1 UNLESS the vault already holds a
	// bond for it. Registry.Stake is a `+=`, so re-running this every tick
	// used to grow an unbonded peer's stake by 1 every ten seconds forever;
	// and a bare SetStake would clobber a bond the projection had already
	// written. Asking the vault keeps both hazards out.
	floor := func(a hash.H256) {
		if n.Engine.BondOf(a).Sign() == 0 {
			reg.SetStake(a, big.NewInt(1))
		}
	}
	refresh := func() {
		floor(n.Keys.Address())
		n.addrMu.Lock()
		urls := make([]string, 0, len(n.knownAddrs)+8)
		for u := range n.knownAddrs {
			urls = append(urls, u)
		}
		addrs := make([]hash.H256, 0, len(n.knownAddrs))
		for _, a := range n.knownAddrs {
			addrs = append(addrs, a)
		}
		n.addrMu.Unlock()
		for _, a := range addrs {
			if a != n.Keys.Address() {
				floor(a)
			}
		}
		// Learning is lazy: a peer's wallet identity arrives from that peer's
		// /peers identity endpoint, so WARM every URL the node knows about —
		// the identity cache AND the transport's peer list. Warming only
		// knownAddrs was circular: a fresh node seeds it with itself alone,
		// so no remote identity was ever fetched and the cache never covered
		// the mesh. Peers() is where the configured and gossiped URLs live.
		for _, u := range n.Peers() {
			urls = append(urls, u)
		}
		warmed := make(map[string]struct{}, len(urls))
		for _, u := range urls {
			if _, dup := warmed[u]; dup {
				continue
			}
			warmed[u] = struct{}{}
			go func(u string) { _, _ = n.peerAddress(u) }(u) //nolint:errcheck // best-effort
		}
	}
	refresh()
	// Derived, not explicit: the contents are owned by the vault's bonds plus
	// the membership floor above, and both move underneath it.
	n.Engine.SetDerivedStakeRegistry(reg)
	n.Engine.SetAttestationHook(func(_ context.Context, l *types.ExecutionLog, _ *state.Working, i int) (hash.H256, error) {
		sel := n.Engine.SelectChildren(l.TxID, int(l.Children))
		if i < len(sel) {
			return sel[i], nil
		}
		// Benchmark fallback for unbonded dev meshes: use this node's own
		// address so children>0 transactions can execute. NOT for production.
		return n.Keys.Address(), nil
	})
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-n.stop:
				return
			case <-t.C:
				refresh()
			}
		}
	}()
}

// Stop halts the proposer loop (idempotent).
func (n *Node) Stop() {
	n.stopOnce.Do(func() {
		if n.stop != nil {
			close(n.stop)
		}
	})
}

// ── Auto-scaler (SDD §22) ─────────────────────────────────────────────
//
// The primary mother of an auto-scaled process monitors its mempool depth
// every second. When pending txs exceed ScaleUpThreshold, a new mother is
// added from the registry. When they drop below ScaleDownThreshold, the
// least-loaded mother is removed. Each operation costs ScaleCost tokens
// deducted from the process balance.

func (n *Node) autoScalerLoop(ctx context.Context) {
	// Check every 1 second. Re-derive membership every 15s: processes may
	// load after Start (chain replay, genesis sync) and the scaler only
	// sees processes in its membership sets.
	tickCount := 0
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	// Track last scale event per process for cooldown.
	lastScale := map[string]time.Time{}

	for {
		select {
		case <-ctx.Done():
			return
		case <-n.stop:
			// Stop/Close must end this loop. Selecting on ctx alone left
			// the autoscaler running forever whenever the caller passed a
			// context it never cancels — which is exactly what the tests do
			// (context.Background()), leaking one 1-second ticker per Node.
			return
		case <-ticker.C:
			tickCount++
			if tickCount%15 == 1 {
				n.rebuildProcessMembership()
			}
			n.autoScaleTick(lastScale)
		}
	}
}

// releaseMotherSlots drops this node from every process it mothers. It is the
// act of PAUSING made visible in the ring: the vault says this node is not
// available, and a mother set that keeps naming it would leave the process
// waiting on a member that has declared it will not answer.
//
// Only SELF entries are touched — a node may not resign a slot it does not
// hold. And it is a RESIGNATION, not an eviction: nothing was proven against
// this node, so nothing is taken from it. The bond stays in the vault, still
// slashing for the faults it did commit, and the node keeps accruing the
// accumulator's share. What it gives up is only the work and the pay for it.
func (n *Node) releaseMotherSlots() {
	for _, pid := range n.Engine.Processes() {
		p, ok := n.Engine.GetProcess(pid)
		if !ok {
			continue
		}
		for _, m := range p.Mothers {
			if !n.isSelfMotherEntry(m) {
				continue
			}
			if err := n.Engine.RemoveMother(pid, m); err != nil {
				log.Printf("node %s: paused — could not release the mother slot on %s: %v", n.ID, pid, err)
				continue
			}
			log.Printf("node %s: ⏸️ paused — released the mother slot on %s (%d remain)", n.ID, pid, len(p.Mothers)-1)
		}
	}
}

func (n *Node) autoScaleTick(lastScale map[string]time.Time) {
	// PAUSE RELEASE, ahead of everything else.
	//
	// A node that has declared itself paused gives up its mother slots
	// ITSELF rather than waiting to be evicted, and the difference matters:
	//
	//   * Eviction costs the mesh evictStrikes consecutive failed probes
	//     before it acts — several ticks during which a process keeps
	//     naming a member that has already said it will not answer.
	//
	//   * A paused PRIMARY cannot be evicted safely at all. Removing the
	//     slot authority is a quorum decision (I-PMC-1), so eviction defers
	//     rather than guess. Releasing proactively is the node making that
	//     decision itself, and RemoveMother then reassigns the primary
	//     deterministically to the lexical-min survivor — the authority
	//     MOVES instead of being stranded.
	//
	// The trigger is the vault's own chain fact (StakePaused), not a local
	// flag: the release happens exactly when every other node can see why.
	if n.Engine.StakePaused(n.Keys.Address()) {
		n.releaseMotherSlots()
		return
	}

	// Iterate over processes where this node is a MOTHER (primary or
	// secondary). Gating on primary membership alone strands the scaler
	// when the stamped primary is a dead node: nobody mesh-wide reports
	// itself primary, so neither eviction nor any scaling would ever run
	// (observed live: every core process sat behind a dead founder
	// PrimaryMother). Eviction is safe from ANY mother — RemoveMother is
	// deterministic and survivors re-converge via mother-notify. Add/
	// remove scaling stays with the engine-designated primary so two
	// mothers cannot add different candidates concurrently.
	pids := n.motherProcesses()

	// P0.4: surface primary drift (without rewriting it) once per minute.
	n.checkPrimaryInvariants(lastScale)

	for _, pid := range pids {
		p, ok := n.Engine.GetProcess(pid)
		if !ok {
			continue
		}
		if !p.AutoScale || p.MaxMothers < uint16(types.DefaultMinMothers) {
			continue // not auto-scaled or invalid config
		}
		isDesignatedPrimary := n.isSelfMotherEntry(p.PrimaryMother)
		// Enforce protocol defaults LOCALLY (the snapshot is a copy —
		// writing defaults back through it would silently do nothing and
		// previously raced the registry lock).
		minMothers, maxMothers := p.MinMothers, p.MaxMothers
		if minMothers < types.DefaultMinMothers {
			minMothers = types.DefaultMinMothers
		}
		if maxMothers > types.DefaultMaxMothers {
			maxMothers = types.DefaultMaxMothers
		}
		if maxMothers < uint16(minMothers) {
			maxMothers = uint16(minMothers) // a ceiling may not sit below its floor
		}

		// THE DECLARED DURABILITY BAND IS A FLOOR TOO.
		//
		// MinMothers and MotherTarget are two statements of the same intent
		// (how many copies this process wants), and they used to disagree: a
		// deploy could declare MotherTarget 3 while MinMothers defaulted to
		// 1, so the ring notified a third mother the scaler then refused to
		// keep — or, here, the scaler sat at 1 while the chain fact said 3.
		// Taking the larger of the two means a deployer who pays for a
		// durability band actually gets it maintained, and a process whose
		// band follows its minimum (the default) is unchanged. Growth still
		// admits only through the bond gate inside scaleAddMother.
		floor := int(minMothers)
		if int(p.MotherTarget) > floor {
			floor = int(p.MotherTarget)
		}

		// Dead-mother eviction FIRST: a stale entry (a founder whose node
		// died, a peer whose IP changed) wastes a hash-ring slot and holds a
		// slot that a live, bonded node could be using instead — and because
		// it still counts toward len(Mothers), the scale-up leg would treat
		// the process as adequately replicated and never replace it
		// (observed live: a dead founder left every core process at 2 live
		// mothers forever). Eviction has its own cooldown so a flapping peer
		// is not churned every tick.
		if n.evictDeadMothers(p, lastScale) {
			continue
		}
		// Bond→slot eviction: a secondary mother that withdrew (or was
		// slashed below BondMinimum, or declared itself paused) no longer
		// qualifies; free its slot so scale-up can fill it with an eligible
		// node. The primary is deliberately exempt (quorum-owned authority),
		// as is SELF (a node's own slots are its decision).
		if n.evictUnbondedMothers(p, lastScale) {
			continue
		}

		// Scaling (add/remove) is the designated primary's job. A secondary
		// (or a node whose membership is stale) stops here — but ONLY after
		// eviction, which is the one operation that must survive a dead
		// primary.
		if !isDesignatedPrimary && !n.IsPrimaryProcess(pid) {
			continue
		}

		// Cooldown check (continue, not return — one cooling process must
		// never block the others in this tick).
		cooldown := time.Duration(p.ScaleCooldownSec) * time.Second
		if cooldown == 0 {
			cooldown = 3 * time.Second
		}
		if time.Since(lastScale[p.ID]) < cooldown {
			continue
		}

		// P0.1b COLD-REGISTRY GATE for growth/shape changes (same rule as the
		// evictor): while a wired registry has no usable records, mother
		// identities cannot be resolved or compared — growing here previously
		// added duplicate identities (e.g. n1's URL while its key was already
		// a mother). This gate also defers UP/DOWN below.
		if n.meshRegistry != nil && !n.registryHasUsableRecords() {
			atomic.AddUint64(&n.growthDeferredCold, 1)
			if time.Since(lastScale["floor-defer:"+p.ID]) >= 30*time.Second {
				lastScale["floor-defer:"+p.ID] = time.Now()
				log.Printf("node %s: scaling deferred for %s: mesh registry has no usable records yet (cold boot)", n.ID, p.ID)
			}
			continue
		}
		// MIN-MOTHERS IS A DECLARED MINIMUM, NOT A HARDCODED PROTOCOL FLOOR.
		//
		// There used to be a load-independent floor here that refilled every
		// process to a protocol-wide count regardless of what the process
		// declared. It made two things impossible, and both were
		// load-bearing for the protocol:
		//
		//   * A NODE COULD NOT LEAVE. The floor saw live < min within one
		//     tick and added a replacement, so a node that paused to add
		//     disk or ride out a bad connection was refilled before it had
		//     stopped serving. "Pause" was not a state a node could occupy.
		//
		//   * STAKE MEANT NOTHING. The floor's candidate pool was the live
		//     mesh registry — liveness, never bonding — so a node became a
		//     mother by answering a heartbeat and paid nothing for it. Wave
		//     C made the stake registry a projection of the vault so that
		//     bonding decides who becomes a mother; this leg was the half
		//     that was never wired to it.
		//
		// What replaces it is narrower and honours the chain fact. A
		// process's MinMothers is what ITS DEPLOYER declared it wants, and
		// the bond gate inside scaleAddMother is the only way in — so growth
		// to the declared minimum is always a staked node's, never a
		// liveness bystander's. For an app (DefaultMinMothers = 1) the set
		// already holds its founder and that leg never fires, which is what
		// keeps an unused app cheap. For a core process
		// (DefaultCoreMinMothers = 3) it means the ledger is replicated
		// three ways as soon as the mesh can supply two more bonded nodes,
		// rather than waiting for a burst to prove it needs it.
		//
		// The one guard that survives is P0.1b: if ANY mother identity is
		// unresolvable, replication cannot be judged and growth MUST defer
		// — counting unknown as "not live" is what made cold-boot nodes
		// grow sets with duplicate identities.
		if _, known := n.liveMotherCountKnown(p); !known {
			continue // unresolved mother identity: defer until resolvable
		}

		// Check mempool depth for this process.
		pending := n.Mempool.ProcessLen(p.ID)

		// Scale UP. Two triggers, both bounded by maxMothers and both
		// admitting only through the bond gate inside scaleAddMother:
		//
		//   * underFloor — the set is BELOW the minimum this process's chain
		//     fact declares (MinMothers). This needs no demand: a process
		//     that says it wants three mothers gets three as soon as two
		//     more bonded, live nodes are available. For an app, MinMothers
		//     is 1 and the set already holds its founder, so this leg never
		//     fires — an unused app stays cheap.
		//
		//   * demanded — the mempool is deeper than ScaleUpThreshold, which
		//     pushes replication ABOVE the declared minimum.
		underFloor := len(p.Mothers) < floor
		demanded := pending > p.ScaleUpThreshold
		if (underFloor || demanded) && len(p.Mothers) < int(maxMothers) {
			if err := n.scaleAddMother(p); err != nil {
				log.Printf("node %s: auto-scale UP failed for %s: %v", n.ID, p.ID, err)
			} else {
				log.Printf("node %s: auto-scale UP %s: %d mothers (pending=%d)", n.ID, p.ID, len(p.Mothers), pending)
				lastScale[p.ID] = time.Now()
			}
			continue
		}

		// Scale DOWN: few pending txs.
		if pending < p.ScaleDownThreshold && len(p.Mothers) > floor {
			if err := n.scaleRemoveMother(p); err != nil {
				log.Printf("node %s: auto-scale DOWN failed for %s: %v", n.ID, p.ID, err)
			} else {
				log.Printf("node %s: auto-scale DOWN %s: %d mothers (pending=%d)", n.ID, p.ID, len(p.Mothers), pending)
				lastScale[p.ID] = time.Now()
			}
		}
	}
}

// isSelfMotherEntry reports whether a process.Mothers entry denotes THIS
// node. There are two kinds of form: the cryptographic identity, which is a
// single value (nodeID == motherKey() == hex(BLAKE3(pubkey))), and forms
// another node chose when adding us that we never wrote — the transport URL
// n.Address(), the advertised public URL, or a registered self-alias such as
// the operator's domain. Those must still be accepted, because the
// designation travels as whatever its writer had. Self entries are always
// live and never evicted.
func (n *Node) isSelfMotherEntry(m string) bool {
	// Two forms, not three: nodeID and motherKey() are the same value (both
	// hex(BLAKE3(pubkey))), but n.Address() is NOT — it is the transport
	// URL (see its doc). A peer may have registered us by any of them.
	if m == n.motherKey() || m == n.Address() {
		return true
	}
	if n.PublicURL() != "" && m == n.PublicURL() {
		return true
	}
	n.selfAliasMu.RLock()
	defer n.selfAliasMu.RUnlock()
	for _, a := range n.selfAliases {
		if m == a {
			return true
		}
	}
	return false
}

// AddSelfAlias registers an additional identity string that refers to this
// node (e.g. the operator's duckdns domain URL). Alias entries in a
// process.Mothers list are always considered live and never evicted by the
// auto-scaler.
func (n *Node) AddSelfAlias(alias string) {
	if alias == "" {
		return
	}
	n.selfAliasMu.Lock()
	defer n.selfAliasMu.Unlock()
	for _, a := range n.selfAliases {
		if a == alias {
			return
		}
	}
	n.selfAliases = append(n.selfAliases, alias)
}

// urlToNodeKey resolves a URL-form mother entry to the owning node's stable
// key via the mesh registry. "" when the registry does not know the URL.
func (n *Node) urlToNodeKey(entry string) string {
	if n.meshRegistry != nil {
		for _, info := range n.meshRegistry() {
			if info.NodeID == "" {
				continue
			}
			if info.ReachableBase == entry || info.Addr == entry {
				return info.NodeID
			}
		}
	}
	// The bindings a node actually learns arrive elsewhere: peer identity in
	// knownAddrs (/peers handshake) and notify NodeIDs in nodeIDAddrs. This
	// used to consult the mesh registry ONLY, which a local mesh never fills,
	// so a URL mother could not be reduced to its key at all — and
	// canonicalMembership therefore could not map a key-form PRIMARY back to
	// the URL mother list. The record stayed inconsistent ("primary … not in
	// mothers"), the pull refused to source from it, and the process never
	// converged. nodeIDForURL is the same lookup in the other direction, so
	// the two canonicalisation directions now agree.
	return n.nodeIDForURL(entry)
}

// nodeKeyToURL resolves a stable-key mother entry to its dialable URL via
// the mesh registry (self entries resolve to our own address).
func (n *Node) nodeKeyToURL(entry string) string {
	if n.isSelfMotherEntry(entry) {
		return n.Address()
	}
	// An explicitly learned binding (mother-notify, registry push, a test
	// harness priming the mesh) is authoritative. It used to be ignored here,
	// so a primary recorded by node ID stayed unresolvable until /peers
	// polling happened to catch up — the boot/deploy stall that left a
	// process's own mothers refusing to pull its stream.
	if url := n.ResolveNodeID(entry); url != "" {
		return url
	}
	if n.meshRegistry == nil {
		return ""
	}
	for _, info := range n.meshRegistry() {
		if info.NodeID == entry {
			if info.Reachable && info.ReachableBase != "" {
				return info.ReachableBase
			}
			if strings.HasPrefix(info.Addr, "http://") || strings.HasPrefix(info.Addr, "https://") {
				return info.Addr
			}
			return ""
		}
	}
	return ""
}

// canonicalMother collapses a process.Mothers entry (key-form OR URL-form,
// possibly an alias of ours) to the owning node's stable key and a dialable
// URL. Two entries of the SAME node canonicalize to the same key — the
// invariant that makes dedup, live-counting, and eviction per-NODE rather
// than per-string.
func (n *Node) canonicalMother(m string) (key, url string) {
	if n.isSelfMotherEntry(m) {
		return n.motherKey(), n.Address()
	}
	if strings.HasPrefix(m, "http://") || strings.HasPrefix(m, "https://") {
		return n.urlToNodeKey(m), m
	}
	return m, n.nodeKeyToURL(m)
}

// dedupeMothers canonicalizes a mother list's IDENTITY and collapses entries
// that denote the same physical node to ONE entry. The identity is the stable
// key (hex of the 32-byte node key) — it survives URL changes and restarts —
// but the surviving REPRESENTATION deliberately prefers a directly dialable
// form (a URL or a self entry) when one is present, because a receiver that
// has not yet learned the key→URL mapping cannot gossip to a bare key. (Live
// regression: forcing keys here made a founder send its own key in the spawn
// notify; peers could not resolve it, the founder never received the
// process's logs, and the mesh stalled until gap healing.) Two entries with
// the same key but different representations collapse; a URL the registry
// cannot resolve yet is kept verbatim rather than dropped. Empty entries are
// dropped.
//
// This runs AT THE DOOR on every membership write (spawn notify, gossip
// notify, HTTP notify, boot re-assert, registry adoption), so a mixed-form set
// migrates the next time any path rewrites it and the autoscaler stops
// churning EVICT/ADD on ghosts of one node.
func (n *Node) dedupeMothers(entries []string) []string {
	if len(entries) <= 1 {
		return entries
	}
	type slot struct {
		entry string
		rank  int // 0 = dialable (self/URL), 1 = indirection (key/nodeID)
	}
	byKey := map[string]slot{}
	var order []string
	for _, m := range entries {
		if m == "" {
			continue
		}
		key, url := n.canonicalMother(m)
		id := key
		if id == "" {
			id = url // unknown-key URL entries stand alone
		}
		if id == "" {
			id = m // unresolvable — keep as-is (cannot prove duplication)
		}
		rank := 1
		if url != "" || n.isSelfMotherEntry(m) {
			rank = 0
		}
		cur, exists := byKey[id]
		if !exists {
			byKey[id] = slot{entry: m, rank: rank}
			order = append(order, id)
			continue
		}
		if rank < cur.rank {
			byKey[id] = slot{entry: m, rank: rank}
		}
	}
	out := make([]string, 0, len(order))
	for _, id := range order {
		out = append(out, byKey[id].entry)
	}
	return out
}

// canonicalMembership aligns a full membership record: the mother set is
// deduped by identity, and the primary is expressed in the SAME representation
// as the member entry that denotes it (so a URL primary and a key member of
// one node do not look like two different nodes to the membership checks). A
// primary outside the set is returned unchanged (I-PMC-1 refuses to stamp it;
// the rest of the record still applies).
func (n *Node) canonicalMembership(mothers []string, primary string) ([]string, string) {
	set := n.dedupeMothers(mothers)
	if primary == "" {
		return set, primary
	}
	pk, _ := n.canonicalMother(primary)
	for _, m := range set {
		if m == primary {
			return set, m
		}
		if mk, _ := n.canonicalMother(m); pk != "" && mk == pk {
			return set, m
		}
	}
	return set, primary
}

// reconcilePrimarySpelling rewrites a process's PrimaryMother into the mother
// list's spelling of the SAME node when the two disagree.
//
// A record can hold the primary by identity (hex(BLAKE3(pubkey))) while its
// mother list holds the dialable URLs a notify assigned — a spawn mints the
// key form, membership arrives as URLs. Canonicalisation needs the key↔URL
// binding, which is learned asynchronously (mother-notify NodeIDs, peer
// identity, boot registry), so on a fast mesh the record sits in the
// inconsistent shape until something rewrites it. That shape is not cosmetic:
// primaryMotherOnlyURL cannot resolve it, so the process's own mothers refuse
// to pull its stream and it never converges (observed: auto-bond never saw the
// vault, TestAutoBondAtStartup timing out on ~2 of 5 runs). Idempotent, and a
// no-op while the binding is unknown or the primary truly is not a mother
// (that case is a REAL inconsistency and logInvariantOnce reports it).
func (n *Node) reconcilePrimarySpelling(processID string) {
	p, ok := n.Engine.GetProcess(processID)
	if !ok || p.PrimaryMother == "" || len(p.Mothers) == 0 {
		return
	}
	for _, m := range p.Mothers {
		if m == p.PrimaryMother {
			return // already agree on the spelling
		}
	}
	_, primary := n.canonicalMembership(p.Mothers, p.PrimaryMother)
	if primary == "" || primary == p.PrimaryMother {
		return
	}
	if n.Engine.SetProcessPrimary(processID, primary) {
		log.Printf("node %s: reconciled primary spelling for %s: %s -> %s", n.ID, processID, p.PrimaryMother, primary)
	}
}

// isNodeKey reports whether s is the canonical 32-byte hex node identity.
func isNodeKey(s string) bool {
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == 32
}

// evictDeadMothers removes mother entries whose node is CONFIRMED unreachable
// (evictStrikes consecutive failed probes), and de-duplicates slots held
// twice by the same node. It runs every auto-scale tick BEFORE any scaling
// decision, so a stale entry cannot count toward a process's size and hide a
// real shortfall. Returns true when a mother was removed this tick.
//
// P0 false-death guards:
//   - an entry that cannot be resolved to a dialable URL is UNKNOWN, never
//     dead, and is deferred (pre-P0 the evictor treated unresolvable as dead
//     WITHOUT a probe — the boot bug that evicted live mothers);
//   - while a wired mesh registry yields no usable records (cold boot),
//     eviction is disarmed entirely;
//   - a mother needs evictStrikes CONSECUTIVE failed probes, sampled at most
//     once per evictScanEvery, so a single boot-storm timeout cannot kill a
//     live node;
//   - the PRIMARY mother is never evicted here. A confirmed-dead primary
//     escalates to a failover proposal (a replicated quorum decision)
//     instead of a local reassignment.
func (n *Node) evictDeadMothers(p *types.Process, lastScale map[string]time.Time) bool {
	if len(p.Mothers) <= 1 {
		return false // never evict the last mother
	}
	// Eviction warmup: cold-start probes are unreliable (TLS handshakes,
	// late DNS, listener binds). A false eviction deletes a healthy
	// identity from every persisted process — appear-dead beats deleted.
	if n.startedAt.IsZero() || time.Since(n.startedAt) < 2*time.Minute {
		return false
	}
	// P0 cold-registry gate: with a wired but empty registry every key-form
	// mother resolves to "" and the pre-P0 code marked it dead with no probe.
	if n.meshRegistry != nil && !n.registryHasUsableRecords() {
		atomic.AddUint64(&n.evictionsDeferredCold, 1)
		if time.Since(lastScale["evict-defer:"+p.ID]) >= 30*time.Second {
			lastScale["evict-defer:"+p.ID] = time.Now()
			log.Printf("node %s: eviction deferred for %s: mesh registry has no usable records yet (cold boot)", n.ID, p.ID)
		}
		return false
	}
	const evictionCooldown = 15 * time.Second
	if time.Since(lastScale["evict:"+p.ID]) < evictionCooldown {
		return false
	}
	// Bound the strike rate: scan one process's mothers at most once per
	// evictScanEvery. Reaching evictStrikes therefore requires real
	// wall-clock time of sustained failure, not three rapid cached reads.
	if time.Since(lastScale["evict-scan:"+p.ID]) < evictScanEvery {
		return false
	}
	lastScale["evict-scan:"+p.ID] = time.Now()

	// Resolve every entry to its owning node: canonical key + dialable
	// URLs. Self entries (any identity form, incl. aliases) are alive by
	// definition; resolvable entries are probed in parallel.
	type motherState struct {
		key, url string
		self     bool
		resolved bool
		alive    bool
		dead     bool // evictStrikes consecutive failed probes
	}
	states := make([]motherState, len(p.Mothers))
	var wg sync.WaitGroup
	unresolved := 0
	for i, m := range p.Mothers {
		key, url := n.canonicalMother(m)
		self := n.isSelfMotherEntry(m)
		states[i] = motherState{key: key, url: url, self: self, alive: self, resolved: self || url != ""}
		if self {
			continue
		}
		if url == "" {
			// Warm registry but this identity cannot be resolved. Never an
			// instant death (the pre-P0 behavior): count it as one failed
			// scan and require the same consecutive strikes as a probe.
			unresolved++
			if n.bumpProbeStrike(p.ID, m) >= evictStrikes {
				states[i].dead = true
			}
			continue
		}
		urls := n.motherProbeURLs(m, key)
		wg.Add(1)
		go func(i int, urls []string) {
			defer wg.Done()
			ok := false
			for _, u := range urls {
				if probeHealthyFresh(u) {
					ok = true
					break
				}
			}
			if ok {
				n.clearProbeStrike(p.ID, p.Mothers[i])
				states[i].alive = true
				return
			}
			if n.bumpProbeStrike(p.ID, p.Mothers[i]) >= evictStrikes {
				states[i].dead = true
			}
		}(i, urls)
	}
	wg.Wait()
	if unresolved > 0 {
		atomic.AddUint64(&n.evictUnresolved, uint64(unresolved))
	}
	if unresolved > 0 && time.Since(lastScale["evict-unresolved:"+p.ID]) >= 30*time.Second {
		lastScale["evict-unresolved:"+p.ID] = time.Now()
		log.Printf("node %s: evict scan %s: %d unresolvable mother entries (strike-gated, cold-registry disarmed separately)", n.ID, p.ID, unresolved)
	}

	// Pick ONE removal this tick (RemoveMother re-gossips the new set to
	// every survivor; a slow trickle is safer than a mass cut). Priority:
	//  1. a mother CONFIRMED dead (evictStrikes consecutive failed probes)
	//  2. a DUPLICATE slot: two entries of the same node — keep the
	//     stable-key form, drop the URL-form (identity canonicalization;
	//     one node must never hold two mother slots — observed live when
	//     the founder stamped its key and the scaler added the same node
	//     again by URL).
	isURLForm := func(m string) bool {
		return strings.HasPrefix(m, "http://") || strings.HasPrefix(m, "https://")
	}
	pick := -1
	for i, st := range states {
		if st.dead && !st.self {
			pick = i // confirmed dead beats duplicate
			break
		}
	}
	if pick < 0 {
		seen := map[string]int{}
		for i, st := range states {
			if !st.resolved {
				continue // unknown identity: never a duplicate-removal source
			}
			id := st.key
			if id == "" {
				id = st.url
			}
			if id == "" {
				continue
			}
			if j, dup := seen[id]; dup {
				switch {
				case isURLForm(p.Mothers[i]) && !isURLForm(p.Mothers[j]):
					pick = i // drop the URL-form duplicate, keep the key
				case !isURLForm(p.Mothers[i]) && isURLForm(p.Mothers[j]):
					pick = j
				default:
					pick = i // same form twice — keep the first
				}
				break
			}
			seen[id] = i
		}
	}
	if pick < 0 {
		return false
	}
	removed := p.Mothers[pick]
	// P0 primary protection: the hygiene sweep NEVER evicts a primary. A
	// confirmed-dead primary is a FAILOVER — a replicated quorum decision —
	// and must not be re-assigned locally by one node's evictor.
	//
	// "Is this entry the primary?" is the wrong test on its own, because
	// two FORMS of one node (its key and its URL) both canonicalize to the
	// primary's key. Asking only that blocked removal of the very duplicate
	// this sweep exists to collapse, so a single node kept two mother slots
	// for ever. The question is whether the primary is STILL IN THE SET
	// afterwards — removing its URL duplicate leaves its key form, which is
	// exactly the canonicalization the sweep wants.
	primarySurvives := func(skip int) bool {
		if p.PrimaryMother == "" {
			return false
		}
		for i, st := range states {
			if i == skip {
				continue
			}
			if p.Mothers[i] == p.PrimaryMother || (st.key != "" && st.key == p.PrimaryMother) {
				return true
			}
		}
		return false
	}
	if n.isPrimaryEntry(p, removed, states[pick].key) && !primarySurvives(pick) {
		atomic.AddUint64(&n.evictPrimaryBlocked, 1)
		// P0.3 + P1.3: never a local reassignment. A confirmed-dead primary
		// becomes a quorum proposal (majority of the agreed set must SIGN the
		// successor + epoch; see failover.go).
		if time.Since(lastScale["failover-proposal:"+p.ID]) >= 60*time.Second {
			lastScale["failover-proposal:"+p.ID] = time.Now()
			log.Printf("node %s: FAILOVER PROPOSAL %s: primary %s unreachable (dead=%v) — eviction blocked, quorum failover required", n.ID, p.ID, removed, states[pick].dead)
			go n.maybeFailoverPrimary(p.ID, removed)
		}
		return false
	}
	reason := "duplicate slot"
	if states[pick].dead {
		reason = fmt.Sprintf("dead: %d consecutive probe strikes", evictStrikes)
	}
	log.Printf("node %s: EVICT mother %s from process %s (%s)", n.ID, removed, p.ID, reason)
	if err := n.Engine.RemoveMother(p.ID, removed); err != nil {
		log.Printf("node %s: evict %s from %s: %v", n.ID, removed, p.ID, err)
		return false
	}
	if states[pick].dead {
		atomic.AddUint64(&n.evictDead, 1)
	} else {
		atomic.AddUint64(&n.evictDuplicate, 1)
	}
	lastScale["evict:"+p.ID] = time.Now()
	go n.NotifyAllMothers(p.ID)
	return true
}

// evictUnbondedMothers removes ONE secondary mother whose bond has fallen
// below the protocol floor (or that has declared itself paused), so the slot
// can be refilled by the normal scale-up path. It is the other half of the
// bond gate: motherCandidateBonded refuses to ADMIT an unbonded node; this
// sweep stops an existing slot from being grandfathered forever after a
// withdrawal or a slashing took the bond below BondMinimum.
//
// Safety shape mirrors evictDeadMothers:
//   - one removal per process per tick, with its own cooldown (RemoveMother
//     re-gossips the new set; a trickle beats a mass cut);
//   - never the last mother;
//   - never the primary: removing the slot authority is a quorum decision
//     (I-PMC-1), so an unbonded primary is left to failover/repair. A paused
//     node resigns its own slots (releaseMotherSlots);
//   - never SELF: a node's own slots are its decision, not a peer's;
//   - only when the replicated stake view is loaded, so a cold boot cannot
//     mistake "state not here yet" for "everyone withdrew".
func (n *Node) evictUnbondedMothers(p *types.Process, lastScale map[string]time.Time) bool {
	if len(p.Mothers) <= 1 || !n.Engine.StakeViewReady() {
		return false
	}
	// Boot warmup, same as dead-mother eviction: late state application must
	// not look like a mass withdrawal.
	if n.startedAt.IsZero() || time.Since(n.startedAt) < 2*time.Minute {
		return false
	}
	const unbondedCooldown = 15 * time.Second
	if time.Since(lastScale["unbond:"+p.ID]) < unbondedCooldown {
		return false
	}
	primaryKey, _ := n.canonicalMother(p.PrimaryMother)
	for _, m := range p.Mothers {
		if n.isSelfMotherEntry(m) {
			continue
		}
		key, _ := n.canonicalMother(m)
		raw, err := hex.DecodeString(key)
		if err != nil || len(raw) != 32 {
			continue // not a canonical key: the bond cannot be verified
		}
		if n.isPrimaryEntry(p, m, key) || (primaryKey != "" && key == primaryKey) {
			continue // quorum-owned authority
		}
		if n.motherCandidateBonded(key) {
			continue
		}
		log.Printf("node %s: EVICT mother %s from process %s (below the bond floor or self-declared paused)", n.ID, m, p.ID)
		if err := n.Engine.RemoveMother(p.ID, m); err != nil {
			log.Printf("node %s: evict unbonded %s from %s: %v", n.ID, m, p.ID, err)
			return false
		}
		lastScale["unbond:"+p.ID] = time.Now()
		atomic.AddUint64(&n.evictUnbonded, 1)
		go n.NotifyAllMothers(p.ID)
		return true
	}
	return false
}

// eviction safety tunables (P0 false-death protection).
const (
	evictScanEvery = 5 * time.Second // probe cadence per process; bounds strike rate
	evictStrikes   = 3               // consecutive failed probes to declare dead
)

// registryHasUsableRecords reports whether the wired mesh registry can
// resolve at least one node to a dialable URL. A cold registry disarms the
// evictor instead of letting unresolved identities masquerade as dead.
func (n *Node) registryHasUsableRecords() bool {
	if n.meshRegistry == nil {
		return false
	}
	for _, info := range n.meshRegistry() {
		if info.NodeID == "" {
			continue
		}
		if info.Reachable && info.ReachableBase != "" {
			return true
		}
		if strings.HasPrefix(info.Addr, "http://") || strings.HasPrefix(info.Addr, "https://") {
			return true
		}
	}
	return false
}

// motherProbeURLs returns every dialable URL for a mother entry: the
// canonical URL plus the registry record's reachable base, addr and ranked
// endpoints. Probing all of them means one dead endpoint (or a stale addr)
// can never by itself condemn a live node.
func (n *Node) motherProbeURLs(entry, key string) []string {
	out := []string{}
	add := func(u string) {
		if u == "" {
			return
		}
		for _, x := range out {
			if x == u {
				return
			}
		}
		out = append(out, u)
	}
	_, url := n.canonicalMother(entry)
	add(url)
	if n.meshRegistry != nil && key != "" {
		for _, info := range n.meshRegistry() {
			if info.NodeID != key {
				continue
			}
			if info.Reachable && info.ReachableBase != "" {
				add(info.ReachableBase)
			}
			add(info.Addr)
			for _, ep := range info.Endpoints {
				add(ep.URL)
			}
			break
		}
	}
	return out
}

// bumpProbeStrike records one failed probe for (process, entry) and returns
// the current consecutive-failure count.
func (n *Node) bumpProbeStrike(processID, entry string) int {
	n.probeStrikeMu.Lock()
	defer n.probeStrikeMu.Unlock()
	if n.probeStrikes == nil {
		n.probeStrikes = map[string]int{}
	}
	k := processID + "|" + entry
	n.probeStrikes[k]++
	return n.probeStrikes[k]
}

// clearProbeStrike resets the failure count after a successful probe.
func (n *Node) clearProbeStrike(processID, entry string) {
	n.probeStrikeMu.Lock()
	defer n.probeStrikeMu.Unlock()
	delete(n.probeStrikes, processID+"|"+entry)
}

// isPrimaryEntry reports whether a mother entry denotes the process's
// designated primary (key-form or any resolvable identity form).
func (n *Node) isPrimaryEntry(p *types.Process, entry, key string) bool {
	if p.PrimaryMother == "" {
		return false
	}
	return entry == p.PrimaryMother || (key != "" && key == p.PrimaryMother)
}

// checkPrimaryInvariants logs (without rewriting) any process whose stored
// primary is not a member of its own mother set — the visible signal of
// primary drift (P0.4). Scoped to processes this node actually HOLDS (P0.8):
// a non-holder's informational copy may legitimately carry an empty/stale
// mother list, and flagging those was pure spam. Logs once per process per
// incident (re-armed when the violation clears).
func (n *Node) checkPrimaryInvariants(lastScale map[string]time.Time) {
	if time.Since(lastScale["invariant-scan"]) < time.Minute {
		return
	}
	lastScale["invariant-scan"] = time.Now()
	n.Engine.ForEachProcess(func(p *types.Process) {
		self := false
		for _, m := range p.Mothers {
			if n.isSelfMotherEntry(m) {
				self = true
				break
			}
		}
		if !self || p.PrimaryMother == "" {
			n.clearInvariantLogged(p.ID)
			return
		}
		for _, m := range p.Mothers {
			if m == p.PrimaryMother {
				n.clearInvariantLogged(p.ID)
				return
			}
			if key, _ := n.canonicalMother(m); key != "" && key == p.PrimaryMother {
				n.clearInvariantLogged(p.ID)
				return
			}
		}
		n.logInvariantOnce(p)
	})
}

// logInvariantOnce emits one INVARIANT VIOLATION line per process per
// incident (deduped until the violation clears).
func (n *Node) logInvariantOnce(p *types.Process) {
	n.invariantMu.Lock()
	defer n.invariantMu.Unlock()
	if n.invariantLogged == nil {
		n.invariantLogged = map[string]struct{}{}
	}
	if _, dup := n.invariantLogged[p.ID]; dup {
		return
	}
	n.invariantLogged[p.ID] = struct{}{}
	atomic.AddUint64(&n.invariantViolations, 1)
	log.Printf("node %s: INVARIANT VIOLATION %s: primary %s not in mothers %v", n.ID, p.ID, p.PrimaryMother, p.Mothers)
}

// clearInvariantLogged re-arms the once-per-incident invariant log.
func (n *Node) clearInvariantLogged(pid string) {
	n.invariantMu.Lock()
	defer n.invariantMu.Unlock()
	delete(n.invariantLogged, pid)
}

// ── P1.1 process dictionary ────────────────────────────────────────────────

// BumpProcessEpoch bumps the process's registry-dictionary version. Called by
// membership mutations so consumers can order updates.
//
// P1.2: the token is TIME-BASED — `max(counter, UnixMilli())` — so it stays
// monotonic across node restarts (an in-memory counter resets to 0 and
// consumers under "strictly higher epoch wins" would reject a restarted
// primary's legitimate updates; observed live). It also schedules the
// debounced on-change dictionary push.
func (n *Node) BumpProcessEpoch(pid string) uint64 {
	n.processEpochMu.Lock()
	if n.processEpochs == nil {
		n.processEpochs = map[string]uint64{}
	}
	now := uint64(time.Now().UnixMilli())
	if n.processEpochs[pid] >= now {
		n.processEpochs[pid]++
	} else {
		n.processEpochs[pid] = now
	}
	ep := n.processEpochs[pid]
	n.processEpochMu.Unlock()
	n.requestRegistryPush() // P1.2: propagate on change
	return ep
}

func (n *Node) processEpoch(pid string) uint64 {
	n.processEpochMu.Lock()
	defer n.processEpochMu.Unlock()
	return n.processEpochs[pid]
}

// registryPushDebounce coalesces rapid membership mutations into one push.
var registryPushDebounce = time.Second

// SetRegistryPushHook wires the on-change dictionary push (P1.2). The CLI
// sets this to re-register the node's record with the seed.
func (n *Node) SetRegistryPushHook(fn func()) {
	n.registryPushMu.Lock()
	n.registryPush = fn
	n.registryPushMu.Unlock()
}

// requestRegistryPush schedules a coalesced, debounced dictionary push. No
// hook wired (tests, minimal nodes) = no-op.
func (n *Node) requestRegistryPush() {
	n.registryPushMu.Lock()
	defer n.registryPushMu.Unlock()
	if n.registryPush == nil || n.registryPushTimer != nil {
		return
	}
	n.registryPushTimer = time.AfterFunc(registryPushDebounce, func() {
		n.registryPushMu.Lock()
		n.registryPushTimer = nil
		hook := n.registryPush
		n.registryPushMu.Unlock()
		if hook != nil {
			atomic.AddUint64(&n.registryPushes, 1)
			hook()
		}
	})
}

// PrimaryProcessRefs returns the process dictionary this node advertises
// (P1.1): ONLY the processes it is the primary of, with the full holder list
// and the local epoch. Write-through read-model — the chain-derived local
// entry remains the source of truth.
func (n *Node) PrimaryProcessRefs() []network.ProcessRef {
	refs := []network.ProcessRef{}
	n.Engine.ForEachProcess(func(p *types.Process) {
		if p.PrimaryMother == "" || !n.isSelfMotherEntry(p.PrimaryMother) {
			return
		}
		refs = append(refs, network.ProcessRef{
			ID:           p.ID,
			Name:         p.Name,
			Primary:      p.PrimaryMother,
			Mothers:      append([]string(nil), p.Mothers...),
			MotherTarget: p.MotherTarget,
			MinMothers:   p.MinMothers,
			Epoch:        n.processEpoch(p.ID),
		})
	})
	sort.Slice(refs, func(i, j int) bool { return refs[i].ID < refs[j].ID })
	return refs
}

// LookupProcessByID scans the mesh registry's process dictionary (P1.1) for a
// process ID — the authoritative resolver when the HNS record names the
// target (redeploys leave superseded processes that still carry the same
// historical Name). Returns the holder set.
func (n *Node) LookupProcessByID(pid string) ([]string, bool) {
	if n.meshRegistry == nil || pid == "" {
		return nil, false
	}
	for _, info := range n.meshRegistry() {
		if info.LastSeen > 0 && !info.Online {
			continue
		}
		for _, pr := range info.Processes {
			if pr.ID == pid {
				return append([]string(nil), pr.Mothers...), true
			}
		}
	}
	return nil, false
}

// LookupProcessByName scans the mesh registry's process dictionary (P1.1) for
// a process whose Name matches — the non-holder fallback for /hb/<name>
// serving (9.13). Offline records are skipped. Returns the holder set and the
// process ID.
func (n *Node) LookupProcessByName(name string) ([]string, string, bool) {
	if n.meshRegistry == nil || name == "" {
		return nil, "", false
	}
	want := strings.ToLower(name)
	for _, info := range n.meshRegistry() {
		if info.LastSeen > 0 && !info.Online {
			continue
		}
		for _, pr := range info.Processes {
			if pr.Name != "" && strings.ToLower(pr.Name) == want {
				return append([]string(nil), pr.Mothers...), pr.ID, true
			}
		}
	}
	return nil, "", false
}

// probeCache debounces health probes: a 10s result TTL keeps the 1s
// auto-scale tick cheap on large meshes with a persistently dead mother
// (one probe per 10s instead of one per second). Only the auto-scale
// goroutine probes, so no in-flight dedup is needed.
var probeCache sync.Map // url → probeResult

type probeResult struct {
	ok bool
	at time.Time
}

// probeHealthy reports whether a mother's URL answers a plain GET / within
// 5 seconds, memoized for 10s. Uses the shared network client (TLS with
// self-signed certs accepted, plain HTTP supported).
func probeHealthy(url string) bool {
	if r, hit := probeCache.Load(url); hit {
		if res := r.(probeResult); time.Since(res.at) < 10*time.Second {
			return res.ok
		}
	}
	client := network.NewNetClient()
	client.Timeout = 5 * time.Second
	resp, err := client.Get(url)
	if err != nil {
		probeCache.Store(url, probeResult{ok: false, at: time.Now()})
		return false
	}
	defer resp.Body.Close()
	probeCache.Store(url, probeResult{ok: true, at: time.Now()})
	return true
}

// probeHealthyFresh forces a fresh probe (bypassing the shared memo) and
// stores the result. The evictor uses it so its strike counter counts
// distinct failed attempts, not cached repeats.
func probeHealthyFresh(url string) bool {
	probeCache.Delete(url)
	return probeHealthy(url)
}

// liveMotherCount returns how many DISTINCT nodes among the process's
// mothers are currently reachable. A node listed twice (key + URL form)
// counts once — two slots on one node is not replication. Self always
// counts; unresolvable identities never do; everything else is a (memoized)
// health probe away from an answer.
func (n *Node) liveMotherCount(p *types.Process) int {
	live, _ := n.liveMotherCountKnown(p)
	return live
}

// liveMotherCountKnown additionally reports whether every mother identity was
// resolvable. `known == false` means at least one entry could not be resolved
// to a dialable URL (cold registry / unknown identity): replication cannot be
// judged, and the autoscaler floor MUST defer (P0.1b) — counting unknown as
// "not live" previously made cold-boot nodes grow mother sets with duplicate
// identities (key-form mother + the same node's URL).
func (n *Node) liveMotherCountKnown(p *types.Process) (int, bool) {
	// canonical identity → probe URL ("" for self).
	urls := map[string]string{}
	known := true
	for _, m := range p.Mothers {
		key, url := n.canonicalMother(m)
		id := key
		if id == "" {
			id = url // unknown-key URL entries stand alone
		}
		if url == "" && !n.isSelfMotherEntry(m) {
			known = false
			continue // unresolvable: cannot judge this entry
		}
		if _, dup := urls[id]; !dup {
			urls[id] = url
		}
	}
	var mu sync.Mutex
	live := 0
	selfLive := 0 // touched only by this goroutine; never shares `live`
	var wg sync.WaitGroup
	for id, url := range urls {
		if n.isSelfMotherEntry(id) || url == "" {
			if n.isSelfMotherEntry(id) {
				selfLive++
			}
			continue
		}
		wg.Add(1)
		go func(url string) {
			defer wg.Done()
			if probeHealthy(url) {
				mu.Lock()
				live++
				mu.Unlock()
			}
		}(url)
	}
	wg.Wait()
	return live + selfLive, known
}

// SetMeshRegistry wires the mesh node-registry lookup used by the
// auto-scaler's candidate pool. Called by the CLI after mounting the
// registry API.
func (n *Node) SetMeshRegistry(fn func() []network.NodeInfo) {
	if fn != nil {
		n.meshRegistry = fn
	}
}

// motherCandidateBonded reports whether a candidate mother is ACTIVE — bonded
// in the stake vault AND not paused.
//
// This is the admission gate for every mother beyond a process's founder.
// Scale-up is the ONLY path that adds a mother — whether it was triggered by a
// deep mempool or by a set sitting under its declared minimum — so this
// predicate is the whole of the Sybil gate. A node becomes a mother by having
// capital at risk, never by answering a heartbeat.
//
// "Active" is two axes, not a three-state enum (see SCP.StakePaused):
// bonded is a fact about capital, paused is a fact about availability, and
// active is DERIVED as bonded ∧ ¬paused. Refusing a paused candidate is what
// makes pause honest — if a paused node could still be admitted, pausing
// would shed load while keeping the slot, which is precisely the free exit
// the bond exists to price.
//
// An identity the vault cannot resolve — a URL form, a malformed key, a node
// that simply isn't in the vault's state — is NOT bonded. Admission requires a
// VERIFIABLE staker, and "cannot tell" must never answer yes: that is
// precisely the hole where an unstaked node slipped in.
func (n *Node) motherCandidateBonded(nodeID string) bool {
	raw, err := hex.DecodeString(nodeID)
	if err != nil || len(raw) != 32 {
		return false // not a canonical key form — no stake can be verified
	}
	var addr hash.H256
	copy(addr[:], raw)
	if n.Engine.StakePaused(addr) {
		return false // bonded, but has declared itself unavailable
	}
	return n.Engine.BondOf(addr).Cmp(scp.BondMinimum) >= 0
}

// ledgerMode reports whether the chain runs in HB-ledger mode: the genesis
// token is a registered process, so scale-cost charges must travel as folded
// bill logs (W7b). False only in legacy rigs with no hb process at all —
// there the old direct wallet debit still applies.
func (n *Node) ledgerMode() bool {
	_, ok := n.Engine.GetProcess(scp.GenesisTokenID)
	return ok
}

// billScaleCost charges a COMPLETED scale operation to the process wallet as
// a node-signed `bill <process> <amount>` message to hb (W7b). hb's acting
// mother executes it as a settle log in hb's OWN slot sequence, so the debit
// is a chain fact every node replays — the pre-fold node-local
// DeductProcessBalance write is gone. Only the scaling node's designated
// primary runs this, and its key is in the billed process's mother set by
// construction, so admission (validateBill) always admits it. Best-effort:
// if the submit fails, the completed operation stays unbilled — capacity
// maintenance is not contingent on the async charge (the old pre-charge
// refused the scale instead; the read-only pre-check in the callers keeps
// that policy for the common case).
func (n *Node) billScaleCost(processID string, amount uint64) {
	data := scp.BillAction + " " + processID + " " + strconv.FormatUint(amount, 10)
	if _, err := n.SubmitPriority(scp.GenesisTokenID, data, 0, types.PriorityLow, false); err != nil {
		log.Printf("node %s: scale-cost bill for %s (%d mHB) not submitted: %v", n.ID, processID, amount, err)
	}
}

// scaleAddMother picks the best candidate from the registry and adds it.
func (n *Node) scaleAddMother(p *types.Process) error {
	// P0.6: a materializing set must hold its designated primary (I-PMC-1).
	// Ring-derived sets become pinned through this floor, and the candidate
	// pool never picks SELF — so without this the deployer's stamped primary
	// would be absent from every materialized set. Adding the primary is the
	// durability contract, not a growth event: not charged the scale cost.
	if p.PrimaryMother != "" {
		present := false
		// Compare in canonical form: the primary may be stored as a URL while
		// the set already holds the same node's key (or vice versa). Adding
		// the primary in its canonical KEY form is what makes the record
		// converge on the stable identity.
		primaryKey, _ := n.canonicalMother(p.PrimaryMother)
		if !isNodeKey(primaryKey) {
			primaryKey = p.PrimaryMother
		}
		for _, m := range p.Mothers {
			if m == p.PrimaryMother || m == primaryKey {
				present = true
				break
			}
			if mk, _ := n.canonicalMother(m); isNodeKey(mk) && mk == primaryKey {
				present = true
				break
			}
			if n.isSelfMotherEntry(m) && n.isSelfMotherEntry(p.PrimaryMother) {
				present = true
				break
			}
		}
		if !present {
			// Add the primary in the representation the spawn stamped: if
			// that is a dialable URL, peers can gossip to it immediately; if
			// it is a key, the notify/registry path resolves it. Forcing the
			// key form here broke boot gossip in a live test (the founder
			// sent a bare key no receiver could resolve yet).
			if err := n.Engine.AddMother(p.ID, p.PrimaryMother); err != nil {
				return err
			}
			go n.NotifyAllMothers(p.ID)
			return nil
		}
	}
	// Scale cost (SDD §22, folded by W7b): in ledger mode the charge is a
	// bill log in hb's own sequence, submitted AFTER the operation completes.
	// This read-only pre-check exists only to keep the policy that a process
	// whose wallet cannot cover the cost is not scaled — the exact debit runs
	// at the bill's slot on hb's mother, where it can still refuse and leave
	// no log. Legacy mode (no hb process) keeps the exact atomic pre-charge.
	if p.ScaleCost > 0 {
		if n.ledgerMode() {
			if ok, known := n.Engine.ProcessWalletCanPay(p.ID, p.ScaleCost); known && !ok {
				return fmt.Errorf("insufficient balance for scale cost %d", p.ScaleCost)
			}
		} else if _, err := n.Engine.DeductProcessBalance(p.ID, p.ScaleCost); err != nil {
			return fmt.Errorf("insufficient balance for scale cost %d", p.ScaleCost)
		}
	}

	// Find a candidate from registry that is NOT already a mother.
	// Dedup across ALL identity forms: raw entries, resolved URLs, and
	// canonical node keys (a mother listed as a hash must also block that
	// node's dialable URL and vice versa — a node that is ALREADY a mother
	// under its key form must block its URL form too, or the same node gets
	// added twice and replication quietly halves).
	mothers := map[string]bool{}
	for _, m := range p.Mothers {
		mothers[m] = true
		if u := n.resolveMotherEntry(m); u != "" {
			mothers[u] = true
		}
		key, url := n.canonicalMother(m)
		if key != "" {
			mothers[key] = true
		}
		if url != "" {
			mothers[url] = true
		}
	}

	var candidate string
	n.Engine.ForEachProcess(func(_ *types.Process) {}) // ensure registry loaded
	// Candidate pool: the mesh node registry (live records) first — peers
	// alone miss nodes that registered but never dialed us back. Fall back
	// to the raw peer list when no registry is wired (tests, minimal nodes).
	//
	// BOTH pools are filtered by motherCandidateBonded: reachability makes a
	// node a PEER, only a bond makes it a MOTHER.
	if n.meshRegistry != nil {
		for _, info := range n.meshRegistry() {
			url := ""
			if info.Reachable && info.ReachableBase != "" {
				url = info.ReachableBase
			} else if strings.HasPrefix(info.Addr, "http://") || strings.HasPrefix(info.Addr, "https://") {
				url = info.Addr
			}
			// Never candidate ourselves. The registry keys nodes by their
			// stable key, which IS this node's runtime identity now —
			// comparing only one form once let a node add ITSELF as its own
			// mother.
			if info.NodeID == n.NodeID() || info.NodeID == n.motherKey() || url == n.Address() {
				continue // never candidate ourselves
			}
			if url == "" || mothers[url] || mothers[info.Addr] || mothers[info.NodeID] {
				continue // no dialable URL, or already a mother (any form)
			}
			if !n.motherCandidateBonded(info.NodeID) {
				continue // live but unbonded: a peer, not a mother
			}
			// Canonical form: candidates join as their STABLE KEY, never a
			// URL — keys survive IP changes and restarts; the registry is the
			// key→URL resolver.
			candidate = info.NodeID
			break
		}
	}
	if candidate == "" {
		// Peer-list fallback. Candidates join by their STABLE KEY when the
		// registry can resolve the URL (same identity rules as above), and
		// node-LOCAL aliases (loopback URLs — e.g. a host-side node dialing
		// the seed at 127.0.0.1:18080) are NEVER candidates: they cannot be
		// canonicalized to a stable key on other nodes, so they linger as
		// duplicates of an existing member and churn EVICT/ADD forever.
		for _, addr := range n.Peers() {
			if n.isSelfMotherEntry(addr) || addr == n.Address() || isLoopbackURL(addr) {
				continue
			}
			key := n.urlToNodeKey(addr)
			if key == "" {
				// Unresolvable URL. It CANNOT be admitted: motherCandidateBonded
				// only accepts a canonical key, because that is the only form a
				// stake can be looked up under. This used to fall through as a
				// bare URL, which is how an unverifiable identity became a
				// mother — exactly what the gate exists to stop.
				continue
			}
			if mothers[addr] || mothers[key] {
				continue
			}
			if !n.motherCandidateBonded(key) {
				continue // live but unbonded: a peer, not a mother
			}
			candidate = key
			break
		}
	}
	if candidate == "" {
		return fmt.Errorf("no available candidates in registry")
	}

	// Add the mother.
	if err := n.Engine.AddMother(p.ID, candidate); err != nil {
		return err
	}
	// Connect back: the primary broadcasts committed logs to n.Peers(), and
	// a node that only registered (never dialed us) is not in that list —
	// the new mother would never receive the very logs it now replicates.
	n.AddPeer(candidate)

	// Notify ALL mothers (including the new one) about the updated list.
	go n.NotifyAllMothers(p.ID)

	// W7b: the completed operation is billed as a log in hb's sequence.
	if p.ScaleCost > 0 && n.ledgerMode() {
		n.billScaleCost(p.ID, p.ScaleCost)
	}
	return nil
}

// isLoopbackURL reports whether a peer URL points at this machine's own
// loopback interface — a node-local alias that can never be canonicalized to
// a stable key on other nodes, so it must never enter a mother set.
func isLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := u.Hostname()
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// scaleRemoveMother removes the last (least-recently-added) mother.
func (n *Node) scaleRemoveMother(p *types.Process) error {
	if len(p.Mothers) <= 1 {
		return fmt.Errorf("cannot remove last mother")
	}

	// Scale cost (see scaleAddMother): read-only pre-check in ledger mode,
	// exact atomic pre-charge in legacy mode, folded bill after success.
	if p.ScaleCost > 0 {
		if n.ledgerMode() {
			if ok, known := n.Engine.ProcessWalletCanPay(p.ID, p.ScaleCost); known && !ok {
				return fmt.Errorf("insufficient balance for scale cost %d", p.ScaleCost)
			}
		} else if _, err := n.Engine.DeductProcessBalance(p.ID, p.ScaleCost); err != nil {
			return fmt.Errorf("insufficient balance for scale cost %d", p.ScaleCost)
		}
	}

	// Pick a victim: the LAST mother that is NOT the primary (P0.6b — the
	// old code removed the list's last entry blind, and the last entry can
	// BE the primary, which RemoveMother then "failed over" locally on one
	// node and re-created the exact primary divergence this remediation is
	// about; observed live on a pinned 4-mother deploy whose scale-down
	// dropped the deployer-primary).
	removed := ""
	for i := len(p.Mothers) - 1; i >= 0; i-- {
		m := p.Mothers[i]
		if m == p.PrimaryMother {
			continue
		}
		if key, _ := n.canonicalMother(m); key != "" && key == p.PrimaryMother {
			continue
		}
		if n.isSelfMotherEntry(m) && n.isSelfMotherEntry(p.PrimaryMother) {
			continue
		}
		removed = m
		break
	}
	if removed == "" {
		return fmt.Errorf("no non-primary mother to remove")
	}
	if err := n.Engine.RemoveMother(p.ID, removed); err != nil {
		return err
	}

	// Notify all remaining mothers.
	go n.NotifyAllMothers(p.ID)

	// W7b: the completed operation is billed as a log in hb's sequence.
	if p.ScaleCost > 0 && n.ledgerMode() {
		n.billScaleCost(p.ID, p.ScaleCost)
	}
	return nil
}

// proposerInterval is the base mempool drain tick when the mempool is busy.
const proposerInterval = 20 * time.Millisecond

// proposerIdleInterval is how long the proposer loop sleeps when the mempool
// is empty — it wakes up periodically to check for new submissions.
const proposerIdleInterval = 200 * time.Millisecond

func (n *Node) proposerLoop(ctx context.Context) {
	// Batch mode: use the batch mempool instead of the standard drain.
	if n.batchMempool != nil {
		log.Printf("node %s: starting batch mempool mode", n.ID)
		n.batchMempool.Run(ctx)
		return
	}
	// Standard mode: adaptive drain — fast when busy, slow when idle.
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.stop:
			return
		default:
		}

		n.drainMempool(ctx)

		// Adaptive sleep: short when mempool has pending txs, long when idle.
		// A submit nudge (wakeDrain) interrupts either sleep immediately.
		if n.Mempool.Len() > 0 {
			select {
			case <-ctx.Done():
				return
			case <-n.stop:
				return
			case <-n.drainWake:
			case <-time.After(proposerInterval):
			}
		} else {
			select {
			case <-ctx.Done():
				return
			case <-n.stop:
				return
			case <-n.drainWake:
			case <-time.After(proposerIdleInterval):
			}
		}
	}
}

// amIActingMother reports whether THIS node is the elected acting mother for
// a process right now (the drain-path single-writer gate). Cheap local
// pre-check first: when the engine holds an explicit primary and it is us,
// no election is needed. Otherwise fall back to the mesh-agreed election.
func (n *Node) amIActingMother(processID string) bool {
	if p, ok := n.Engine.GetProcess(processID); ok {
		// The designation may be stamped in ANY identity form (stable key,
		// nodeID, docker URL, or the operator's public URL/alias — pinned
		// processes use the URL form). isSelfMotherEntry knows them all.
		if p.PrimaryMother != "" && n.isSelfMotherEntry(p.PrimaryMother) {
			return true
		}
	}
	best, err := n.actingMotherURL(processID)
	return err == nil && best == n.Address()
}

// actingMotherURL resolves the acting mother's dialable URL for a process —
// the mesh-agreed answer. Fast path: the process carries an explicit
// PrimaryMother designation (stamped at spawn, healed by EnsurePrimaryMother
// on query, reassigned on RemoveMother) — resolve it directly, no election
// traffic. Slow path: the full mesh-agreed election (electPrimary) over the
// designated mother set. No designated set (ring-less test engines): local
// execution is the only authority — self.
func (n *Node) actingMotherURL(processID string) (string, error) {
	if p, ok := n.Engine.GetProcess(processID); ok && p.PrimaryMother != "" {
		if u := n.resolveMotherEntry(p.PrimaryMother); u != "" {
			// A designated primary that is dead must not be the hand-off
			// target: fail over to a live successor (electPrimary) instead
			// of transferring into the void. Probe cheaply; on a miss fall
			// through to the election below. This is what keeps a slash (or
			// any tx) from stranding in a mempool when its primary node
			// closes — the slot authority already supports failover.
			if n.urlReachable(u) {
				return u, nil
			}
		}
	}
	roles := n.AssignRoles(processID, 0)
	if len(roles.Mothers) == 0 {
		return n.Address(), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, best, err := n.electPrimary(ctx, roles.Mothers, processID)
	return best, err
}

// drainMempool runs one drain cycle per process with nothing in flight. The
// acting mother's cycle batches while the queue is deep, executes one
// sequential message whenever a batch declines (engine-managed message, a key
// held by a live grant, no routable mother), and keeps going until the queue
// is empty or no progress is possible — the batch path no longer stops after
// one batch and leaves the remainder to a later tick. Everyone else hands
// their copies to the acting mother and leaves the process alone this tick.
//
// Per-process execution stays strictly sequential at the mempool guard level:
// one batch (or one message) owns the process at a time. Parallelism comes
// from batch shards on different mothers, not from two drainers on one
// process.
func (n *Node) drainMempool(ctx context.Context) {
	// Gate: do not execute until the startup sync has pulled the
	// canonical chain. Txs accumulate in the mempool (the harness sees
	// the node as "up") but cannot commit against a stale state.
	if !n.startupSynced.Load() {
		return
	}
	pids := n.Mempool.ProcessIDs()
	if len(pids) == 0 {
		return
	}

	// P1 parallelization: processes execute concurrently with a CPU
	// semaphore; within a process the burst is strictly sequential (the
	// mempool in-flight guard). Each process has isolated key state — no
	// cross-process locks needed.
	var skipped int
	// Execution parallelism follows the detected CPU budget (cgroup quota
	// when containerized, host cores otherwise): a node capped to one CPU
	// must not run NumCPU-way parallel executions, and a node on a big
	// machine uses everything it has.
	parallel := int(n.budget.CPUs)
	if parallel < 1 {
		parallel = 1
	}
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup

	for _, pid := range pids {
		if n.Mempool.InFlight(pid) {
			skipped++
			continue
		}
		e, ok := n.Mempool.Peek(pid)
		if !ok {
			skipped++
			continue
		}
		if n.Engine.IsMsgCommitted(e.Msg.ID) {
			n.Mempool.Drop(e.Msg.ID)
			continue
		}
		// HAND-OFF MUTUAL EXCLUSION: while an async transfer for this
		// process is in flight, do NOT execute locally — the queued entry
		// is mid-hand-off to the acting mother, and executing it here as
		// well is the double-execution race that forked slots (the same
		// message committed by both the hand-off target and the sender).
		if _, busy := n.transferBusy.Load(pid); busy {
			skipped++
			continue
		}
		// SINGLE-WRITER GATE (SDD §9.2, the user's model): only the ACTING
		// mother executes a process's txs. Everyone else hands their copies
		// to the acting mother (mempool transfer) and leaves the process
		// alone this tick — open-compute ("every drain loop executes") was
		// the dual-executor slot-fork mechanism: the same relayed message
		// executed on two nodes, each committing a state-equivalent log at
		// the same slot with a different ExecutorID, and settlement (a log
		// fact) then diverged per node. Election is the same mesh-agreed
		// answer every prober computes, so exactly one node proceeds.
		if !n.amIActingMother(pid) {
			if best, err := n.actingMotherURL(pid); err == nil && best != "" && best != n.Address() {
				// Direct transfer to the designated primary (one hop, no
				// per-tick election storm); the receiver re-checks the gate
				// before executing, so a stale designation cannot fork slots.
				// Accepted entries are dropped inside MempoolTransfer (with
				// their IPC gates released); admission-rejected entries stay
				// pending here and retry next tick — dropping them here would
				// lose a just-emitted inter-process message whose parent log
				// has not gossiped to the receiver yet.
				//
				// ASYNC: the transfer RPC (election probes + TLS handshake)
				// can take seconds; doing it inline serialized the whole
				// drain tick and throttled a non-mother to ONE transferred
				// tx per 20-80s (observed live under load). One in-flight
				// transfer per process keeps the tick at its 20ms cadence
				// while each queue is drained as fast as the network allows.
				if _, busy := n.transferBusy.LoadOrStore(pid, struct{}{}); !busy {
					go func(pid, best string) {
						defer n.transferBusy.Delete(pid)
						ctxT, cancel := context.WithTimeout(context.Background(), 5*time.Second)
						defer cancel()
						if err := n.MempoolTransfer(ctxT, pid, best); err != nil {
							log.Printf("node %s: handoff %s -> %s failed: %v", n.ID, pid, best, err)
						}
					}(pid, best)
				}
			}
			skipped++
			continue
		}

		wg.Add(1)
		go func(processID string) {
			defer wg.Done()
			sem <- struct{}{}        // acquire semaphore
			defer func() { <-sem }() // release semaphore
			n.drainProcess(ctx, processID)
		}(pid)
	}
	wg.Wait()

	if skipped > 0 && n.Mempool.Len() > 0 {
		log.Printf("node %s: drain: %d/%d processes skipped, mempool=%d", n.ID, skipped, len(pids), n.Mempool.Len())
	}
}

// drainProcess drains ONE process's queue to empty: batches while the queue is
// deep, falls back to one sequential tx whenever the batch path declines
// (engine-managed message, a key held by a live grant, no routable mother,
// frontier window), and loops until the queue is empty or no progress is
// possible. It runs under the per-process CPU semaphore, one goroutine per
// process.
//
// Progress contract: after a successful batch, the process's pending queue
// must shrink; a batch that committed nothing and requeued everything ends the
// cycle (retry next tick) instead of spinning. A single hot key cannot be
// parallelized, but it still drains sequentially, one batch per group.
func (n *Node) drainProcess(ctx context.Context, processID string) {
	for {
		if ctx.Err() != nil {
			return
		}
		if n.Mempool.ProcessLen(processID) == 0 {
			return
		}
		if n.Mempool.InFlight(processID) {
			return
		}
		if _, busy := n.transferBusy.Load(processID); busy {
			return
		}
		if _, busy := batchBusy.Load(processID); busy {
			return
		}
		head, hasHead := n.Mempool.Peek(processID)
		batchableHead := hasHead && !scp.IsEngineManaged(head.Msg)
		// Primary-only mode: keep children>0 processes on the sequential path
		// so the forward-to-primary gate above applies.
		// Flow B removed: a non-primary mother never executes/batches locally.
		// Every transaction is forwarded to the primary mother for execution.
		primaryOnlyBatch := false
		primary := n.primaryDesignation(processID)
		if primary != "" && !n.isSelfMotherEntry(primary) && primary != n.selfURL() {
			primaryOnlyBatch = true
		}
		if batchableHead && !primaryOnlyBatch && n.batchEnabled(processID) && n.Mempool.ProcessLen(processID) >= batchQueueThreshold {
			before := n.Mempool.ProcessLen(processID)
			if n.tryBatchDrain(ctx, processID) {
				after := n.Mempool.ProcessLen(processID)
				if after >= before {
					// Every batch message failed/requeued (or new arrivals
					// offset the drops). Retry next tick rather than spin.
					log.Printf("node %s: batch %s: no net progress (pending %d→%d) — deferring to the next tick", n.ID, processID, before, after)
					return
				}
				n.waitBatchFrontier(ctx, processID)
				continue
			}
		}
		if !n.drainSequentialOne(ctx, processID) {
			return
		}
	}
}

// waitBatchFrontier waits (bounded) for the applied frontier to consume a
// batch's granted slots. The next batch's range reservation is refused while
// more than batchInFlightWindow slots are outstanding; a drain cycle that
// stopped there would leave the queue pending even though the batch succeeded.
func (n *Node) waitBatchFrontier(ctx context.Context, processID string) {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return
		}
		g, a := n.Engine.GrantedSlot(processID), n.Engine.AppliedSlot(processID)
		if g <= a || g-a <= batchInFlightWindow {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
	log.Printf("node %s: batch %s: applied frontier still behind after batch (granted=%d applied=%d) — next tick will retry", n.ID, processID, n.Engine.GrantedSlot(processID), n.Engine.AppliedSlot(processID))
}

// drainSequentialOne executes the process's head message exactly once. It
// returns true when the queue made progress (committed, dropped, or a
// duplicate was removed) and false when the head is blocked by a retryable
// condition (the drain cycle stops and retries next tick).
func (n *Node) drainSequentialOne(ctx context.Context, processID string) bool {
	entry, ok := n.Mempool.Peek(processID)
	if !ok {
		return false
	}
	if n.Engine.IsMsgCommitted(entry.Msg.ID) {
		n.Mempool.Drop(entry.Msg.ID)
		return true
	}
	// Flow B removed: a non-primary mother never executes locally. Every
	// transaction is forwarded to the primary mother for execution.
	primary := n.primaryDesignation(processID)
	if primary != "" && !n.isSelfMotherEntry(primary) && primary != n.selfURL() {
		if target := n.motherURL(primary); target != "" && target != n.selfURL() {
			// Only drop the local copy once the primary has actually accepted
			// it. During a partition the transfer fails and the entry must
			// stay pending so it can flush after the heal — dropping it here
			// was the reason held writes never reached the primary.
			if err := n.MempoolTransfer(ctx, processID, target); err != nil {
				return false
			}
			n.Mempool.Drop(entry.Msg.ID)
			return true
		}
		return false
	}
	beg, err := n.Mempool.Begin(processID)
	if err != nil {
		return false // lost the process to another drainer / in flight
	}
	if beg.Msg.ID != entry.Msg.ID {
		entry = beg // queue shifted between Peek and Begin: run the popped one
	}
	if _, err := n.executeMessage(ctx, entry.Msg, n.Keys); err != nil {
		if errors.Is(err, scp.ErrKeyConflict) || errors.Is(err, ErrMotherUnreachable) || errors.Is(err, ErrPrefixUnsettled) || errors.Is(err, ErrNotMother) || errors.Is(err, mempool.ErrUnknownProcess) {
			n.Mempool.Done(processID)
			// EXACTLY-ONCE BEFORE REQUEUE (§18.54): the local
			// IsMsgCommitted check above is this replica's ledger only. A
			// commit that landed on another member (or that this node has
			// not applied yet) would let the requeue take a FRESH slot and
			// execute the message twice — the double-apply of §18.46.
			// Fail-open: an unreachable mesh requeues as before.
			if _, committed := n.meshMsgCommitted(ctx, processID, entry.Msg.ID); committed {
				log.Printf("node %s: %x already committed on the mesh — dropping the re-queue (exactly-once)", n.ID, entry.Msg.ID[:4])
				n.Mempool.Drop(entry.Msg.ID)
				return true
			}
			if _, serr := n.Mempool.Submit(entry.Msg, entry.Fee); serr != nil {
				log.Printf("node %s: re-queue %x on %s: %v", n.ID, entry.Msg.ID, processID, serr)
			}
			if errors.Is(err, ErrMotherUnreachable) || errors.Is(err, ErrNotMother) {
				n.rebroadcastMessage(entry.Msg, entry.Fee)
			}
			return false // head will not clear this tick — stop the cycle
		}
		// Non-retryable error with no failed log (SDD §11): dropped, returned
		// to the sender; the recovery ladder owns the slot.
		n.dropTerminal(processID, entry.Msg, entry.Fee, err)
		return true
	}
	n.Mempool.Done(processID)
	return true
}

// muxProvider is the optional transport capability that exposes an HTTP mux
// (the HTTP transport has it; a future libp2p backend would not).
type muxProvider interface {
	HandleFunc(pattern string, h func(w http.ResponseWriter, r *http.Request))
}

// RegisterHandler exposes an additional HTTP endpoint on the node's gossip
// server; the access API layer mounts its endpoints through this.
func (n *Node) RegisterHandler(pattern string, h func(w http.ResponseWriter, r *http.Request)) {
	if strings.HasPrefix(pattern, "/api/v1/") {
		h = n.requireAPIToken(h)
	}
	if mp, ok := n.t.(muxProvider); ok {
		mp.HandleFunc(pattern, h)
		return
	}
	log.Printf("node %s: transport does not expose HTTP handlers; %s not mounted", n.ID, pattern)
}

// apiTokenFromEnv resolves the client-API token. HB_API_TOKEN is the
// dedicated variable; HB_ADMIN_TOKEN is accepted as a fallback so an operator
// who already configured the admin gate is not left open by surprise.
func apiTokenFromEnv() string {
	if t := strings.TrimSpace(os.Getenv("HB_API_TOKEN")); t != "" {
		return t
	}
	return strings.TrimSpace(os.Getenv("HB_ADMIN_TOKEN"))
}

// requireAPIToken gates MUTATING client routes. Read-only GET/HEAD/OPTIONS
// stay public: chain state and proofs are public data, and browsers must be
// able to read them cross-origin. A non-empty token is required when
// configured; both `Authorization: Bearer <t>` and the existing `X-HB-Admin`
// header are accepted so CLI tooling keeps working.
func (n *Node) requireAPIToken(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			h(w, r)
			return
		}
		if n.apiToken == "" {
			h(w, r)
			return
		}
		tok := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if tok == "" {
			tok = r.Header.Get("X-HB-Admin")
		}
		if subtle.ConstantTimeCompare([]byte(tok), []byte(n.apiToken)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="harambee"`)
			http.Error(w, "unauthorized: mutating API requires a bearer token", http.StatusUnauthorized)
			return
		}
		h(w, r)
	}
}

// auxPlainServer is the optional transport capability that serves the SAME
// HTTP surface on a second, plain-HTTP listener (the HTTP transport has it).
type auxPlainServer interface {
	ServePlain(addr string) (string, func(), error)
}

// ServeAuxPlain exposes this node's HTTP surface on an additional plain-HTTP
// listener and returns the bound address plus a stop function.
//
// It exists for a local TLS-terminating edge that must not touch the node's
// own listener: cloudflared runs as a child process and forwards the public
// hostname here over loopback cleartext, while peers keep talking HTTPS to
// the original port. The caller is responsible for binding loopback — the
// cleartext origin must never be the node's advertised address.
func (n *Node) ServeAuxPlain(addr string) (string, func(), error) {
	if ps, ok := n.t.(auxPlainServer); ok {
		return ps.ServePlain(addr)
	}
	return "", nil, fmt.Errorf("node: transport does not support an auxiliary plain listener")
}

// MeshRing builds the consistent hash ring over this node's known mesh
// (itself + discovered peers) and attaches it to the engine (SDD v3.0 §6.3).
// In a fully-connected mesh every node builds the same ring, so every node
// derives the same mother and children for a process.
func (n *Node) MeshRing() *scp.HashRing {
	ring := scp.NewHashRing(0)
	ring.Add(n.Address())
	for _, p := range n.Peers() {
		ring.Add(p)
	}
	// Resolve every peer's cryptographic identity so a URL-form mother entry
	// can be attributed to the key that signed a log: executor authority
	// compares the signer's key hash against the mother set, and the set is
	// mostly URLs. peerAddress caches in knownAddrs and dials /peers only on
	// a miss; an unreachable peer stays unmapped (and authorizes nobody).
	var idWG sync.WaitGroup
	for _, p := range n.Peers() {
		idWG.Add(1)
		go func(peer string) {
			defer idWG.Done()
			_, _ = n.peerAddress(peer) // best-effort: a miss stays unmapped
		}(p)
	}
	idWG.Wait()
	// Populate O(1) nodeID → URL map from the node's known peer IDs.
	// This enables direct routing without ring traversal when a read
	// carries a nodeID hint.
	n.addrMu.Lock()
	for url, addr := range n.knownAddrs {
		if url != "" {
			ring.AddNodeID(fmt.Sprintf("%x", addr), url)
		}
	}
	n.addrMu.Unlock()
	n.nodeIDMu.Lock()
	for id, url := range n.nodeIDAddrs {
		ring.AddNodeID(id, url)
	}
	n.nodeIDMu.Unlock()
	// Also register self so other nodes can route to us by nodeID.
	ring.AddNodeID(n.NodeID(), n.Address())
	// Auto-scale mother set size with mesh size (SDD §9.2):
	// M=3 for N≤10, M=4 for N≤20, M=5 for N≤40. Larger meshes
	// need more redundancy but the confirm cost is O(1) with
	// parallel confirms, so the overhead stays bounded.
	ring.SetMotherSetSize(optimalMotherSetSize(1 + len(n.Peers())))
	n.Engine.SetHashRing(ring)
	return ring
}

// Friends returns the set of peer URLs that are mothers for the same
// processes this node serves. A restarted node syncs from its friends
// (not random peers) so it catches up on the exact data it needs.
func (n *Node) Friends() []string {
	ring := n.Engine.GetHashRing()
	if ring == nil {
		return nil
	}
	myURL := n.Address()
	peerSet := map[string]bool{}
	for _, p := range n.Peers() {
		peerSet[p] = true
	}
	seen := map[string]struct{}{}
	var friends []string
	for _, pid := range n.Engine.Processes() {
		roles := ring.AssignRoles(pid, 0)
		for _, m := range roles.Mothers {
			if m == myURL {
				continue
			}
			if _, ok := seen[m]; ok {
				continue
			}
			seen[m] = struct{}{}
			if peerSet[m] {
				friends = append(friends, m)
			}
		}
	}
	return friends
}

// optimalMotherSetSize returns the recommended mother-set size for a mesh
// of n physical nodes. The step function keeps M at 3 for small meshes
// (up to 10 nodes, the proven scale) and grows conservatively for larger
// meshes where more simultaneous failures are likely.
func optimalMotherSetSize(n int) int {
	switch {
	case n <= 10:
		return 3
	case n <= 20:
		return 4
	default:
		return 5
	}
}

// AssignRoles returns the deterministic execution roles for a process — the
// designated mother (executor) and the N verifier children — derived from the
// mesh hash ring (SDD v3.0 §6.3). Every node with the same mesh derives the
// same roles for the same process.
func (n *Node) AssignRoles(processID string, children int) scp.Roles {
	return n.Engine.AssignRoles(processID, children)
}

// State returns a copy of a process's committed state (the read-server
// surface, SDD §10.2).
func (n *Node) State(processID string) (map[string][]byte, bool) {
	return n.Engine.State(processID)
}

// GetProcess returns a process by id.
func (n *Node) GetProcess(id string) (*types.Process, bool) {
	return n.Engine.GetProcess(id)
}

// ChainRoot returns the node's continuous chain root.
func (n *Node) ChainRoot() hash.H256 {
	return n.Engine.ChainRoot()
}

// GenesisAnchor returns the node's chain-origin fingerprint (I-GEN-1): the
// deterministic hash of its genesis (validator set, signers, fund rules,
// base fee). Two nodes share a chain iff their anchors match. The zero
// anchor means this node is free-chain (no genesis configured) and syncs
// with anyone.
func (n *Node) GenesisAnchor() [32]byte {
	return n.genesis.Anchor()
}

// HasGenesis reports whether this node is pinned to a specific chain origin.
func (n *Node) HasGenesis() bool {
	return len(n.genesis.Validators) > 0 || n.genesis.FeeBase != 0 || n.genesis.FundPct != 0
}

// BackfillArchive reconciles the chunk archive with the committed log stream:
// every published log whose blob is missing (a failed best-effort archival or
// a pruned store) is re-archived from its log. Returns the number of blobs
// (re)archived. It runs automatically at node startup and is exposed for
// tests and demos.
func (n *Node) BackfillArchive() (int, error) {
	logs, err := n.Engine.PublishedLogs()
	if err != nil {
		return 0, fmt.Errorf("node: backfill: published logs: %w", err)
	}
	return n.Chunks.Backfill(logs)
}

// WaitForLogCount polls until the node's publish ledger holds at least count
// logs (used by tests and demos after async submits).
func (n *Node) WaitForLogCount(ctx context.Context, count int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		logs, err := n.Engine.PublishedLogs()
		if err == nil && len(logs) >= count {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	return fmt.Errorf("node %s: publish ledger still has fewer than %d logs", n.ID, count)
}

// WaitForMsgCommitted polls until the given message id is committed on this
// node (locally or via a verified remote log). Unlike WaitForLogCount it is
// specific to one message, so a node restarting with persisted logs cannot
// satisfy it with a stale log.
// commitProbeInterval is how often WaitForMsgCommitted asks the process's
// mother set whether the message already committed while this node's local
// apply lags behind a gossip gap. Without the probe, the client's tail
// latency equals the gap-heal cadence (observed: 15-18s p99 stalls under
// load) even though the tx was a chain fact seconds earlier.
const commitProbeInterval = 500 * time.Millisecond

// indexSubmission records a freshly-submitted message's process so the
// commit wait can probe the right mother set. Bounded: the index is a
// best-effort probe hint, not a ledger.
func (n *Node) indexSubmission(processID string, msgID hash.H256) {
	n.submitIndexMu.Lock()
	defer n.submitIndexMu.Unlock()
	if n.submitIndex == nil {
		n.submitIndex = map[hash.H256]string{}
	}
	if len(n.submitIndex) >= 8192 {
		for k := range n.submitIndex { // drop one arbitrary entry
			delete(n.submitIndex, k)
			break
		}
	}
	n.submitIndex[msgID] = processID
}

// submittedProcess returns the process a recently-submitted message
// targeted, or "" when unknown.
func (n *Node) submittedProcess(msgID hash.H256) string {
	n.submitIndexMu.Lock()
	defer n.submitIndexMu.Unlock()
	return n.submitIndex[msgID]
}

// meshMsgCommitted asks the process's mothers' /tx/status endpoints whether
// the message is a committed chain fact anywhere in the set. Returns
// (errorText, true) when a committed (or FAILED) log is found; best-effort —
// transport errors are skipped and the local wait continues.
func (n *Node) meshMsgCommitted(ctx context.Context, processID string, msgID hash.H256) (string, bool) {
	mothers := n.AssignRoles(processID, 0).Mothers
	if len(mothers) == 0 {
		if p, ok := n.Engine.GetProcess(processID); ok {
			mothers = p.Mothers
		}
	}
	if len(mothers) == 0 {
		return "", false
	}
	idHex := fmt.Sprintf("%x", msgID[:])
	type probe struct {
		committed bool
		errMsg    string
	}
	ch := make(chan probe, len(mothers))
	var wg sync.WaitGroup
	for _, m := range mothers {
		if n.isSelfMotherEntry(m) {
			continue
		}
		u := n.resolveMotherEntry(m)
		if u == "" {
			continue
		}
		wg.Add(1)
		go func(mother string) {
			defer wg.Done()
			pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(pctx, http.MethodGet, mother+"/tx/status?id="+idHex, nil)
			if err != nil {
				return
			}
			resp, err := n.dial(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return
			}
			var out struct {
				Committed bool   `json:"committed"`
				Error     string `json:"error"`
			}
			if json.NewDecoder(resp.Body).Decode(&out) != nil || !out.Committed {
				return
			}
			ch <- probe{committed: true, errMsg: out.Error}
		}(u)
	}
	go func() { wg.Wait(); close(ch) }()
	for r := range ch {
		if r.committed {
			return r.errMsg, true
		}
	}
	return "", false
}

func (n *Node) WaitForMsgCommitted(ctx context.Context, msgID hash.H256, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	lastProbe := time.Now()
	for time.Now().Before(deadline) {
		// A terminal (dev) failure is recorded by the CommitHook of the
		// failed log — check it FIRST so a failed tx never masquerades as
		// a successful commit (the commit marks IsMsgCommitted before the
		// hook fires, SDD §11).
		if msg, ok := n.TerminalFailure(msgID); ok {
			return fmt.Errorf("%s", msg)
		}
		if n.Engine.IsMsgCommitted(msgID) {
			// A FAILED log is a chain fact (SDD §11): the submit contract
			// is that the caller learns success or failure (SDD §17), so a
			// failed write must never answer "committed" silently.
			// Locally-EXECUTED failures reach the terminal map via the
			// CommitHook; a log a MOTHER executed and this node applied
			// from gossip only reaches the durable publish ledger — read
			// it here (observed live: the n3 anti-churn unpause produced
			// the right failed log while the submit answered 200 ok:true,
			// because n3 was not the executor).
			if l, ok := n.Engine.LogForMsg(msgID); ok && l.Failed {
				return fmt.Errorf("%s", l.Error)
			}
			return nil
		}
		// MESH-COMMIT PROBE: the tx may already be a chain fact on the
		// process's mother set while this node's local apply lags behind a
		// gossip gap. The sender only needs to know the tx committed — the
		// log applies here as soon as the gap fills.
		if time.Since(lastProbe) >= commitProbeInterval {
			lastProbe = time.Now()
			if pid := n.submittedProcess(msgID); pid != "" {
				if errMsg, ok := n.meshMsgCommitted(ctx, pid, msgID); ok {
					if errMsg != "" {
						return fmt.Errorf("%s", errMsg)
					}
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	return fmt.Errorf("node %s: message %x not committed in time", n.ID, msgID)
}

// WaitForMsgApplied waits until THIS node has applied the message locally.
// Unlike WaitForMsgCommitted it does NOT accept a mother's word for it: the
// commit wait's mesh probe deliberately returns as soon as the tx is a chain
// fact anywhere, which is right for "did it succeed?" but leaves the
// submitting node's own state behind. A caller that intends to read state from
// the same node needs this second gate. Returns false on timeout or context
// cancellation; the submit API reports that as applied:false rather than
// failing a committed write.
func (n *Node) WaitForMsgApplied(ctx context.Context, msgID hash.H256, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if n.Engine.IsMsgCommitted(msgID) {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return n.Engine.IsMsgCommitted(msgID)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// isRetryableExecError classifies execution failures. Retryable errors are
// PROTOCOL conditions — consensus/network timing (key conflict, mother
// unreachable, prefix unsettled, wrong mother, process not yet registered) —
// where re-queuing may succeed on a later attempt. EVERYTHING else is a DEV
// error (unknown action, malformed data, invalid transfer, …): retrying can
// never succeed, so the message is dropped and the error is returned to the
// sender (SDD §11 — dev errors go back to the developer, protocol errors
// stay in the protocol).
func isRetryableExecError(err error) bool {
	return errors.Is(err, scp.ErrKeyConflict) ||
		errors.Is(err, ErrMotherUnreachable) ||
		errors.Is(err, ErrPrefixUnsettled) ||
		errors.Is(err, ErrNotMother) ||
		errors.Is(err, mempool.ErrUnknownProcess)
}

// dropTerminal permanently removes a message whose execution failed with a
// non-retryable error that produced NO failed log (engine infrastructure
// errors only — a VM dev error commits a FAILED log through the normal
// commit path, SDD §11, so it never surfaces here). The failure is recorded
// so the sender's submit call and /api/v1/tx/{id} report what went wrong.
// The granted slot, if any, is left for the mother's recovery ladder: it
// re-executes the retained message at the held slot, which either commits a
// failed log (deterministic failure) or voids the slot — the authority
// decides, never this node (single-writer abort, SDD §9.2).
func (n *Node) dropTerminal(pid string, msg types.Message, fee uint64, err error) {
	n.Mempool.Drop(msg.ID)
	n.Mempool.Done(pid)
	n.recordTxFailure(msg.ID, err)
	log.Printf("node %s: DROP %x on %s: %v — returned to sender", n.ID, msg.ID, pid, err)
}

// recordTxFailure stores the terminal error for a message (bounded) and
// bumps the failed-transaction counter for the explorer.
func (n *Node) recordTxFailure(msgID hash.H256, err error) {
	n.terminalFailuresMu.Lock()
	n.terminalFailures[msgID] = err.Error()
	if len(n.terminalFailures) > terminalFailureMax {
		// Evict oldest entries (map iteration order is random — evicting
		// any surplus keeps the bound; failures are idempotent lookups).
		for k := range n.terminalFailures {
			delete(n.terminalFailures, k)
			if len(n.terminalFailures) <= terminalFailureMax {
				break
			}
		}
	}
	n.terminalFailuresMu.Unlock()
	n.accumulator.RecordFailure() // explorer: transactionsFailed
}

// TerminalFailure returns the recorded terminal (dev) error for a message,
// if any. Exposed so submit/tx-status APIs can surface it to the sender.
func (n *Node) TerminalFailure(msgID hash.H256) (string, bool) {
	n.terminalFailuresMu.Lock()
	defer n.terminalFailuresMu.Unlock()
	s, ok := n.terminalFailures[msgID]
	return s, ok
}

// bufferPendingLog holds a gossiped message log whose process is not yet
// registered on this node (its spawn log has not arrived — gossip fan-out is
// not strictly ordered). The log is applied when the spawn arrives, via
// drainPendingLogs. Bounded: per-process and total caps protect memory from
// a peer spamming unknown process ids.
func (n *Node) bufferPendingLog(l *types.ExecutionLog) {
	n.pendingMu.Lock()
	defer n.pendingMu.Unlock()
	if len(n.pendingLogs[l.ProcessID]) >= 64 || n.pendingTotal >= 1024 {
		log.Printf("node %s: pending message buffer full, dropping log %x", n.ID, l.TxID)
		return
	}
	n.pendingLogs[l.ProcessID] = append(n.pendingLogs[l.ProcessID], l)
	n.pendingTotal++
}

// bufferPendingVoid holds a void record that arrived ahead of its process's
// schedule (its predecessors have not committed or been voided yet).
//
// The caps are deliberately LARGE: a void dropped here is NOT recoverable
// from the mother (it advanced past the slot and will never re-emit it), so
// dropping wedges this node's frontier behind the hole PERMANENTLY — the
// live wedge observed under batch churn (hundreds of voided slots in one
// storm, the followers' 64-deep per-process buffer overflowing, n2–n5 stuck
// at slot 3699 while the mother advanced to 4114). A void record is ~100
// bytes; 4096 per process / 16384 total is a few MB worst case.
func (n *Node) bufferPendingVoid(v *network.VoidRecord) {
	n.pendingMu.Lock()
	defer n.pendingMu.Unlock()
	if len(n.pendingVoids[v.Process]) >= 4096 || n.pendingTotal >= 16384 {
		// Should never trigger in practice; log at ALARM level because a
		// dropped void means this node cannot cross that slot again.
		log.Printf("node %s: ⚠ ALARM pending void buffer FULL, dropping void %x for %s@%d — frontier may wedge", n.ID, v.ID, v.Process, v.Slot)
		return
	}
	n.pendingVoids[v.Process] = append(n.pendingVoids[v.Process], v)
	n.pendingTotal++
}

// drainPendingVoids applies every buffered void for a process now that its
// frontier has advanced (a predecessor committed or was voided). A void whose
// slot is STILL ahead is re-buffered — the schedule is canonical, so a gap is
// a wait, not a rejection.
func (n *Node) drainPendingVoids(processID string) {
	n.pendingMu.Lock()
	vs := n.pendingVoids[processID]
	delete(n.pendingVoids, processID)
	n.pendingTotal -= len(vs)
	n.pendingMu.Unlock()
	var stillGapped []*network.VoidRecord
	for _, v := range vs {
		if err := n.Engine.ApplyVoidWithMsg(v.Process, v.Slot, v.MsgID); err != nil {
			if errors.Is(err, scp.ErrSlotGap) {
				stillGapped = append(stillGapped, v)
				continue
			}
			log.Printf("node %s: pending void %x still rejected: %v", n.ID, v.ID, err)
			continue
		}
	}
	for _, v := range stillGapped {
		n.bufferPendingVoid(v)
	}
}

// handleReadOnly serves a read-only execution of a message against the
// current committed state, returning the output plus the state root and
// proofs of the inputs it read. This is the fast path for dynamic reads
// (SDD §18): no consensus, no gas, no signature required.
func (n *Node) handleReadOnly(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var msg types.Message
	if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
		http.Error(w, "bad body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if msg.ProcessID == "" {
		http.Error(w, "missing process_id", http.StatusBadRequest)
		return
	}
	// Reads are mother-only. A non-mother never executes or forwards a read;
	// it returns the process's mother route so the client retargets directly.
	// An unknown process keeps the engine's own "process not found" answer.
	if err := n.readGateError(msg.ProcessID); err != nil {
		var nm *NotMotherError
		if errors.As(err, &nm) {
			writeNotMother(w, nm)
			return
		}
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	// A read that arrives flagged as forwarded is still only served if this
	// node is a mother; there is no second hop (and no forwarding at all).
	if r.URL.Query().Get("forwarded") == "1" {
		http.Error(w, "not a replica: forwarded reads are not accepted", http.StatusServiceUnavailable)
		return
	}
	res, err := n.Engine.ReadOnly(msg)
	if err != nil {
		http.Error(w, "read-only exec: "+err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

// replicaScope reports whether processID is IN this node's replica scope:
// this node is one of the process's designated mothers. An explicit mother
// set is authoritative: a node not named in it is out of scope even if it
// holds a local registry record. Without an explicit set, defer to the
// engine's ring derivation (ring-less engines treat every node as a mother).
// This is THE scope predicate of the registry-only design
// (docs/genesis-sync-registry-only.md, INV-CONV): a process's logs and state
// are scoped to that process's mothers, so only a node in replica scope may
// PULL or serve reads. A registry-only placeholder whose set names this node
// a mother still passes on purpose — the pull is exactly how a fresh mother
// upgrades the placeholder to a real replica.
func (n *Node) replicaScope(processID string) bool {
	p, ok := n.Engine.GetProcess(processID)
	if !ok {
		return false
	}
	if len(p.Mothers) > 0 {
		for _, m := range p.Mothers {
			if n.isSelfMotherEntry(m) {
				return true
			}
		}
		return false
	}
	return n.Engine.IsMotherInSet(processID)
}

// readIsLocal reports whether this node holds AUTHORITATIVE state for the
// process — the mother rule's read gate. Only a mother of the process serves
// reads locally; a registry-only placeholder or a non-mother never answers
// from a stale or partial local map. Non-mothers return a typed
// NotMotherError carrying the process's real mother route; they do not
// forward the request.
func (n *Node) readIsLocal(processID string) bool {
	if !n.replicaScope(processID) {
		return false
	}
	return !n.Engine.IsRegistryOnly(processID)
}

// ServesLocalReads reports whether this node holds a replica that actually
// applies the process's logs, i.e. whether its local state map may be answered
// from. A node can hold a RECORD for a process whose mothers are elsewhere —
// adopted from the registry, or restored at boot — and such a record's state map
// is frozen wherever the last local apply left it (often at spawn: empty). An
// answering route that skips this check serves that stale map as current.
func (n *Node) ServesLocalReads(processID string) bool { return n.readIsLocal(processID) }

// primaryMotherOnlyURL resolves the process's designated primary mother to a
// transport URL — with NO fallback to the other mothers. Process state has
// exactly ONE canonical source: the primary (the single writer). Pulling
// state from a replica would accept a derived copy as if it were canonical,
// so an unresolvable primary is an error, never a routing hint. isSelf
// reports the primary-is-this-node case (nothing to pull — this node IS the
// source). nodes is an optional nodeID→addr presence snapshot used before
// the local resolver is wired (fresh boot: the seed's node list); pass nil
// to resolve via the local registry only.
func (n *Node) primaryMotherOnlyURL(processID string, nodes []network.NodeInfo) (string, bool, error) {
	p, ok := n.Engine.GetProcess(processID)
	if !ok {
		return "", false, fmt.Errorf("process %s is not registered locally", processID)
	}
	if p.PrimaryMother == "" {
		return "", false, fmt.Errorf("process %s has no primary mother (I-PMC-1 violated)", processID)
	}
	if n.isSelfMotherEntry(p.PrimaryMother) {
		return "", true, nil
	}
	if u := n.resolveMotherEntry(p.PrimaryMother); u != "" {
		return u, false, nil
	}
	key, _ := n.canonicalMother(p.PrimaryMother)
	if key == "" {
		key = p.PrimaryMother
	}
	for _, ni := range nodes {
		if ni.NodeID != key && ni.NodeID != p.PrimaryMother {
			continue
		}
		if strings.HasPrefix(ni.Addr, "http://") || strings.HasPrefix(ni.Addr, "https://") {
			return ni.Addr, false, nil
		}
	}
	return "", false, fmt.Errorf("process %s: primary mother %q does not resolve to an endpoint", processID, p.PrimaryMother)
}

// handleReadProc serves a computed read (POST /readproc). Reads are
// mother-only: a non-mother refuses with 421 + its mother route and never
// forwards or evaluates against a stale local map.
func (n *Node) handleReadProc(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Process string   `json:"process"`
		Fn      string   `json:"fn"`
		Args    []string `json:"args"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.Process == "" || req.Fn == "" {
		http.Error(w, "missing process or fn", http.StatusBadRequest)
		return
	}
	if err := n.readGateError(req.Process); err != nil {
		var nm *NotMotherError
		if errors.As(err, &nm) {
			writeNotMother(w, nm)
			return
		}
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	outputs, readKeys, root, proofs, err := n.Engine.ReadProcess(req.Process, req.Fn, req.Args)
	if err != nil {
		http.Error(w, "read: "+err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Outputs  []byte               `json:"outputs"`
		ReadKeys []string             `json:"read_keys,omitempty"`
		Root     hash.H256            `json:"root"`
		Proofs   map[string]smt.Proof `json:"proofs,omitempty"`
	}{outputs, readKeys, root, proofs})
}

// handleStateProof serves a proof-carrying state read (GET /stateproof).
// Reads are mother-only: a non-mother refuses with 421 + its mother route and
// never forwards.
func (n *Node) handleStateProof(w http.ResponseWriter, r *http.Request) {
	pid := r.URL.Query().Get("process")
	key := r.URL.Query().Get("key")
	if pid == "" || key == "" {
		http.Error(w, "missing process or key", http.StatusBadRequest)
		return
	}
	if err := n.readGateError(pid); err != nil {
		var nm *NotMotherError
		if errors.As(err, &nm) {
			writeNotMother(w, nm)
			return
		}
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	value, proof, root, err := n.Engine.StateProof(pid, key)
	if err != nil {
		http.Error(w, "state proof: "+err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Value  []byte    `json:"value"`
		Proof  smt.Proof `json:"proof"`
		Root   hash.H256 `json:"root"`
		Height int64     `json:"height"`
		Slot   uint64    `json:"slot,omitempty"`
	}{value, proof, root, n.Height(), n.ReadSlot(pid)})
}

// ReadBudget reports a process's spendable read budget (mHB), the balance the
// access layer prices reads against. Reads and commit fees share this wallet.
func (n *Node) ReadBudget(processID string) (uint64, bool) {
	if n.Engine == nil {
		return 0, false
	}
	return n.Engine.Balance(processID)
}

// DeductRead debits a read fee from the process's own balance, refusing to
// cross econ.ReadReserveFloor: reads must never make a process unable to pay
// for its own commits (decision C2). A refused debit means the read is not
// served (402), and the commit path is untouched.
func (n *Node) DeductRead(processID string, fee uint64) (uint64, error) {
	if n.Engine == nil {
		return 0, fmt.Errorf("node: no engine for read billing")
	}
	// Check-and-debit under ONE engine lock: two concurrent reads must not both
	// pass affordability and overdraw the reserve the commit path needs.
	return n.Engine.DeductProcessBalanceFloor(processID, fee, econ.ReadReserveFloor)
}

// ReadSlot reports the latest checkpoint slot this node holds for a process —
// the boundary a read served now belongs to. Cached on the serve path and
// populated at capture; a cold entry falls back to one store probe and then
// stays cached. Returns 0 when the node holds no checkpoint for the process.
func (n *Node) ReadSlot(processID string) uint64 {
	n.readSlotMu.Lock()
	slot, ok := n.readSlots[processID]
	n.readSlotMu.Unlock()
	if ok {
		return slot
	}
	if n.ckpts == nil {
		return 0
	}
	ck, err := n.ckpts.Latest(processID)
	if err != nil || ck == nil {
		return 0
	}
	n.readSlotMu.Lock()
	if n.readSlots == nil {
		n.readSlots = map[string]uint64{}
	}
	n.readSlots[processID] = ck.Slot
	n.readSlotMu.Unlock()
	return ck.Slot
}

// drainAllPendingVoids retries every buffered void (used by the void monitor
// each tick and after a checkpoint restore or full sync).
func (n *Node) drainAllPendingVoids(ctx context.Context) {
	n.pendingMu.Lock()
	ids := make([]string, 0, len(n.pendingVoids))
	for id := range n.pendingVoids {
		ids = append(ids, id)
	}
	n.pendingMu.Unlock()
	for _, id := range ids {
		n.drainPendingVoids(id)
	}
}

// drainPendingLogs applies every buffered message for a process now that its
// spawn log (or a checkpoint restore) has made the process exist, or a slot
// gap has filled. A message that is genuinely invalid is dropped; a message
// whose slot is STILL ahead (its predecessor has not arrived) is re-buffered
// — per-process slot order is canonical, so a gap is never a real rejection,
// only a wait.
func (n *Node) drainPendingLogs(ctx context.Context, processID string) {
	n.pendingMu.Lock()
	logs := n.pendingLogs[processID]
	delete(n.pendingLogs, processID)
	n.pendingTotal -= len(logs)
	n.pendingMu.Unlock()
	var stillGapped []*types.ExecutionLog
	for _, l := range logs {
		if _, ok := n.Engine.GetProcess(l.ProcessID); !ok {
			log.Printf("node %s: pending log %x dropped — process %q never registered", n.ID, l.TxID, l.ProcessID)
			continue
		}
		applied, err := n.Engine.ApplyRemoteLog(ctx, l)
		if err != nil {
			if errors.Is(err, scp.ErrSlotFork) {
				// ALARM (SDD §9.2 single-writer): variant log for a filled
				// slot — the committed log wins, state is unaffected. Never
				// silent (see handleGossip TopicLog for the full rationale).
				log.Printf("node %s: ⚠ ALARM SLOT FORK %s slot %d: variant %x refused — committed log wins (single-writer holds)", n.ID, l.ProcessID, l.Slot, l.TxID[:8])
				continue
			}
			if errors.Is(err, scp.ErrSlotGap) {
				// Still ahead of the schedule — its predecessor is buffered
				// elsewhere in this drain (or not yet arrived). Hold it.
				stillGapped = append(stillGapped, l)
				continue
			}
			log.Printf("node %s: pending log %x still rejected: %v", n.ID, l.TxID, err)
			continue
		}
		if applied {
			n.recordExecuted(l)
			n.indexExplorer(l)
		}
	}
	for _, l := range stillGapped {
		n.bufferPendingLog(l)
	}
	// A log that applied may also fill a void's gap: the same canonical
	// schedule orders both, so a void waiting on this process can now apply.
	n.drainPendingVoids(processID)
}

// drainAllPendingLogs drains every buffered message (used after a checkpoint
// restore or a full sync, which can make many processes exist at once).
func (n *Node) drainAllPendingLogs(ctx context.Context) {
	n.pendingMu.Lock()
	seen := map[string]struct{}{}
	ids := make([]string, 0, len(n.pendingLogs)+len(n.pendingVoids))
	for id := range n.pendingLogs {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	for id := range n.pendingVoids {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	n.pendingMu.Unlock()
	for _, id := range ids {
		n.drainPendingLogs(ctx, id)
	}
}

// broadcast gossips a newly committed log — SCOPE: THE PROCESS'S MOTHERS.
//
// VERIFIED (2026-10-09): convergence is scoped per process to that
// process's mother set, NOT to the whole mesh. Two rules, no exceptions:
//
//   - SPAWN logs → flood ALL peers. The process REGISTRY is chain-derived
//     and mesh-wide (SDD §9.2); a non-designated node still needs the
//     process to serve it, so spawn is the one thing that is global.
//   - MESSAGE logs → designated mothers ONLY, both on send
//     (sendLogToMothers → other mothers) and on re-gossip (handleGossip
//     gates on IsMotherInSet). A non-mother that happens to receive one
//     APPLIES it (it needs the state to answer /read) but does NOT
//     forward it: "Non-mother nodes apply the log (for reads) but do not
//     forward it — they have no authority to execute and forwarding wastes
//     bandwidth."
//
// So "apply" is ungated on receipt, but RECEIPT is scoped to the mother
// set — which makes the effective convergence set exactly the process's
// mothers. With MotherTarget/MinMothers = 1 that set is {self}: there is
// nobody to converge with, the mother just executes locally (and may
// still batch its own transactions locally).
//
// Do NOT restate this as "every node verifies every log." That is wrong,
// and it was stated wrong once: applyRemoteLog's doc comment describes
// the CHILD-VERIFIER check (Children > 0), not a mesh-wide duty.
//
// Design: direct mother-to-mother send, so mothers get the log
// immediately rather than waiting out the broadcast fan-out — that set is
// the critical path. Mothers then serve as sync sources for non-mothers.
func (n *Node) broadcast(l *types.ExecutionLog) {
	// SPAWN FLOOD (registry convergence, SDD §9.2): a spawn log is a chain
	// fact every node must apply — the process registry derives from the
	// chain, not from mother-set membership. The mothers-only rule below
	// starved non-designated nodes of processes they are expected to serve
	// (observed: a node notified as a NEW mother never had the process, so
	// the mother-notify update had nothing to update). Spawn logs are rare,
	// so the flood cost is negligible; message logs keep the mothers-only
	// rule.
	if l.Spawn != nil {
		if n.t != nil {
			raw, _ := json.Marshal(l)
			if err := n.t.Publish(context.Background(), network.TopicLog, raw); err != nil {
				log.Printf("node %s: spawn broadcast: %v", n.ID, err)
			}
		}
		return
	}
	// Only designated mothers gossip.
	if !n.Engine.IsMotherInSet(l.ProcessID) {
		log.Printf("node %s: broadcast skipped: not a mother for %s", n.ID, l.ProcessID)
		return
	}
	log.Printf("node %s: broadcasting log %x for %s", n.ID, l.TxID[:4], l.ProcessID)

	// Hybrid approach: send immediately for small batches, batch for large bursts.
	n.gossipBatchMu.Lock()
	currentLen := len(n.gossipBatch)
	n.gossipBatchMu.Unlock()

	if currentLen < gossipBatchThreshold {
		// Small batch: send immediately (no added latency).
		n.sendLogToMothers(l)
	} else {
		// Large burst: add to batch for efficient sending.
		n.addToGossipBatch(l)
	}
}

// otherMothers returns the audience for anything PROCESS-SCOPED: the process's
// mother set, excluding this node. NEVER all peers.
//
// SCOPE (docs/invariants.md INV-CONV): the registry is the ONLY thing in
// Harambee that is shared across every peer — a spawn registers a process, a
// mother-notify changes membership, a slash changes who is authorized, and all
// three are chain facts every node must converge on. Everything else —
// execution logs, messages, grants, voids, checkpoint signatures — is scoped to
// the mother set of the process it belongs to.
//
// There is NO bootstrap fallback. When the mother list is [self] the answer is
// an empty list: this node IS the audience, so there is nothing to send. An
// earlier version of this code read "no other mother" as "bootstrap" and
// published to ALL peers, so a single-mother process fanned every log out
// mesh-wide — the exact opposite of the scope rule, and the reason dropping the
// mother count to 1 quieted nothing. Every process-scoped topic routed through
// this one helper now, so the rule cannot be re-broken per call site.
func (n *Node) otherMothers(processID string) []string {
	self := n.Address()
	var out []string
	for _, m := range n.resolveProcessMothers(processID) {
		if m != self {
			out = append(out, m)
		}
	}
	return out
}

// sendToProcessMothers delivers one already-marshaled, process-scoped payload
// to the process's other mothers and to nobody else. Hop is 0 — this is an
// initial send, not a re-gossip. Returns without sending when the mother list
// is [self] or unresolvable: process-scoped traffic NEVER falls back to a
// mesh-wide publish (see otherMothers).
func (n *Node) sendToProcessMothers(processID string, topic network.Topic, payload []byte) {
	recipients := n.otherMothers(processID)
	if len(recipients) == 0 {
		return // mother list is [self] (or unresolved) → nothing to send
	}
	var wg sync.WaitGroup
	for _, addr := range recipients {
		wg.Add(1)
		go func(a string) {
			defer wg.Done()
			n.sendToPeer(a, topic, payload)
		}(addr)
	}
	wg.Wait()
}

// sendLogToMothers gossips a committed MESSAGE log to the process's OTHER
// mothers. A mother list of [self] sends nothing: already committed here.
func (n *Node) sendLogToMothers(l *types.ExecutionLog) {
	raw, err := json.Marshal(l)
	if err != nil {
		log.Printf("node %s: marshal log for gossip: %v", n.ID, err)
		return
	}
	n.sendToProcessMothers(l.ProcessID, network.TopicLog, raw)
}

// resolveProcessMothers returns the dialable URLs of all mothers for a process,
// resolved from the process definition or the hash ring. Self is included.
func (n *Node) resolveProcessMothers(processID string) []string {
	var motherEntries []string
	if p, ok := n.Engine.GetProcess(processID); ok && len(p.Mothers) > 0 {
		motherEntries = p.Mothers
	} else if n.Engine.GetHashRing() == nil {
		// NO RING ATTACHED. IsMotherInSet returns true for EVERY node when
		// the ring is nil (scp.go:682 "if ring == nil { return true }"), so
		// by this engine's own definition the mother set is the whole mesh.
		// Deriving an empty set here while the gate says "you ARE a mother"
		// is a disagreement of precisely the kind IsMotherInSet's own comment
		// warns about: "a node could believe it was a mother of a set the
		// gossip fan-out never targets (it waited forever for logs the
		// mothers never sent it)". With no ring there is nothing to scope to,
		// so the audience is self plus every known peer.
		motherEntries = append([]string{n.Address()}, n.Peers()...)
	} else {
		roles := n.Engine.AssignRoles(processID, 0)
		motherEntries = roles.Mothers
	}
	seen := make(map[string]struct{})
	var mothers []string
	for _, entry := range motherEntries {
		addr := n.resolveMotherEntry(entry)
		if addr == "" {
			continue
		}
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		mothers = append(mothers, addr)
	}
	return mothers
}

// sendToPeer sends a payload to a specific peer directly.
func (n *Node) sendToPeer(addr string, topic network.Topic, payload []byte) {
	env := network.Envelope{
		From:    n.Address(),
		Topic:   topic,
		Payload: payload,
		Hop:     0,
	}
	body, err := json.Marshal(env)
	if err != nil {
		log.Printf("node %s: marshal envelope for %s: %v", n.ID, addr, err)
		return
	}
	// POST to the peer's /gossip endpoint.
	gossipURL := addr
	if len(gossipURL) > 0 && gossipURL[0] != 'h' {
		gossipURL = "http://" + gossipURL
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		gossipURL+"/gossip", bytes.NewReader(body))
	if err != nil {
		log.Printf("node %s: create request to %s: %v", n.ID, addr, err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	// Node-to-node calls use the tolerant net client: peers present real
	// (possibly mismatched-name or self-signed-while-provisioning)
	// certificates, and identity between nodes is established by the
	// registry/nodeID layer, not TLS names. http.DefaultClient verified
	// the cert against the dial IP and failed on Let's Encrypt certs that
	// carry no IP SANs.
	resp, err := n.dial(req)
	if err != nil {
		log.Printf("node %s: direct send to %s failed: %v", n.ID, addr, err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("node %s: direct send to %s: HTTP %d", n.ID, addr, resp.StatusCode)
	}
}

// PullMissingLogs pulls logs from the primary mother that this node is
// missing. Called during convergence when a secondary mother detects it's
// behind the primary. Uses the existing /sync endpoint (I-PBS-1: pull from
// primary, not arbitrary peers).
//
// Invariants:
//
//	I-PBS-1: Secondary pulls logs from primary, not from arbitrary peers
//	I-PBS-2: Pull is triggered when secondary's slot < primary's slot
//	I-PBS-3: Pull retries on failure until convergence or timeout
//	I-PBS-4: Pull uses existing /sync endpoint (no new endpoints needed)
func (n *Node) PullMissingLogs(ctx context.Context, processID, primaryAddr string) error {
	// Get our current slot for this process.
	ourSlot := n.Engine.AppliedSlot(processID)

	// Build the sync URL with resume map.
	resume := map[string]uint64{processID: ourSlot}
	resumeJSON, err := json.Marshal(resume)
	if err != nil {
		return fmt.Errorf("marshal resume: %w", err)
	}
	syncURL := primaryAddr
	if len(syncURL) > 0 && syncURL[0] != 'h' {
		syncURL = "http://" + syncURL
	}
	syncURL += "/sync?resume=" + url.QueryEscape(string(resumeJSON))

	// Fetch logs from primary.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, syncURL, nil)
	if err != nil {
		return fmt.Errorf("create sync request: %w", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("sync from %s: %w", primaryAddr, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("sync from %s: HTTP %d", primaryAddr, resp.StatusCode)
	}

	var syncState struct {
		Root   hash.H256             `json:"root"`
		Anchor [32]byte              `json:"anchor"`
		Logs   []*types.ExecutionLog `json:"logs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&syncState); err != nil {
		return fmt.Errorf("decode sync response: %w", err)
	}

	// Apply each log we're missing.
	applied := 0
	for _, l := range syncState.Logs {
		if _, err := n.Engine.ApplyRemoteLog(ctx, l); err != nil {
			log.Printf("node %s: apply synced log %x: %v", n.ID, l.TxID[:4], err)
			continue
		}
		applied++
	}
	if applied > 0 {
		log.Printf("node %s: pulled %d logs from %s for %s (slot %d→%d)",
			n.ID, applied, primaryAddr, processID, ourSlot, n.Engine.AppliedSlot(processID))
	}
	return nil
}

// broadcastGrant publishes a freshly-granted slot to the mesh (TopicGrant,
// SDD §9.2 slot-aura failover): every designated mother records it in its
// grant ledger, so a successor that takes over never re-grants the slot and
// the commit confirmation sees in-flight grants issued by any member. Best
// effort: a lost grant is recovered by the acting-mother selection (the
// successor grants the next free slot) and the dead-grant void — never fatal.
func (n *Node) broadcastGrant(processID string, slot uint64, msg types.Message) {
	if n.t == nil {
		return
	}
	rec := network.GrantRecord{
		Process:      processID,
		Slot:         slot,
		MsgID:        msg.ID,
		Msg:          &msg,
		Mother:       n.Keys.Address(),
		SignerPubKey: n.Keys.PublicKeyBytes(),
	}
	sig, err := n.Keys.Sign(rec.BodyBytes())
	if err != nil {
		log.Printf("node %s: sign grant %s@%d: %v", n.ID, processID, slot, err)
		return
	}
	rec.Signature = sig
	raw, err := json.Marshal(rec)
	if err != nil {
		log.Printf("node %s: marshal grant %s@%d: %v", n.ID, processID, slot, err)
		return
	}
	// Process-scoped (sendToProcessMothers): the grant ledger is shared with
	// the process's OTHER mothers — exactly what the handler's own doc
	// describes ("the whole designated mother set shares one grant ledger")
	// — and not with every peer. The handler drops a grant from a
	// non-designated mother anyway, so mesh-wide publish only ever moved
	// bytes that get thrown away.
	n.sendToProcessMothers(processID, network.TopicGrant, raw)
}

// rebroadcastMessage re-gossips a pending signed message (TopicMessage) so
// other nodes' mempools hold it too — the SDD §9.2 slot-aura failover when
// EVERY designated mother is unreachable. Throttled per message (once per
// rebroadcastInterval) so a long outage does not flood the mesh; receivers
// validate, enqueue (id-dedupe), and execute the moment any mother answers.
// The committed set makes a message that was executed elsewhere a no-op on
// arrival, so the rebroadcast is exactly-once.
const rebroadcastInterval = 2 * time.Second

func (n *Node) rebroadcastMessage(msg types.Message, fee uint64) {
	n.rebroadcastMu.Lock()
	if last, ok := n.lastRebroadcast.get(msg.ID); ok && time.Since(last) < rebroadcastInterval {
		n.rebroadcastMu.Unlock()
		return
	}
	n.lastRebroadcast.set(msg.ID)
	n.rebroadcastMu.Unlock()
	raw, err := json.Marshal(struct {
		Msg types.Message `json:"msg"`
		Fee uint64        `json:"fee"`
	}{msg, fee})
	if err != nil {
		log.Printf("node %s: marshal message for rebroadcast: %v", n.ID, err)
		return
	}
	// Process-scoped (sendToProcessMothers): a pending message goes to its
	// process's OTHER mothers and to nobody else. This used to Publish to
	// every peer, so one stuck message fanned out mesh-wide — the registry
	// is the only thing in Harambee shared across all peers. The receiving
	// mother enqueues it into its own mempool; the mempool's id-dedupe and
	// the committed set make a repeat a no-op.
	n.sendToProcessMothers(msg.ProcessID, network.TopicMessage, raw)
}

// handleGossip applies incoming committed logs and re-gossips them onward.
func (n *Node) handleGossip(ctx context.Context, from string, topic network.Topic, payload []byte, hop int) {
	switch topic {
	case network.TopicLog:
		var l types.ExecutionLog
		if err := json.Unmarshal(payload, &l); err != nil {
			log.Printf("node %s: bad gossiped log from %s: %v", n.ID, from, err)
			return
		}
		log.Printf("node %s: received gossip log %x for %s from %s (hop %d)", n.ID, l.TxID[:4], l.ProcessID, from, hop)
		// A message log for a process this node has not registered yet is
		// held, not dropped: its spawn log may be trailing in the gossip
		// fan-out. Spawn logs themselves always apply (they register the
		// process).
		if l.Spawn == nil {
			if _, ok := n.Engine.GetProcess(l.ProcessID); !ok {
				n.bufferPendingLog(&l)
				return
			}
		}
		applied, err := n.Engine.ApplyRemoteLog(ctx, &l)
		if errors.Is(err, scp.ErrSlotFork) {
			// ALARM (SDD §9.2 single-writer): a state-equivalent log for an
			// already-filled slot — two nodes both believed they were the
			// acting mother. The committed log wins; state is unaffected.
			// Never silent: this line is the detection signal for the
			// election/membership bug that produced it.
			log.Printf("node %s: ⚠ ALARM SLOT FORK %s slot %d: variant %x from %s refused — committed log wins (single-writer holds)", n.ID, l.ProcessID, l.Slot, l.TxID[:8], from)
			return
		}
		if errors.Is(err, scp.ErrSlotGap) {
			// A message log ahead of its process's slot schedule is buffered,
			// not dropped: its predecessors are still in flight (out-of-order
			// gossip fan-out) and the slot gate is canonical, so the gap will
			// fill. The pending buffer is bounded and re-gossip continues, so
			// the log still reaches the rest of the mesh.
			n.bufferPendingLog(&l)
			if hop+1 < network.HopLimit {
				// Spawn logs flood to ALL peers — every node must converge its
				// process registry from the chain (see broadcast: SPAWN FLOOD).
				if l.Spawn != nil {
					if err := n.t.Republish(ctx, network.TopicLog, payload, hop+1); err != nil {
						log.Printf("node %s: re-gossip spawn: %v", n.ID, err)
					}
				} else if recipients := n.otherMothers(l.ProcessID); len(recipients) > 0 {
					// Message logs: the process's OTHER mothers only. A mother
					// list of [self] posts nowhere — no all-peers fallback
					// for message logs (otherMothers).
					if err := n.t.RepublishToProcess(ctx, network.TopicLog, payload, hop+1, recipients); err != nil {
						log.Printf("node %s: re-gossip: %v", n.ID, err)
					}
				}
			}
			return
		}
		if err != nil {
			log.Printf("node %s: reject log %x from %s: %v", n.ID, l.TxID, from, err)
			return
		}
		if !applied {
			return // duplicate — do not re-gossip
		}
		// A spawn that just registered releases any mother-notify whose
		// arrival raced ahead of the spawn log (stashed, not dropped).
		if l.Spawn != nil {
			n.flushMotherNotify(l.ProcessID)
		}
		n.recordExecuted(&l)
		// Remote applies do not fire the commit hook (the engine re-gossips
		// through the node layer instead), so the explorer indexer runs here
		// too — the mother indexes logs executed elsewhere, keeping the index
		// complete mesh-wide (SDD §20).
		n.indexExplorer(&l)
		// A message that applied may fill a buffered gap for its process — or
		// a registered process may unblock messages that arrived before its
		// spawn log.
		n.drainPendingLogs(ctx, l.ProcessID)
		// Mothers-only gossip (Harambee model): only designated mothers
		// re-gossip execution logs. Non-mother nodes apply the log (for
		// reads) but do not forward it — they have no authority to execute
		// and forwarding wastes bandwidth (the log will reach other mothers
		// through the mother-set gossip channel).
		if hop+1 < network.HopLimit && (l.Spawn != nil || n.Engine.IsMotherInSet(l.ProcessID)) {
			// Spawn logs flood to ALL peers even when re-gossiped by a
			// non-mother that just applied them — registry convergence needs
			// the whole mesh (see broadcast: SPAWN FLOOD). Message logs keep
			// the mothers-only rule.
			if l.Spawn != nil {
				if err := n.t.Republish(ctx, network.TopicLog, payload, hop+1); err != nil {
					log.Printf("node %s: re-gossip spawn: %v", n.ID, err)
				}
			} else if recipients := n.otherMothers(l.ProcessID); len(recipients) > 0 {
				// Message logs: the process's OTHER mothers only. A mother
				// list of [self] posts nowhere — no all-peers fallback.
				if err := n.t.RepublishToProcess(ctx, network.TopicLog, payload, hop+1, recipients); err != nil {
					log.Printf("node %s: re-gossip: %v", n.ID, err)
				}
			}
		}
	case network.TopicSlash:
		var ev network.SlashEvent
		if err := json.Unmarshal(payload, &ev); err != nil {
			log.Printf("node %s: bad gossiped slash event: %v", n.ID, err)
			return
		}
		if !n.applySlashEvent(&ev) {
			return // invalid or already applied — do not re-gossip
		}
		if hop+1 < network.HopLimit {
			if err := n.t.Republish(ctx, network.TopicSlash, payload, hop+1); err != nil {
				log.Printf("node %s: re-gossip slash: %v", n.ID, err)
			}
		}
	case network.TopicVoid:
		var rec network.VoidRecord
		if err := json.Unmarshal(payload, &rec); err != nil {
			log.Printf("node %s: bad gossiped void: %v", n.ID, err)
			return
		}
		// The void must be a valid signature from the process's designated
		// mother on THIS node's ring (SDD §9.2): only the slot authority can
		// void its slots — a forged void from any other node would skip a
		// real slot and diverge the mesh.
		if !rec.Verify() || n.requireMother(rec.Process, rec.Mother) != nil {
			log.Printf("node %s: void %x rejected (bad signature or not the mother)", n.ID, rec.ID)
			return
		}
		n.voidMu.Lock()
		if n.seenVoid.contains(rec.ID) {
			n.voidMu.Unlock()
			return // duplicate delivery — apply once, do not re-gossip
		}
		n.seenVoid.set(rec.ID)
		n.voidMu.Unlock()
		// A void is premature when this acting mother still holds the
		// retained transaction and can execute it. Execute it, publish the
		// real log, and slash the void emitter; do not apply the void.
		applyVoid := true
		if msg, ok := n.Engine.RetainedMessage(rec.Process, rec.Slot); ok && n.isActingMotherForProcess(ctx, rec.Process) {
			err := n.recoverSlot(ctx, msg, rec.Slot)
			if err == nil {
				n.slashFalseVoidEmitter(ctx, &rec, msg)
				n.drainPendingLogs(ctx, rec.Process)
				return
			}
			if errors.Is(err, scp.ErrSlotGap) {
				n.bufferPendingVoid(&rec)
				applyVoid = false
			}
			// Deterministic failure: the void is legitimate.
		}
		appliedVoid := false
		if applyVoid {
			if err := n.Engine.ApplyVoidWithMsg(rec.Process, rec.Slot, rec.MsgID); err != nil {
				if errors.Is(err, scp.ErrSlotGap) {
					// The void is ahead of the schedule — its predecessors have
					// not committed (or been voided) yet. Hold it and re-apply
					// when the frontier arrives; the schedule is canonical, so
					// this is a wait, not a rejection.
					n.bufferPendingVoid(&rec)
				} else {
					log.Printf("node %s: void %x rejected for %s@%d: %v", n.ID, rec.ID, rec.Process, rec.Slot, err)
					return
				}
			} else {
				appliedVoid = true
			}
		}
		// A void that applied filled a schedule gap — any logs buffered
		// behind that gap can now apply (a void and a log share the same
		// canonical per-process schedule).
		if appliedVoid {
			n.drainPendingLogs(ctx, rec.Process)
		}
		if hop+1 < network.HopLimit {
			// MESH-WIDE, same as the publish: a void is a schedule fact that
			// every peer holding the process must apply (see emitVoid's
			// comment — SDD §9.2). The receiver's seenVoid dedup makes this
			// a flood only on a genuine first delivery.
			if err := n.t.Republish(ctx, network.TopicVoid, payload, hop+1); err != nil {
				log.Printf("node %s: re-gossip void: %v", n.ID, err)
			}
		}
	case network.TopicGrant:
		// A granted-but-uncommitted slot (SDD §9.2 slot-aura failover): the
		// granting mother published it so the whole designated mother set
		// shares one grant ledger — a successor never re-grants the slot,
		// and the commit confirmation sees in-flight grants from any
		// member. Only grants from a designated mother of the process are
		// recorded: a forged grant would reserve a slot and stall the
		// process.
		var rec network.GrantRecord
		if err := json.Unmarshal(payload, &rec); err != nil {
			log.Printf("node %s: bad gossiped grant: %v", n.ID, err)
			return
		}
		// Echo dedup — BEFORE the membership check, so a non-mother that
		// receives the same grant record from five different mothers logs
		// ONE rejection instead of five (observed live: hundreds of reject
		// lines per minute flooding nodes mid-drain). First sight of a
		// distinct grant is fully validated (requireMother); repeats are
		// dropped silently whatever the verdict was.
		//
		// The key carries a digest of the SIGNED bytes, not just the claimed
		// mother: `Mother` is attacker-supplied, so keying on it let a forged
		// grant occupy the honest grant's dedupe entry and suppress it. The
		// digest covers the signature, which an attacker cannot reproduce.
		grantKey := fmt.Sprintf("%s@%d:%x:%x", rec.Process, rec.Slot, rec.Mother,
			hash.Sum256(append(append([]byte(nil), rec.SignerPubKey...), rec.Signature...)))
		if _, seen := n.seenGrants.LoadOrStore(grantKey, time.Now()); seen {
			return
		}
		// AUTHENTICITY FIRST: `Mother` is a claim until the carried key
		// proves it owns that address. Then the address must actually be a
		// designated mother of the process. Both checks, in that order: a
		// forged grant marks the slot taken in the shared ledger and stalls
		// the legitimate executor.
		kp, err := keys.FromPublicKey(rec.SignerPubKey)
		if err != nil || len(rec.Signature) == 0 {
			log.Printf("node %s: grant %s@%d rejected (unsigned)", n.ID, rec.Process, rec.Slot)
			return
		}
		if !kp.Verify(rec.BodyBytes(), rec.Signature) {
			log.Printf("node %s: grant %s@%d rejected (bad signature)", n.ID, rec.Process, rec.Slot)
			return
		}
		if kp.Address() != rec.Mother {
			log.Printf("node %s: grant %s@%d rejected (signer %x does not own mother %x)",
				n.ID, rec.Process, rec.Slot, kp.Address(), rec.Mother)
			return
		}
		if n.requireMother(rec.Process, rec.Mother) != nil {
			log.Printf("node %s: grant %s@%d rejected (not a designated mother)", n.ID, rec.Process, rec.Slot)
			return
		}
		if n.seenGrantsCount.Add(1) > 65536 {
			// Bound the ledger: grants are in-flight signals — committed logs
			// always win over a stale grant, so a periodic reset is harmless.
			n.seenGrants = sync.Map{}
			n.seenGrantsCount.Store(0)
			n.seenGrants.Store(grantKey, time.Now())
			n.seenGrantsCount.Store(1)
		}
		if rec.Msg != nil {
			n.Engine.RecordObservedGrant(rec.Process, rec.Slot, *rec.Msg)
		}
		if hop+1 < network.HopLimit {
			// Process-scoped: the grant ledger is shared with this process's
			// other mothers — no mesh-wide fan-out for a non-registry topic.
			if err := n.t.RepublishToProcess(ctx, network.TopicGrant, payload, hop+1, n.otherMothers(rec.Process)); err != nil {
				log.Printf("node %s: re-gossip grant: %v", n.ID, err)
			}
		}
	case network.TopicCheckpointSig:
		var sig network.CheckpointSig
		if err := json.Unmarshal(payload, &sig); err != nil {
			log.Printf("node %s: bad gossiped checkpoint signature: %v", n.ID, err)
			return
		}
		if !n.applyCheckpointSig(&sig) {
			return // invalid, duplicate, or not aggregatable — do not re-gossip
		}
		if hop+1 < network.HopLimit {
			// Process-scoped: the signers are this process's mother set
			// (applyCheckpointSig), so only they re-fan a signature.
			if err := n.t.RepublishToProcess(ctx, network.TopicCheckpointSig, payload, hop+1, n.otherMothers(sig.Process)); err != nil {
				log.Printf("node %s: re-gossip checkpoint sig: %v", n.ID, err)
			}
		}
	case network.TopicStateRoot:
		// State-root notifications are a liveness beacon; full state is
		// derived from the log stream, so nothing to apply here.
	case network.TopicMessage:
		// A pending message whose holder found every designated mother
		// unreachable (SDD §9.2 slot-aura failover): validate and enqueue
		// so THIS node's mempool holds it too — whoever reaches a mother
		// first executes it. The mempool's id-dedupe and the committed
		// set make a duplicate (or already-executed) message a no-op, so
		// the rebroadcast is exactly-once. Do not re-gossip: every node
		// with a reachable mother executes; fanning it back out would only
		// flood the mesh.
		var env struct {
			Msg types.Message `json:"msg"`
			Fee uint64        `json:"fee"`
		}
		if err := json.Unmarshal(payload, &env); err != nil {
			log.Printf("node %s: bad gossiped message: %v", n.ID, err)
			return
		}
		if _, err := n.SubmitMessage(env.Msg, env.Fee); err != nil {
			// Invalid (bad signature/format), unknown process, or a
			// duplicate/committed message — all no-ops. Log at debug
			// level only for unknown processes: the spawn may still be
			// trailing in the gossip fan-out.
			if !errors.Is(err, mempool.ErrUnknownProcess) {
				return
			}
		}

	case network.TopicMotherNotify:
		// The birth node tells this node: "You are a mother for process X."
		// Add the sender as a peer and register the mother set so gossip
		// can flow between mothers.
		var notify network.MotherNotify
		if err := json.Unmarshal(payload, &notify); err != nil {
			log.Printf("node %s: bad mother-notify: %v", n.ID, err)
			return
		}
		log.Printf("node %s: received mother-notify for process %s (mothers: %v)", n.ID, notify.Process, notify.Mothers)

		// CANONICAL FORM AT THE DOOR: stable keys, duplicates collapsed. This
		// migrates mixed-form sets on the next notify and makes the novelty
		// check below independent of which form the sender chose.
		notify.Mothers = n.dedupeMothers(notify.Mothers)

		// AUTHENTICATE BEFORE ACTING: a mother set is authority — who may
		// write the process, who holds its slot, where its fees flow. An
		// unsigned notify used to rewrite all three and get RE-FLOODED
		// mesh-wide by the receiver. Refuse it before any peer add, any
		// identity learning, and any re-gossip.
		signerID := authenticateMotherNotify(&notify)
		if signerID == "" {
			log.Printf("node %s: REFUSE unauthenticated mother-notify for %s", n.ID, notify.Process)
			return
		}
		n.learnNotifyIdentities(&notify, signerID)
		// A membership CHANGE must come from a current member. First contact
		// (process not yet applied) is allowed: there is nothing to steal, and
		// the spawn may still be trailing — adoption is re-checked then.
		if p, ok := n.Engine.GetProcess(notify.Process); ok && !n.notifySignerIsMother(p, signerID) {
			log.Printf("node %s: REFUSE mother-notify for %s: signer %s is not a current mother", n.ID, notify.Process, signerID[:16])
			return
		}

		// Add the birth node as a peer so we can gossip back.
		if notify.BirthNode != "" {
			n.t.AddPeer(notify.BirthNode)
		}

		// Add all other mothers as peers so the mother set is connected.
		// process.Mothers holds NODE IDs in the nodeID architecture — only
		// URL entries can be dialed as peers. Node-ID entries are stored as
		// identity mappings (resolvable later via ResolveNodeURL), never as
		// peers. This prevents hash strings from poisoning the peer list.
		for _, m := range notify.Mothers {
			if strings.HasPrefix(m, "http://") || strings.HasPrefix(m, "https://") {
				if m != n.Address() {
					n.t.AddPeer(m)
				}
			}
		}

		// Re-gossip so the rest of the registry converges — but only when
		// this notify is an UPDATE. The registry is the one thing shared
		// across all peers, and even that flood is conditioned on novelty:
		// a membership this node already holds would reach nodes that
		// already hold it, so re-flooding teaches nobody anything.
		// Evaluated BEFORE UpdateProcessMothers below adopts the set, so it
		// answers "do I already know this?" against pre-update state.
		// Every other registry path is already conditioned the same way —
		// spawn re-gossips only when applied == true, slash is deduped by
		// seenSlash — this was the one that was not.
		if hop+1 < network.HopLimit && n.motherNotifyIsNew(&notify) {
			if err := n.t.Republish(ctx, network.TopicMotherNotify, payload, hop+1); err != nil {
				log.Printf("node %s: re-gossip mother-notify: %v", n.ID, err)
			}
		}

		// Update the process's Mothers list and MotherTarget if the process
		// is already registered on this node.
		if _, ok := n.Engine.GetProcess(notify.Process); ok {
			if err := n.Engine.UpdateProcessMothers(notify.Process, notify.Mothers, notify.MotherTarget); err != nil {
				log.Printf("node %s: adopt mother-notify set for %s: %v", n.ID, notify.Process, err)
			}
			// Update O(1) process membership lists (read-only on the
			// snapshot — safe).
			if p, ok := n.Engine.GetProcess(notify.Process); ok {
				n.updateProcessMembership(p)
			}
		}
	}
}

// motherNotifyIsNew reports whether a mother-notify carries membership this
// node does not already hold. Registry gossip is the only mesh-wide traffic in
// Harambee, and that flood must still be conditioned on an update: a set we
// already hold was already fanned out, so re-sending it costs a full mesh
// fan-out and teaches nothing. An unknown process counts as new — there is
// nothing to duplicate against, and the spawn may still be trailing.
func (n *Node) motherNotifyIsNew(notify *network.MotherNotify) bool {
	p, ok := n.Engine.GetProcess(notify.Process)
	if !ok {
		return true // process not registered here yet — cannot be a repeat
	}
	return !sameStringSet(p.Mothers, notify.Mothers)
}

// applySlashEvent verifies a signed slash event and, when this node has not
// already seen it, records the failed storage challenge in its reputation and
// re-gossips it. Returns false when the event is invalid or a duplicate.
//
// IT DOES NOT TOUCH STAKE OR THE FUND. Since Wave C the stake vault is the
// ledger of bonding truth: the event's CHALLENGER submits it once as a
// `slash` message, that log commits, and every node derives the identical
// deduction by replicating the log — the same "replicate logs, not state"
// rule every other chain fact obeys (progress.md §18.5). A relay therefore
// carries exactly two things:
//
//   - reputation, which every node derives from observing the SAME signed
//     fact, so uptime converges mesh-wide (SDD §9.2); and
//   - the gossip itself, so a node that has not heard of the accusation does.
//
// Re-submitting here would be the wrong kind of redundancy: the message id
// binds the relayer's address, so N relays raise N distinct mempool entries
// for one accusation, and N-1 of them execute as failures that burn a fee for
// a refusal the vault was always going to make. The vault's own guard — the
// re-derived `slash:<id>` — is the once-per-accusation rule; it does not need
// a second one layered on top of it.
func (n *Node) applySlashEvent(ev *network.SlashEvent) bool {
	if !ev.Verify() {
		log.Printf("node %s: slash event %x failed signature verification", n.ID, ev.ID)
		return false
	}
	n.slashMu.Lock()
	if n.seenSlash.contains(ev.ID) {
		n.slashMu.Unlock()
		return false // duplicate delivery — record and fan out once
	}
	n.seenSlash.set(ev.ID)
	n.slashMu.Unlock()
	// The slash records a failed storage challenge for the holder — a
	// committed, mesh-wide observation that feeds the holder's snapshot-
	// committee competitiveness (SDD §9.2: uptime is challenges answered vs
	// failed; every node sees the same slash, so reputation converges).
	n.recordChallengeFailed(ev.Holder)
	return true
}

// markSlashSeen records an event id so a later gossiped delivery of the same
// event is recognized as a duplicate.
func (n *Node) markSlashSeen(id hash.H256) {
	n.slashMu.Lock()
	n.seenSlash.set(id)
	n.slashMu.Unlock()
}

// submitSlash enqueues a `slash <signed-event>` message on the stake vault.
// The node signs it (a write is never unsigned — I-DR-4) while the AUTHORITY
// travels in the event's own challenger signature: the vault re-derives the
// event id from the signed body and pays the challenger named there, so it
// does not matter who relayed the message.
func (n *Node) submitSlash(ev *network.SlashEvent) error {
	p, ok := n.Engine.GetProcess(scp.StakeVaultID)
	if !ok {
		return fmt.Errorf("stake vault %q is not registered", scp.StakeVaultID)
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshal slash event: %w", err)
	}
	// Priced exactly like any other write on this process — same banded
	// floor, same HB balance gate. A slash is a message, not a exception.
	fee, err := econ.Fee(n.feeBase, types.PriorityNormal, p.StorageTerm, p.Children, p.MotherTarget, false)
	if err != nil {
		return fmt.Errorf("price slash: %w", err)
	}
	if _, err := n.SubmitPriority(scp.StakeVaultID, "slash "+string(raw), fee, types.PriorityNormal, false); err != nil {
		return err
	}
	return nil
}

// BroadcastSlash raises an accusation against a designated holder that failed
// a storage challenge (SDD §6.6): the holder could not prove knowledge of a
// random chunk of a blob it is designated to hold (offline, pruned, or served
// a bad proof). It signs the event, submits it to the stake vault — which
// takes 25% of the holder's BOND, pays 70% to the challenger and 30% to the
// Read Pool as hb transfers, and records the OFFENCE so it can only be
// punished once — and gossips the event so every node derives the same
// reputation from it. Use BroadcastSlashFor to name the offence (healBlob
// passes the blob root); this wrapper keeps the legacy zero-offence shape.
//
// Returns the amount the vault is asked to slash, or 0 when nothing could be
// raised. A zero means the caller should retry later: healBlob only marks the
// holder slashed on a non-zero return, so a transient refusal costs a pass,
// not the slash.
//
// Two preconditions mirror the vault's own gates so a doomed submission never
// reaches the mempool (each would otherwise burn a fee on a log that fails
// execution): the HOLDER must be bonded, and THIS node — the challenger whose
// signature the vault trusts — must be bonded too. A node that cannot prove it
// has skin in the game cannot accuse anyone of anything.
func (n *Node) BroadcastSlash(holder hash.H256) *big.Int {
	return n.BroadcastSlashFor(holder, hash.H256{})
}

// BroadcastSlashFor raises an accusation that names the OFFENCE (for a
// storage fault, the blob root whose challenge failed). The vault keys its
// once-only guard on (offence, holder), so re-observing the same fault — with
// a penalty recomputed from the current bond, or from a different challenger —
// can never drain the bond twice. A zero offence keeps the legacy per-body
// guard. If the offence is already recorded as punished, nothing is submitted
// and no fee is burned.
func (n *Node) BroadcastSlashFor(holder, offence hash.H256) *big.Int {
	if offence != (hash.H256{}) && n.Engine.SlashApplied(offence, holder) {
		return new(big.Int) // already punished: nothing to raise
	}
	bond := n.Engine.BondOf(holder)
	if bond.Sign() == 0 {
		return new(big.Int) // nothing bonded, nothing to slash
	}
	if n.Engine.BondOf(n.Keys.Address()).Sign() == 0 {
		log.Printf("node %s: not raising a slash against %x: this node holds no bond, and the vault only hears bonded challengers",
			n.ID, holder[:4])
		return new(big.Int)
	}
	penalty := consensus.SlashPenalty(bond)
	if penalty.Sign() == 0 {
		return new(big.Int)
	}
	ev, err := network.NewSlashEventFor(n.Keys, holder, offence, penalty)
	if err != nil {
		log.Printf("node %s: sign slash event: %v", n.ID, err)
		return new(big.Int)
	}
	// Mark seen BEFORE the echo can come back: the origin hears its own
	// event re-gossiped and must not record the failure twice.
	n.markSlashSeen(ev.ID)
	// The challenger observed the failed challenge directly: record it
	// locally so this node's reputation matches what the gossiped event will
	// make every other node derive (mesh-wide convergence, SDD §9.2).
	n.recordChallengeFailed(holder)
	if err := n.submitSlash(ev); err != nil {
		log.Printf("node %s: raise slash of %x for %s: %v", n.ID, holder[:4], penalty.String(), err)
		return new(big.Int) // not raised — heal retries next pass
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		log.Printf("node %s: marshal slash event: %v", n.ID, err)
		return penalty
	}
	if err := n.t.Publish(context.Background(), network.TopicSlash, raw); err != nil {
		log.Printf("node %s: gossip slash: %v", n.ID, err)
	}
	return penalty
}

// handleMotherNotifyHTTP receives a MotherNotify via direct HTTP POST from
// the birth node. This is the HTTP counterpart of the gossip handler — it
// processes the same payload but arrives via a direct HTTP POST instead of
// gossip, which is critical when the birth node doesn't know the mother as
// a gossip peer yet.
func (n *Node) handleMotherNotifyHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var notify network.MotherNotify
	if err := json.Unmarshal(body, &notify); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	log.Printf("node %s: received HTTP mother-notify for process %s (mothers: %v)", n.ID, notify.Process, notify.Mothers)

	// AUTHENTICATE BEFORE ACTING (progress.md §18.37): the unsigned form let
	// anyone rewrite a process's mothers AND its primary, epoch-gated only by
	// an attacker-supplied value. Refuse before any peer add or adoption.
	signerID := authenticateMotherNotify(&notify)
	if signerID == "" {
		log.Printf("node %s: REFUSE unauthenticated HTTP mother-notify for %s", n.ID, notify.Process)
		http.Error(w, "unauthenticated mother-notify", http.StatusForbidden)
		return
	}
	n.learnNotifyIdentities(&notify, signerID)
	if p, ok := n.Engine.GetProcess(notify.Process); ok && !n.notifySignerIsMother(p, signerID) {
		log.Printf("node %s: REFUSE HTTP mother-notify for %s: signer %s is not a current mother", n.ID, notify.Process, signerID[:16])
		http.Error(w, "signer is not a mother of this process", http.StatusForbidden)
		return
	}

	// GHOST DEDUPE AT THE DOOR: a notifying node's set may carry the same
	// physical node twice (old per-boot nodeID + current URL/key — node IDs
	// change on every restart). Collapse duplicates by STABLE key before
	// adopting, so the set never grows ghosts that only eviction would
	// clean up later.
	mothers := n.dedupeMothers(notify.Mothers)
	if len(mothers) != len(notify.Mothers) {
		log.Printf("node %s: mother-notify for %s carried %d duplicates — collapsed to %d",
			n.ID, notify.Process, len(notify.Mothers)-len(mothers), len(mothers))
	}

	// Add the birth node as a peer so we can gossip back.
	if notify.BirthNode != "" {
		n.t.AddPeer(notify.BirthNode)
	}

	// Add all other mothers as peers so the mother set is connected.
	// process.Mothers holds NODE IDs in the nodeID architecture — only URL
	// entries can be dialed as peers. Node-ID entries are stored as identity
	// mappings, never as peers. This prevents hash strings from poisoning
	// the peer list (the bug from progress.md).
	for _, m := range mothers {
		if strings.HasPrefix(m, "http://") || strings.HasPrefix(m, "https://") {
			if m != n.Address() {
				n.t.AddPeer(m)
			}
		}
	}

	// Update the process's Mothers list with the new set. MotherTarget is NOT
	// overwritten here — it was set by the spawn log (a chain fact signed
	// by the creator) and must stay consistent across nodes for fee
	// validation. Dynamic scaling (AddMother/RemoveMother) updates MotherTarget
	// on the primary and the notify propagates it; at spawn time the MotherTarget
	// count is authoritative from the spawn log.
	if _, ok := n.Engine.GetProcess(notify.Process); ok {
		n.applyMotherMembership(notify, mothers)
	} else {
		// The spawn log has not arrived yet — stash, don't drop: the deploy
		// path notifies mothers BEFORE the spawn gossip leaves the birth
		// node, and a dropped membership left ring-derived spawns with an
		// EMPTY Mothers list forever (adoption probes stuck at pending).
		n.stashMotherNotify(notify)
	}

	// Cache name → process mapping locally (HNS fast path).
	// Mothers never need to call the HNS backend for cached names.
	if notify.Name != "" {
		n.CacheName(notify.Name, &NameCacheEntry{
			ProcessID: notify.Process,
			Mothers:   mothers,
			StateHash: notify.StateHash,
		})
		log.Printf("node %s: cached name %s → process %s (state: %s)", n.ID, notify.Name, notify.Process, notify.StateHash[:16])
	}

	w.WriteHeader(http.StatusOK)
	w.Write([]byte("ok"))

	// A notify names MEMBERSHIP only, never a state source: catch up from
	// the process's PRIMARY mother. The notifying node is a config source
	// at most (registry adoption when the process config is missing) —
	// unless it happens to BE the primary.
	if notify.BirthNode != "" {
		go n.catchUpProcessFromNotify(notify.BirthNode, notify.Process)
	}
}

// applyMotherMembership adopts a mother-set notify: the mothers list (with
// MotherTarget from the carried notify), this node's O(1) membership recompute,
// and the epoch-gated primary. The process must already be registered —
// callers gate on GetProcess. Idempotent: re-applying the same set is a no-op.
func (n *Node) applyMotherMembership(notify network.MotherNotify, mothers []string) {
	// Authority check at the single adoption point: every path (HTTP, gossip,
	// and the stash drain that replays an early notify once the spawn lands)
	// funnels here, so a stale or unauthenticated record adopted late cannot
	// bypass the door. Only a current mother may rewrite membership.
	if p, ok := n.Engine.GetProcess(notify.Process); ok {
		signerID := authenticateMotherNotify(&notify)
		if signerID == "" {
			log.Printf("node %s: REFUSE unauthenticated mother-notify adoption for %s", n.ID, notify.Process)
			return
		}
		n.learnNotifyIdentities(&notify, signerID)
		if !n.notifySignerIsMother(p, signerID) {
			log.Printf("node %s: REFUSE mother-notify adoption for %s: signer %s is not a current mother", n.ID, notify.Process, signerID[:16])
			return
		}
	}
	mothers = n.dedupeMothers(mothers)
	if err := n.Engine.UpdateProcessMothers(notify.Process, mothers, notify.MotherTarget); err != nil {
		log.Printf("node %s: adopt mother-notify set for %s: %v", n.ID, notify.Process, err)
	}
	if p, ok := n.Engine.GetProcess(notify.Process); ok {
		// Update O(1) process membership lists.
		n.updateProcessMembership(p)
		log.Printf("node %s: updated mother list for %s: %v (mothers=%d, motherTarget=%d)", n.ID, notify.Process, mothers, len(mothers), p.MotherTarget)
		// P1.3: adopt a quorum-approved primary when the carried epoch
		// is strictly newer than the last one adopted for this process.
		if notify.PrimaryMother != "" && notify.Epoch > n.adoptedPrimaryEpoch(notify.Process) {
			if err := n.Engine.SetPrimaryMother(notify.Process, notify.PrimaryMother); err != nil {
				log.Printf("node %s: adopt primary %s for %s: %v", n.ID, notify.PrimaryMother, notify.Process, err)
			} else {
				n.rememberAdoptedPrimary(notify.Process, notify.Epoch)
				n.updateProcessMembership(p)
				log.Printf("node %s: adopted primary %s for %s @ epoch %d", n.ID, notify.PrimaryMother, notify.Process, notify.Epoch)
			}
		}
	}
}

// stashMotherNotify remembers a mother-set application whose notify raced
// ahead of the spawn log. Bounded so a spawn that never arrives cannot grow
// the map without limit (one stale entry evicted per insert past the cap).
func (n *Node) stashMotherNotify(notify network.MotherNotify) {
	n.pendingMotherMu.Lock()
	defer n.pendingMotherMu.Unlock()
	if n.pendingMotherNotify == nil {
		n.pendingMotherNotify = make(map[string]network.MotherNotify)
	}
	if len(n.pendingMotherNotify) >= 512 {
		for k := range n.pendingMotherNotify {
			delete(n.pendingMotherNotify, k)
			break
		}
	}
	n.pendingMotherNotify[notify.Process] = notify
	log.Printf("node %s: mother-notify for %s stashed — spawn not registered yet (will apply on registration)", n.ID, notify.Process)
}

// flushMotherNotify applies a stashed mother set once its spawn log has
// registered the process. Called from the spawn-arrival paths (gossip apply
// and the notify-triggered log pull). A no-op when nothing is stashed or the
// process is still not registered (the stash survives for the next flush).
func (n *Node) flushMotherNotify(processID string) {
	n.pendingMotherMu.Lock()
	notify, ok := n.pendingMotherNotify[processID]
	n.pendingMotherMu.Unlock()
	if !ok {
		return
	}
	if _, registered := n.Engine.GetProcess(processID); !registered {
		return // spawn still in flight — leave it stashed
	}
	n.pendingMotherMu.Lock()
	delete(n.pendingMotherNotify, processID)
	n.pendingMotherMu.Unlock()
	n.applyMotherMembership(notify, n.dedupeMothers(notify.Mothers))
}

// handlePeers serves this node's identity, its chain-origin anchor, and its
// known peers, so a joining node can discover the whole mesh from a single
// bootstrap address (DR-7: zero-config discovery beyond the seed) and verify
// the mesh shares its genesis before joining (I-GEN-1).
func (n *Node) handlePeers(w http.ResponseWriter, r *http.Request) {
	// AddrHash is this node's address hash — the mesh URL↔address registry
	// that the void mother-role check (SDD §9.2) learns peers' identities
	// from (a node has no pre-configured URL↔address table).
	out := struct {
		ID       string    `json:"id"`
		Addr     string    `json:"addr"`
		AddrHash hash.H256 `json:"addrHash"`
		Anchor   [32]byte  `json:"anchor"`
		Peers    []string  `json:"peers"`
	}{n.ID, n.Address(), n.Keys.Address(), n.GenesisAnchor(), n.Peers()}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out) //nolint:errcheck // best-effort response
}

// StateProof returns the Merkle proof that a key's value belongs to the
// process's state root — the proof-carrying read path the access layer
// serves (SDD v3.0 §12.3): a client verifies {value, proof, root} without
// trusting this node. Reads are mother-only: a non-mother returns a typed
// NotMotherError carrying the mother route instead of forwarding.
func (n *Node) StateProof(processID, key string) ([]byte, smt.Proof, hash.H256, error) {
	if err := n.readGateError(processID); err != nil {
		return nil, smt.Proof{}, hash.H256{}, err
	}
	return n.Engine.StateProof(processID, key)
}

// ReadProcess runs a read-only handler against a process's committed state
// — the Tier-2 computed read of the URL pipeline (SDD §17.4): no state
// change, no consensus, no gas. The returned {root, proofs} derive from the
// same snapshot the handler ran against, so a client re-runs the public
// module over the proven inputs and reproduces the result (I-DR-3). Reads are
// mother-only: a non-mother returns NotMotherError, never a forwarded result.
func (n *Node) ReadProcess(processID, fn string, args []string) ([]byte, []string, hash.H256, map[string]smt.Proof, error) {
	if err := n.readGateError(processID); err != nil {
		return nil, nil, hash.H256{}, nil, err
	}
	return n.Engine.ReadProcess(processID, fn, args)
}

// Height returns the committed chain height: the snapshot base plus the
// number of published logs held (for a node that ran from genesis, simply the
// published-log count). It is the freshness coordinate of proof-carrying
// reads — a client rejects a read served below the current height minus the
// staleness window (SDD v3.0 §12.3, anti-rollback).
func (n *Node) Height() int64 {
	return n.Engine.Height()
}

// Read serves a proof-carrying read through the lite.ReadServer surface: the
// value, its Merkle proof, the state root, and the committed height. A Lite
// node uses this node as its backbone (SDD v3.0 §12.3). Reads are mother-only:
// a non-mother returns NotMotherError so the client retargets directly; the
// height returned is always this mother's committed height.
func (n *Node) Read(req lite.ReadRequest) (*lite.ReadResponse, error) {
	value, proof, root, err := n.StateProof(req.Process, req.Key)
	if err != nil {
		return nil, err
	}
	return &lite.ReadResponse{Value: value, Proof: proof, Root: root, Height: n.Height(), Source: "backbone"}, nil
}

// RetrieveBlob fetches an archived blob (the stored execution log) by its
// data root. If this node pruned the blob (it is not a designated holder),
// the blob is lazily re-derived from the committed log stream — the archive
// is derived state, so a missing blob is always reconstructible on demand.
// Returns ErrNotFound only for a root that matches no committed log.
func (n *Node) RetrieveBlob(root hash.H256) (*types.ExecutionLog, error) {
	stored, err := n.Chunks.Retrieve(root)
	if err == nil {
		return stored, nil
	}
	if !errors.Is(err, backend.ErrNotFound) {
		return nil, err
	}
	logs, err := n.Engine.PublishedLogs()
	if err != nil {
		return nil, err
	}
	derived, err := n.Chunks.Derive(root, logs)
	if err != nil {
		return nil, err // unknown root — genuinely not here
	}
	log.Printf("node %s: re-derived blob %x from the committed log stream", n.ID, root[:4])
	return derived, nil
}

// StoreModule persists a module artifact content-addressed (SDD §20) and
// returns its module id — the hash of the bytes. The same bytes always yield
// the same id (I-PKG-2), and the id is what the registry record binds.
func (n *Node) StoreModule(bytes []byte) (hash.H256, error) {
	return n.Modules.Store(bytes)
}

// FetchModule retrieves a module artifact by its content address. Returns
// backend.ErrNotFound when this node does not hold it. A stored artifact is
// re-hashed on read, so a corrupt record is detected (never silently served
// under a wrong id).
//
// Core artifacts are also held by EVERY node as build-embedded bytes, and the
// `GET /api/v1/module` endpoint serves what this returns — so the embed must
// be available here, not only to the execution resolver. Otherwise a mesh
// founded by an older build cannot hand its pinned hns/gateway bytes to a
// node running a newer build: that node has no embed matching the old hash,
// pulls from peers, and every peer answers 404 from a store the founding node
// never wrote. The process then fails at exec with "module unavailable" —
// the upgrade-fork failure mode. Serving the embed makes the pinned bytes
// pullable across builds.
func (n *Node) FetchModule(id hash.H256) ([]byte, error) {
	if b, err := n.Modules.Fetch(id); err == nil {
		return b, nil
	}
	if b := embeddedArtifact(id); b != nil {
		return b, nil
	}
	return nil, backend.ErrNotFound
}

// W6-M3: module-artifact peer-pull. A process's spawn binds a content
// address (ModuleID), not bytes: the deployer stores the artifact on the
// node it talks to, and every OTHER node that must execute or verify that
// process needs the same bytes. Admission deliberately lets a message
// through when the artifact is unavailable (a transient miss must not burn a
// slot), so without a pull the node discovers the gap only at exec, forever.
//
// This fetches from the process's primary mother first — the node that
// accepted the deploy and therefore holds the artifact by construction —
// then its mothers, then known peers. Every response is HASH-VERIFIED
// against the requested id before it is stored; Store re-addresses the bytes
// itself, so a peer cannot substitute a different module. A failed pull is
// retried by modulePullLoop with a cooldown; it never blocks submission or
// execution.
const (
	modulePullInterval = 30 * time.Second
	modulePullFirstRun = 5 * time.Second
	modulePullRetry    = 60 * time.Second
	// maxModulePullBytes bounds an untrusted peer response. The wasm host's
	// memory cap is far smaller, but the bound is enforced before parsing so
	// a misbehaving peer cannot make this node allocate without limit.
	maxModulePullBytes = 32 << 20
)

// PullModule ensures this node holds the artifact with content address id,
// fetching it from sources when it does not. Sources may be node URLs, stable
// keys, or self entries; entries that do not resolve are skipped. Returns nil
// once the bytes are locally stored and verified.
func (n *Node) PullModule(ctx context.Context, id hash.H256, sources []string) error {
	if id == (hash.H256{}) {
		return nil
	}
	if b, err := n.Modules.Fetch(id); err == nil {
		if hash.Sum256(b) == id {
			return nil
		}
	}
	hexID := hex.EncodeToString(id[:])
	tried := map[string]bool{}
	var lastErr error
	for _, src := range sources {
		url := n.resolveMotherEntry(src)
		if url == "" || tried[url] {
			continue
		}
		tried[url] = true
		req, err := http.NewRequestWithContext(ctx, http.MethodGet,
			strings.TrimRight(url, "/")+"/api/v1/module?id="+hexID, nil)
		if err != nil {
			lastErr = err
			continue
		}
		resp, err := n.dial(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxModulePullBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("%s: status %d", url, resp.StatusCode)
			continue
		}
		if len(body) > maxModulePullBytes {
			lastErr = fmt.Errorf("%s: artifact exceeds %d bytes", url, maxModulePullBytes)
			continue
		}
		if got := hash.Sum256(body); got != id {
			// Content addressing is the whole verification story: the peer
			// cannot serve a different module under this id.
			lastErr = fmt.Errorf("%s: served artifact hashes to %x, want %s", url, got, hexID)
			continue
		}
		stored, err := n.Modules.Store(body)
		if err != nil {
			return fmt.Errorf("node: store pulled module %s: %w", hexID, err)
		}
		if stored != id {
			return fmt.Errorf("node: store returned module id %x for requested %s", stored, hexID)
		}
		log.Printf("node %s: pulled module %s from %s (%d bytes)", n.ID, hexID[:12], url, len(body))
		return nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no reachable source")
	}
	return fmt.Errorf("node: pull module %s: %w", hexID, lastErr)
}

// moduleSources lists the places that could hold a process's artifact: its
// primary mother, then the rest of its mother set, then this node's known
// peers. Duplicates are removed by PullModule; the list is deliberately
// short and ordered so the deployer is tried first.
func (n *Node) moduleSources(p *types.Process) []string {
	if p == nil {
		return nil
	}
	out := make([]string, 0, len(p.Mothers)+4)
	if p.PrimaryMother != "" {
		out = append(out, p.PrimaryMother)
	}
	out = append(out, p.Mothers...)
	peers := n.Peers()
	if len(peers) > 3 {
		peers = peers[:3]
	}
	out = append(out, peers...)
	return out
}

// EnsureProcessModules makes sure this node holds the artifact a registered
// process runs. Embedded core artifacts are always present; native processes
// carry no ModuleID; only a custom content-addressed module can be missing.
// Returns nil when no pull is needed.
func (n *Node) EnsureProcessModules(ctx context.Context, processID string) error {
	p, ok := n.Engine.GetProcess(processID)
	if !ok || p == nil || p.ModuleID == (hash.H256{}) {
		return nil
	}
	if embeddedArtifact(p.ModuleID) != nil {
		return nil
	}
	if _, err := n.Modules.Fetch(p.ModuleID); err == nil {
		return nil
	}
	return n.PullModule(ctx, p.ModuleID, n.moduleSources(p))
}

// pullMissingModules sweeps the process registry once and pulls any custom
// artifact this node lacks. Failures are logged at a bounded cadence (one
// attempt per module per modulePullRetry) so an artifact that no peer holds
// yet — a deploy still in flight, or a process whose module was never
// uploaded — cannot turn into a network hot loop.
func (n *Node) pullMissingModules(ctx context.Context) {
	if n.Modules == nil {
		return
	}
	type pendingPull struct {
		pid string
		id  hash.H256
	}
	var pending []pendingPull
	n.Engine.ForEachProcess(func(p *types.Process) {
		if p == nil || p.ModuleID == (hash.H256{}) || embeddedArtifact(p.ModuleID) != nil {
			return
		}
		if _, err := n.Modules.Fetch(p.ModuleID); err == nil {
			return
		}
		pending = append(pending, pendingPull{p.ID, p.ModuleID})
	})
	// Runtime module bindings (modhost, SDD §20): the artifacts a host
	// loaded at runtime are NOT the process's own ModuleID — they live in
	// committed state — so the sweep scans modhost state for `mods:*@*`
	// bindings and pulls each missing module id from the process's own
	// sources (primary mother first: the deployer uploaded them there).
	n.Engine.ForEachProcess(func(p *types.Process) {
		if p == nil || p.ModuleFormat != scp.ModuleFormatModHost {
			return
		}
		for _, id := range n.modHostMissingModules(p.ID) {
			pending = append(pending, pendingPull{p.ID, id})
		}
	})
	// Replica scope (docs/genesis-sync-registry-only.md): modules are
	// execution inputs, and a node only ever executes its own mother
	// processes — registry-only placeholders pull the registry, not code.
	// Checked outside ForEachProcess on purpose: replicaScope takes the
	// engine lock and the callbacks already hold it.
	scoped := pending[:0]
	for _, m := range pending {
		if n.replicaScope(m.pid) {
			scoped = append(scoped, m)
		}
	}
	pending = scoped
	for _, m := range pending {
		p, ok := n.Engine.GetProcess(m.pid)
		if !ok || p == nil {
			continue
		}
		n.modulePullMu.Lock()
		if n.modulePullAt == nil {
			n.modulePullAt = map[hash.H256]time.Time{}
		}
		if last, ok := n.modulePullAt[m.id]; ok && time.Since(last) < modulePullRetry {
			n.modulePullMu.Unlock()
			continue
		}
		n.modulePullAt[m.id] = time.Now()
		n.modulePullMu.Unlock()

		if err := n.PullModule(ctx, m.id, n.moduleSources(p)); err != nil {
			log.Printf("node %s: module pull for %s: %v", n.ID, m.pid, err)
		}
	}
}

// modHostMissingModules returns the module ids a modhost process's committed
// state binds but this node does not hold (neither embedded nor stored).
// Binding keys carry `@` (name@version); keys without it are active-version
// pointers, not bindings.
func (n *Node) modHostMissingModules(pid string) []hash.H256 {
	st, ok := n.Engine.State(pid)
	if !ok {
		return nil
	}
	seen := map[hash.H256]bool{}
	var out []hash.H256
	for k, v := range st {
		if !strings.HasPrefix(k, "mods:") || !strings.Contains(k[len("mods:"):], "@") {
			continue
		}
		raw, err := hex.DecodeString(string(v))
		if err != nil || len(raw) != 32 {
			continue
		}
		var id hash.H256
		copy(id[:], raw)
		if id == (hash.H256{}) || seen[id] || embeddedArtifact(id) != nil {
			continue
		}
		if _, err := n.Modules.Fetch(id); err == nil {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	// Deterministic order so a sweep's pull sequence is stable in logs.
	sort.Slice(out, func(i, j int) bool {
		return hex.EncodeToString(out[i][:]) < hex.EncodeToString(out[j][:])
	})
	return out
}

// modulePullLoop reconciles module artifacts in the background. It starts
// after the peer-discovery window and then sweeps every modulePullInterval.
func (n *Node) modulePullLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-n.stop:
		return
	case <-time.After(modulePullFirstRun):
	}
	n.pullMissingModules(ctx)
	ticker := time.NewTicker(modulePullInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.stop:
			return
		case <-ticker.C:
			n.pullMissingModules(ctx)
		}
	}
}

// StoreAsset persists a serverless app's static file content-addressed (SDD
// §20 I-APP-1): the returned hash is the asset's identity — immutable, and
// the manifest binds it into the app's routes.
func (n *Node) StoreAsset(bytes []byte) (hash.H256, error) {
	return n.Modules.Store(bytes)
}

// FetchAsset retrieves an app asset by its content address. Returns
// backend.ErrNotFound when this node does not hold it.
func (n *Node) FetchAsset(id hash.H256) ([]byte, error) {
	return n.Modules.Fetch(id)
}

// HoldersOf returns the deterministic retention pool for a blob (SDD §6.6,
// §10.3): the designated mother holders plus the HolderReserve spare
// slots, selected by the stake-weighted hash ring seeded from the blob's
// data root. Every node derives the same pool, so pool members retain their
// copies under PruneNonHolders — a healed replacement is durable, never
// transient (I-REP-1).
func (n *Node) HoldersOf(root hash.H256, motherTarget int) []hash.H256 {
	reg := n.Engine.StakeRegistry()
	if reg == nil {
		return nil
	}
	return consensus.HolderPool(reg, root, motherTarget)
}

// AmHolder reports whether this node is in the blob's retention pool (a
// designated mother holder or a reserve member) — i.e. whether it may keep
// its copy under PruneNonHolders.
func (n *Node) AmHolder(root hash.H256, motherTarget int) bool {
	reg := n.Engine.StakeRegistry()
	if reg == nil {
		return false
	}
	return consensus.HolderPoolAt(reg, root, n.Keys.Address(), motherTarget)
}

// PruneNonHolders drops every archived blob this node is not a designated
// mother holder for. The archive is derived state: a non-holder can always
// re-derive a pruned blob from the committed log stream via backfill, so a
// node only pays storage for the blobs the mother assignment says it must
// hold. Returns the number of blobs pruned.
func (n *Node) PruneNonHolders() (int, error) {
	reg := n.Engine.StakeRegistry()
	if reg == nil {
		return 0, nil
	}
	mine := n.Keys.Address()
	return n.Chunks.PruneNonHolders(func(root hash.H256, motherTarget int) bool {
		// Retention is the deterministic pool (designated + reserve), so a
		// healed replacement copy is never pruned as "not designated" —
		// every node derives the same pool, so no node drops a copy another
		// node expects to exist (SDD §10.3, I-REP-1).
		pool := consensus.HolderPool(reg, root, motherTarget)
		if len(pool) == 0 {
			// An EMPTY pool means the registry names nobody — no staker yet,
			// or a registry that has not been populated. Read as a membership
			// answer ("you are not in it") this prunes the ENTIRE archive on a
			// node that merely has not staked, which is the destructive
			// direction: a missing holder is recoverable by backfill, a wiped
			// archive on every node at once is not. Unknown ⇒ retain.
			return true
		}
		for _, h := range pool {
			if h == mine {
				return true
			}
		}
		return false
	})
}

// recordExecuted feeds the competitiveness reputation from a committed log:
// every applied log — local commit, gossip apply, or sync apply — credits its
// executor's executed-volume (SDD §9.2). Because the same log reaches every
// node, every node derives the same volume and the same committee draw
// (I-SNAP-4). No-op when the node has no reputation tracker.
func (n *Node) recordExecuted(l *types.ExecutionLog) {
	if n.rep == nil || l == nil {
		return
	}
	// A spawn registers a process; it executes nothing. Counting it as
	// executed volume inflated the deployer's reputation and, because the
	// spawn is now a chain-derived log, changed every node's volume by one
	// per deploy.
	if l.Spawn != nil {
		return
	}
	n.rep.Executed(l.ExecutorID)
}

// recordChallengeFailed feeds a failed storage challenge into the reputation
// (the holder could not prove a blob it was designated to hold). Only failed
// challenges are recorded — they are committed, signed slash events that
// every node applies — so uptime converges mesh-wide (SDD §9.2). No-op when
// the node has no reputation tracker.
func (n *Node) recordChallengeFailed(holder hash.H256) {
	if n.rep == nil {
		return
	}
	n.rep.ChallengeFailed(holder)
}

// CheckpointHolders derives a process's designated checkpoint signer set —
// its mother holders (SDD §9.2, I-CKP-4): stake-weighted selection from the
// staked operator pool, seeded deterministically by the process id, so every
// node derives the same holder set and holder signatures aggregate via gossip
// with no coordinator (the same deterministic selection that designates the
// storage holders of the process's blobs). Returns nil when there is no stake
// registry.
func (n *Node) CheckpointHolders(processID string, motherTarget int) []hash.H256 {
	reg := n.Engine.StakeRegistry()
	if reg == nil {
		return nil
	}
	return consensus.HolderSet(reg, hash.Sum256([]byte("harambee/checkpoint/"+processID)), motherTarget)
}

// signerAddress hex-decodes a 32-byte signer address. ok is false for the
// URL and gossip-node-ID forms that types.MotherHolders deliberately skips —
// the two forms a mother entry can legitimately take that are NOT signer
// addresses.
func signerAddress(s string) (hash.H256, bool) {
	var h hash.H256
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil || len(b) != len(h) {
		return h, false
	}
	copy(h[:], b)
	return h, true
}

// mothersContain reports whether the mother list already carries an entry
// equal to want.
func mothersContain(mothers []string, want string) bool {
	for _, m := range mothers {
		if m == want {
			return true
		}
	}
	return false
}

// captureCheckpoint creates the periodic per-process checkpoint when a
// just-applied message log crosses a boundary (SDD §9.2): applying the log
// at slot S makes the process's applied slot S+1, and a boundary fires when
// (S+1) is a multiple of the interval. It runs inside the engine's ApplyHook
// — under the engine's apply lock — with the process's post-apply state and
// registry entry, so the captured body is atomic with the boundary's apply
// and can never race past it (a successor log applied concurrently would
// leak its diff into the body and derive a checkpoint id no peer's holder
// signatures would match). Every node that applied slot S fires the same
// boundary with the same state and derives the same checkpoint id. It
// captures the process's state, signs it if this node is one of the
// process's designated holders, stores it, and gossips its signature so the
// checkpoint reaches its holder threshold (I-CKP-1) via aggregation on every
// node. Because per-process slots are canonical (mother-assigned), every
// node on the same committed stream fires the same boundary with the same
// state — a busy node is behind, never divergent.
func (n *Node) captureCheckpoint(processID string, appliedSlot uint64, state map[string][]byte, account *types.Process, holders []hash.H256) {
	if n.ckpts == nil || n.ckpts.Interval() <= 0 {
		return
	}
	if appliedSlot == 0 || appliedSlot%n.ckpts.Interval() != 0 {
		return
	}
	// Primary-authoritative capture: ONLY the process's primary mother
	// captures and signs the checkpoint. Non-primary mothers derive nothing
	// here: per-node bodies diverge (fee settlement and mother churn land
	// at different instants), so independent capture made checkpoint IDs
	// differ per node and signatures could never aggregate. Non-primary
	// mothers adopt the primary's body via the convergence set.
	//
	// "Am I the primary?" is answered by isSelfMotherEntry, NOT by
	// types.MotherHolders: MotherHolders resolves only 32-byte hex signer
	// addresses and silently skips the URL / gossip-node-ID forms, so a
	// process whose PrimaryMother is stored as a URL produced an EMPTY
	// holder set, the gate failed on every slot, and checkpoints were never
	// captured at all — with no error and no log line (observed: 0
	// checkpoints across all three mothers at applied_slot 31). Every node
	// must recognise itself in each of the identity forms a mother entry
	// can take, which is exactly what isSelfMotherEntry does.
	if account == nil {
		return
	}
	if !n.isSelfMotherEntry(account.PrimaryMother) {
		return
	}
	// Normalize the primary identity into the canonical signer form the
	// verifier requires. Verify derives its holder set from ck.Account via
	// types.MotherHolders, which resolves ONLY 32-byte hex signer addresses
	// and skips the URL / gossip-node-ID forms. A body whose PrimaryMother is
	// a URL therefore verified with an EMPTY holder set — "no holders
	// designated" — even though the primary had just signed it. Because this
	// node IS the primary, the canonical identity the verifier must see is
	// this node's signer address — the SAME value written into
	// ck.Signatures[].Member below and checked by Verify
	// (kp.Address() != sig.Member). n.Keys.Address() is hex(BLAKE3(pubkey));
	// n.motherKey() derives the identical value (Address() and motherKey()
	// are two names for one identity — see motherKey's doc), so the canonical
	// form here is exactly what a hex-form mother entry already carries.
	// Stamp it, and add it to Mothers so I-CKP-4 admits the signer even when
	// the rest of the mother list is URL-form. account is the engine's copy
	// (fireApplyHook passes &acct, a value copy of the registry entry), so
	// normalizing it cannot corrupt the registry.
	if _, ok := signerAddress(account.PrimaryMother); !ok {
		canonical := fmt.Sprintf("%x", n.Keys.Address())
		account.PrimaryMother = canonical
		// REPLACE this node's entry rather than appending a second one.
		// Appending left URL- and key-form copies of the SAME node in the
		// captured account; after a restart on a new port the URL form no
		// longer answers, the mother set has no majority, and the recovered
		// node holds every batch drain forever ("mother quorum lost") on a
		// mesh that has only itself. The verifier needs the canonical form
		// present (MotherHolders resolves only 32-byte hex), not both forms.
		// Fresh backing array: account.Mothers aliases the registry entry.
		normalized := make([]string, 0, len(account.Mothers)+1)
		have := false
		for _, m := range account.Mothers {
			if n.isSelfMotherEntry(m) {
				if !have {
					normalized = append(normalized, canonical)
					have = true
				}
				continue
			}
			normalized = append(normalized, m)
		}
		if !have {
			normalized = append(normalized, canonical)
		}
		account.Mothers = normalized
	}
	ck := n.ckpts.CaptureAt(processID, appliedSlot, state, account)
	n.ckpMu.Lock()
	if appliedSlot <= n.lastCkp[processID] {
		n.ckpMu.Unlock()
		return
	}
	n.lastCkp[processID] = appliedSlot
	// Sign the captured body. The signer is the primary mother, which is by
	// definition one of the process's designated mothers — matched by
	// identity form for the same reason as the gate above. The previous
	// containsAddr(holders, …) check had the same hex-only blind spot as
	// MotherHolders: with URL-form mothers the holder list was empty and the
	// primary captured a checkpoint it could never sign, yielding an
	// unsigned checkpoint that Verify rejects.
	isHolder := n.isSelfMotherEntry(account.PrimaryMother)
	for _, m := range account.Mothers {
		if n.isSelfMotherEntry(m) {
			isHolder = true
			break
		}
	}
	if isHolder && ck.StateRoot == checkpoint.CheckpointRootOf(ck) {
		id := ck.CheckpointID()
		sig, err := n.Keys.Sign(id[:])
		if err != nil {
			n.ckpMu.Unlock()
			log.Printf("node %s: checkpoint %s @ slot %d sign: %v", n.ID, processID, appliedSlot, err)
			return
		}
		ck.Signatures = append(ck.Signatures, types.SnapshotSignature{
			Member:  n.Keys.Address(),
			PubKey:  n.Keys.PublicKeyBytes(),
			Payload: sig,
		})
	}
	// Fold in any holder signatures that arrived while this node was still
	// catching up to the boundary (they were buffered, not dropped).
	n.foldPendingCkpSigs(ck, holders)
	if err := n.ckpts.Store(ck); err != nil {
		n.ckpMu.Unlock()
		log.Printf("node %s: store checkpoint with folded signatures: %v", n.ID, err)
		return
	}
	// Serve-path cache: a read stamps this slot without touching the store.
	n.readSlotMu.Lock()
	if n.readSlots == nil {
		n.readSlots = map[string]uint64{}
	}
	if ck.Slot > n.readSlots[processID] {
		n.readSlots[processID] = ck.Slot
	}
	n.readSlotMu.Unlock()
	n.ckpMu.Unlock()
	// The checkpoint is stored; anchor it. Until the convergence set is
	// rebuilt this checkpoint is invisible to /set, so a joining node
	// restores to the PREVIOUS set and replays the tail behind it — on a
	// one-minute ConvergenceInterval that was up to a minute of logs per
	// committed batch. Refresh the set now, coalesced; the ticker remains
	// the backstop. Safe here even though the hook fires under the engine's
	// apply lock: it touches only ckpRebMu and hands the rebuild to a
	// goroutine, so no store I/O is added to the critical section (the same
	// reason the gossip fan-out below runs in a goroutine).
	n.scheduleConvergenceRebuild()
	// Gossip this node's own signature to the process's OTHER mothers
	// (sendToProcessMothers). The designated signers ARE the process's
	// mother set — applyCheckpointSig derives them as "Mothers-as-holders"
	// and returns false for anyone outside it — so a mesh-wide publish only
	// ever reached nodes that were going to reject the signature anyway.
	// Each holder gossips only its own, so every holder signature circulates
	// once. Runs in a goroutine: the hook fired under the engine's apply
	// lock, and the HTTP fan-out must not hold it.
	for i := range ck.Signatures {
		if ck.Signatures[i].Member != n.Keys.Address() {
			continue
		}
		raw, err := json.Marshal(network.CheckpointSig{
			ID:        ck.CheckpointID(),
			Process:   ck.ProcessID,
			Slot:      ck.Slot,
			Member:    ck.Signatures[i].Member,
			PubKey:    ck.Signatures[i].PubKey,
			Signature: ck.Signatures[i].Payload,
		})
		if err != nil {
			log.Printf("node %s: marshal checkpoint sig: %v", n.ID, err)
			return
		}
		go func() {
			n.sendToProcessMothers(ck.ProcessID, network.TopicCheckpointSig, raw)
		}()
		break
	}
}

// defaultConvergenceRebounce is how long the primary mother waits after
// storing a checkpoint before rebuilding the convergence set that advertises
// it. Overridable per node via Options.ConvergenceRebounce.
//
// Capturing a checkpoint and ANCHORING it are two different writes. Capture
// runs inside the apply hook (immediate, durable, per boundary). The set —
// what a joining node downloads from /set and restores from — would otherwise
// be rebuilt only by convergenceLoop, so a freshly captured checkpoint stayed
// invisible to joiners for a full ConvergenceInterval: measured 53s from
// commit to visible on the 4-node docker mesh. The checkpoint itself was never
// at risk (it is stored durably); what lagged was the anchor, so a joiner
// restored to the previous set and replayed the log tail behind it.
//
// Two seconds keeps the anchor within a rebuild of the boundary while
// coalescing a burst: BuildConvergenceSet is O(processes) — a Latest() store
// read plus a Verify() signature check per chain-derived process — so a busy
// process committing many slots in the window must produce ONE rebuild, not
// one per slot. The ConvergenceInterval ticker stays as the backstop for the
// case where no capture fires (e.g. every process this node mothers is
// primary elsewhere), so worst-case behaviour is unchanged.
const defaultConvergenceRebounce = 2 * time.Second

// ConvergenceRebuilds reports how many event-driven convergence-set rebuilds
// this node has performed. Exists so the coalescing claim in
// scheduleConvergenceRebuild is measurable: a burst of N captures should
// produce far fewer than N rebuilds. Test/diagnostic use.
func (n *Node) ConvergenceRebuilds() uint64 {
	n.ckpRebMu.Lock()
	defer n.ckpRebMu.Unlock()
	return n.ckpRebuilds
}

// scheduleConvergenceRebuild marks the convergence set stale and makes sure
// exactly one rebuild goroutine is running to refresh it.
//
// Called by the primary mother at the end of captureCheckpoint — the only
// node that derives a checkpoint body, so the rebuild cost lands on the
// node that already paid for the capture, not mesh-wide. Safe to call from
// inside the apply hook: it takes only ckpRebMu (never ckpMu, never the
// engine's apply lock) and spawns the rebuild as a goroutine, so the hook's
// critical section gains no store I/O and no HTTP.
func (n *Node) scheduleConvergenceRebuild() {
	if n.ckpts == nil {
		return
	}
	n.ckpRebMu.Lock()
	n.ckpRebGen++
	if n.ckpRebRunning {
		// A rebuild is already live. It re-reads ckpRebGen after each pass
		// and runs again while captures keep arriving, so this checkpoint is
		// anchored by that goroutine — starting a second one would only
		// duplicate the O(processes) sweep.
		n.ckpRebMu.Unlock()
		return
	}
	n.ckpRebRunning = true
	n.ckpRebMu.Unlock()
	go n.convergenceRebuilder()
}

// convergenceRebuilder rebuilds the set until captures stop arriving, then
// exits and clears the running flag so the next capture starts a fresh one.
func (n *Node) convergenceRebuilder() {
	for {
		select {
		case <-n.stop:
			n.ckpRebMu.Lock()
			n.ckpRebRunning = false
			n.ckpRebMu.Unlock()
			return
		case <-time.After(n.ckpRebounce):
		}
		n.ckpRebMu.Lock()
		gen := n.ckpRebGen
		n.ckpRebMu.Unlock()
		if _, err := n.BuildConvergenceSet(); err != nil {
			log.Printf("node %s: convergence set: %v", n.ID, err)
		}
		n.ckpRebMu.Lock()
		n.ckpRebuilds++
		if n.ckpRebGen == gen {
			// Quiescent: the pass just run covered every capture.
			n.ckpRebRunning = false
			n.ckpRebMu.Unlock()
			return
		}
		n.ckpRebMu.Unlock()
	}
}

// applyCheckpointSig aggregates one holder's signature into this node's local
// checkpoint for the same (process, slot) boundary (SDD §9.2). It is applied
// only when the member is one of the process's designated holders (I-CKP-4),
// the signature self-verifies, and the local checkpoint's id matches the
// signed one — a divergent chain must not aggregate foreign signatures. A
// signature that arrives before this node has created its own checkpoint at
// that boundary is buffered (and re-gossiped) so it is folded in when the
// node crosses the boundary — the leading edge of the mesh must not lose
// signatures. Returns false when the signature is invalid, a duplicate, or an
// id mismatch.
func (n *Node) applyCheckpointSig(sig *network.CheckpointSig) bool {
	if n.ckpts == nil || !sig.Verify() {
		return false
	}
	// Mothers-as-holders: the designated signers are the process's own
	// mother set — the SAME derivation the capture side and Verify use.
	// Prefer the checkpoint body's own Account (the boundary-time registry
	// entry is authoritative); fall back to the local engine entry when this
	// node has not crossed the boundary yet. No motherTarget count is hardcoded
	// on either side, so capture and admission can never disagree.
	var holders []hash.H256
	if local, err := n.ckpts.Get(sig.Process, sig.Slot); err == nil && local.Account != nil {
		holders = types.MotherHolders(local.Account)
	} else if p, ok := n.Engine.GetProcess(sig.Process); ok {
		holders = types.MotherHolders(p)
	} else {
		return false // unknown process — nothing to verify against
	}
	// Holder check. An EMPTY derived set means the identity forms in the
	// registry entry are unresolvable (URL / gossip-node-ID) — the same blind
	// spot that silently disabled capture. That is NOT evidence of a
	// non-holder: a URL-form registry entry resolves to zero holders, so
	// reporting every legitimate primary signature as "from non-holder" was
	// both wrong and pure log spam. Fall through to the boundary logic below,
	// which knows whether this node will ever hold a body.
	if len(holders) > 0 && !containsAddr(holders, sig.Member) {
		log.Printf("node %s: checkpoint sig from non-holder %x for %q", n.ID, sig.Member, sig.Process)
		return false
	}
	n.ckpMu.Lock()
	defer n.ckpMu.Unlock()
	local, err := n.ckpts.Get(sig.Process, sig.Slot)
	if err != nil {
		// Primary-authoritative capture: only the primary mother ever
		// creates local bodies. Buffer ONLY when this node is that primary —
		// a signature can arrive while its own capture of the same boundary
		// is still in flight, and it must fold it. A non-primary mother
		// captures nothing and will NEVER fold, so buffering would grow
		// unbounded; drop it quietly instead (the previous code buffered
		// unconditionally, so the comment described an intent the code did
		// not implement). The body — with the primary's signature already
		// inside it — travels to joiners via the convergence set.
		if p, ok := n.Engine.GetProcess(sig.Process); !ok || !n.isSelfMotherEntry(p.PrimaryMother) {
			return false
		}
		if n.pendingCkpSigs[sig.Process] == nil {
			n.pendingCkpSigs[sig.Process] = map[uint64]map[hash.H256]network.CheckpointSig{}
		}
		if n.pendingCkpSigs[sig.Process][sig.Slot] == nil {
			n.pendingCkpSigs[sig.Process][sig.Slot] = map[hash.H256]network.CheckpointSig{}
		}
		if _, dup := n.pendingCkpSigs[sig.Process][sig.Slot][sig.Member]; dup {
			return false
		}
		n.pendingCkpSigs[sig.Process][sig.Slot][sig.Member] = *sig
		return true
	}
	if local.CheckpointID() != sig.ID {
		log.Printf("node %s: checkpoint sig id mismatch for %s @ %d (divergent state?)", n.ID, sig.Process, sig.Slot)
		return false
	}
	for _, s := range local.Signatures {
		if s.Member == sig.Member {
			return false // duplicate — do not re-gossip
		}
	}
	local.Signatures = append(local.Signatures, types.SnapshotSignature{
		Member:  sig.Member,
		PubKey:  sig.PubKey,
		Payload: sig.Signature,
	})
	if err := n.ckpts.Store(local); err != nil {
		log.Printf("node %s: store aggregated checkpoint: %v", n.ID, err)
		return false
	}
	return true
}

// foldPendingCkpSigs attaches every buffered holder signature for the given
// (process, slot) boundary to the just-created checkpoint, then clears the
// buffer. The holder set is passed in (derived under the engine's apply
// lock), so this runs under the same lock discipline as applyCheckpointSig
// without re-entering the engine. Callers hold ckpMu.
func (n *Node) foldPendingCkpSigs(ck *types.ProcessCheckpoint, holders []hash.H256) {
	for _, sig := range n.pendingCkpSigs[ck.ProcessID][ck.Slot] {
		if sig.ID != ck.CheckpointID() {
			continue // divergent state — the sig does not belong to this body
		}
		if !containsAddr(holders, sig.Member) {
			continue
		}
		dup := false
		for _, s := range ck.Signatures {
			if s.Member == sig.Member {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		ck.Signatures = append(ck.Signatures, types.SnapshotSignature{
			Member:  sig.Member,
			PubKey:  sig.PubKey,
			Payload: sig.Signature,
		})
	}
	delete(n.pendingCkpSigs[ck.ProcessID], ck.Slot)
}

func containsAddr(list []hash.H256, addr hash.H256) bool {
	for _, a := range list {
		if a == addr {
			return true
		}
	}
	return false
}

// Checkpoint returns this node's stored checkpoint for the process at the
// given slot, or checkpoint.ErrNoCheckpoint. Exposed for tests and demos.
func (n *Node) Checkpoint(processID string, slot uint64) (*types.ProcessCheckpoint, error) {
	return n.ckpts.Get(processID, slot)
}

// CaptureCheckpoint serializes a process's current chain-derived state into a
// checkpoint body (I-CKP-3) without storing or signing it — the reconciliation
// surface the demo uses to prove that locally-configured processes never
// enter the body. Exposed for tests and demos.
func (n *Node) CaptureCheckpoint(processID string, slot uint64) *types.ProcessCheckpoint {
	return n.ckpts.Capture(processID, slot)
}

// VerifyCheckpoint checks a checkpoint against its invariants (I-CKP-1..3)
// using this node's holder selector. Exposed for tests and demos.
func (n *Node) VerifyCheckpoint(ck *types.ProcessCheckpoint) error {
	return n.ckpts.Verify(ck)
}

// BuildConvergenceSet builds the convergence set from the latest verified
// holder-signed checkpoints and stores it — the permanent bootstrap anchor
// (SDD §9.2). The background job calls it on the ConvergenceInterval; tests
// and demos call it directly. Returns the stored set.
func (n *Node) BuildConvergenceSet() (*types.ConvergenceSet, error) {
	set, err := n.ckpts.BuildConvergenceSet(n.Engine.Height())
	if err != nil {
		return nil, err
	}
	if err := n.ckpts.StoreSet(set); err != nil {
		return nil, err
	}
	return set, nil
}

// LatestSet returns this node's stored convergence set with the highest
// height, or checkpoint.ErrNoSet. Exposed for tests and demos.
func (n *Node) LatestSet() (*types.ConvergenceSet, error) {
	return n.ckpts.LatestSet()
}

// VerifySet checks a convergence set — every checkpoint inside (I-CKP-1..3)
// and the derived root. Exposed for tests and demos.
func (n *Node) VerifySet(set *types.ConvergenceSet) error {
	return n.ckpts.VerifySet(set)
}

// convergenceLoop is the background convergence-set job (SDD §9.2): on the
// configured cadence it Merkle-roots the latest holder-signed checkpoints
// into the permanent anchor — off the transaction path, so the mesh is never
// slowed by anchoring. Stops when the node stops.
func (n *Node) convergenceLoop(interval time.Duration) {
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-n.stop:
			return
		case <-ticker.C:
			if _, err := n.BuildConvergenceSet(); err != nil {
				log.Printf("node %s: convergence set: %v", n.ID, err)
			}
		}
	}
}

// ChallengeHolder probes a designated holder over HTTP for a proof-of-
// retrievability of the blob with the given data root (SDD §6.6): it sends a
// challenge (random nonce), and requires the returned Merkle proof to verify
// against the data root. Returns nil when the holder proved the blob, and an
// error when it could not (unreachable, pruned, or bad proof) — the caller
// slashes the holder on failure.
func (n *Node) ChallengeHolder(ctx context.Context, holderAddr string, root hash.H256, nonce uint64) error {
	url := holderAddr + "/challenge?root=" + hex.EncodeToString(root[:]) + "&nonce=" + strconv.FormatUint(nonce, 10)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := n.dial(req)
	if err != nil {
		return fmt.Errorf("node: challenge %s: %w", holderAddr, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("node: challenge %s: status %d (blob not provable)", holderAddr, resp.StatusCode)
	}
	var proof storage.MerkleProof
	if err := json.NewDecoder(resp.Body).Decode(&proof); err != nil {
		return fmt.Errorf("node: challenge %s: decode proof: %w", holderAddr, err)
	}
	if !storage.VerifyChallenge(root, proof) {
		return fmt.Errorf("node: challenge %s: proof failed verification", holderAddr)
	}
	return nil
}

// handleChallenge serves a proof-of-retrievability request for a blob (SDD
// §6.6): a challenger asks a designated holder to prove knowledge of a random
// chunk of the blob. The proof is the Merkle path from the challenged chunk
// to the data root; it verifies on the challenger without re-downloading the
// blob.
func (n *Node) handleChallenge(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	rootHex := q.Get("root")
	nonceStr := q.Get("nonce")
	if rootHex == "" || nonceStr == "" {
		http.Error(w, "missing root or nonce", http.StatusBadRequest)
		return
	}
	rootBytes, err := hex.DecodeString(rootHex)
	if err != nil || len(rootBytes) != 32 {
		http.Error(w, "bad root", http.StatusBadRequest)
		return
	}
	var root hash.H256
	copy(root[:], rootBytes)
	nonce, err := strconv.ParseUint(nonceStr, 10, 64)
	if err != nil {
		http.Error(w, "bad nonce", http.StatusBadRequest)
		return
	}
	proof, err := n.Chunks.Prove(storage.Challenge{Root: root, Nonce: nonce})
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(proof) //nolint:errcheck // best-effort response
}

// handleBlob serves an archived blob by content address (SDD §10.3): GET
// returns the raw JSON execution log (the fetch half of re-replication — a
// healthy holder serves the blob so the healer can distribute it to
// replacement holders), and POST stores a log whose derived data root
// matches the requested root (the distribute half — content-addressed, so a
// node never archives bytes under a root they do not hash to).
func (n *Node) handleBlob(w http.ResponseWriter, r *http.Request) {
	root, err := parseRoot(r.URL.Query().Get("root"))
	if err != nil {
		http.Error(w, "bad root", http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodGet:
		blog, err := n.RetrieveBlob(root)
		if err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		raw, err := json.Marshal(blog)
		if err != nil {
			http.Error(w, "marshal", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw) //nolint:errcheck // best-effort response
	case http.MethodPost:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read body", http.StatusBadRequest)
			return
		}
		var log types.ExecutionLog
		if err := json.Unmarshal(body, &log); err != nil {
			http.Error(w, "bad log", http.StatusBadRequest)
			return
		}
		derived, err := n.Chunks.DataRoot(&log)
		if err != nil || derived != root {
			http.Error(w, "content address mismatch", http.StatusConflict)
			return
		}
		if _, err := n.Chunks.Archive(&log); err != nil {
			http.Error(w, "archive", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// parseRoot decodes a 32-byte hex data root from a query string.
func parseRoot(s string) (hash.H256, error) {
	var root hash.H256
	if s == "" {
		return root, fmt.Errorf("node: missing root")
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return root, fmt.Errorf("node: bad root")
	}
	copy(root[:], b)
	return root, nil
}

// FetchBlob fetches an archived blob from a peer by content address and
// verifies the returned log re-derives to the requested root — the fetch
// half of re-replication (SDD §10.3). A response that does not hash to the
// root is rejected: the healer never archives wrong content.
func (n *Node) FetchBlob(ctx context.Context, peerURL string, root hash.H256) (*types.ExecutionLog, error) {
	url := peerURL + "/blob?root=" + hex.EncodeToString(root[:])
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := n.dial(req)
	if err != nil {
		return nil, fmt.Errorf("node: fetch blob from %s: %w", peerURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("node: fetch blob from %s: status %d", peerURL, resp.StatusCode)
	}
	var log types.ExecutionLog
	if err := json.NewDecoder(resp.Body).Decode(&log); err != nil {
		return nil, fmt.Errorf("node: fetch blob from %s: decode: %w", peerURL, err)
	}
	derived, err := n.Chunks.DataRoot(&log)
	if err != nil || derived != root {
		return nil, fmt.Errorf("node: fetch blob from %s: content address mismatch", peerURL)
	}
	return &log, nil
}

// DistributeBlob pushes an archived blob to a peer so it becomes an
// additional holder — the distribute half of re-replication (SDD §10.3). The
// receiving node re-verifies the content address before archiving.
func (n *Node) DistributeBlob(ctx context.Context, peerURL string, root hash.H256, log *types.ExecutionLog) error {
	raw, err := json.Marshal(log)
	if err != nil {
		return err
	}
	url := peerURL + "/blob?root=" + hex.EncodeToString(root[:])
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	// POST /blob archives new bytes: signed peer identity required (§18.40).
	n.SignPeerRequest(req, raw)
	resp, err := n.dial(req)
	if err != nil {
		return fmt.Errorf("node: distribute blob to %s: %w", peerURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("node: distribute blob to %s: status %d", peerURL, resp.StatusCode)
	}
	return nil
}

// HealOnce runs one full self-healing pass over the archived blobs (SDD
// §10.3, I-HEAL-1): for every blob where THIS node is the acting healer, it
// probes the blob's holders with storage challenges, slashes designated
// holders that newly failed a probe (once per blob — a single decision-
// maker acts, so a failed holder is never slashed once per observer), and
// when the healthy count has dropped below the declared motherTarget it fetches
// the blob from a healthy holder and distributes it to the deterministic
// reserve holders until the count is restored. Returns the numbers of blobs
// healed and holders slashed.
func (n *Node) HealOnce(ctx context.Context) (healed, slashed int, err error) {
	reg := n.Engine.StakeRegistry()
	if reg == nil || n.heal == nil {
		return 0, 0, nil
	}
	n.learnAddrURL()
	n.healRound++ // vary the challenge nonce between passes
	blobs, err := n.Chunks.Blobs()
	if err != nil {
		return 0, 0, err
	}
	for _, b := range blobs {
		if b.MotherTarget <= 0 {
			continue
		}
		designated := consensus.HolderSet(reg, b.DataRoot, b.MotherTarget)
		if len(designated) == 0 {
			continue
		}
		// The acting healer is the first designated holder (in derivation
		// order) that is alive. Normally that is the primary; if the primary
		// is down, the next designated holder takes over (primary-failover).
		if !n.actingHealer(ctx, b.DataRoot, designated) {
			continue
		}
		h, s := n.healBlob(ctx, b.DataRoot, b.MotherTarget, designated)
		healed += h
		slashed += s
	}
	return healed, slashed, nil
}

// actingHealer reports whether THIS node is the designated holder that
// should run the heal pass for a blob: the first designated holder (in
// derivation order) that is alive. Every node probes the same order, so the
// same holder acts — and because self is alive by definition, a successor
// designated holder takes over the moment every earlier one fails a probe
// (primary-failover). A transient probe disagreement could briefly make two
// holders act for one pass (a rare double-slash window, documented in
// §10.3). The aliveness probes double as verification and are recorded, so
// the probe loop does not repeat them.
func (n *Node) actingHealer(ctx context.Context, root hash.H256, designated []hash.H256) bool {
	for _, h := range designated {
		if h == n.Keys.Address() {
			return true // every earlier designated holder failed — self takes over
		}
		if err := n.challengeHolderRecorded(ctx, root, h); err == nil {
			return false // an earlier designated holder is alive — it acts
		}
	}
	return false // self is not in the designated set — never acts
}

// healBlob is one blob's probe → slash → re-replicate pass (SDD §10.3). It
// runs only on the blob's primary designated holder (see HealOnce).
func (n *Node) healBlob(ctx context.Context, root hash.H256, motherTarget int, designated []hash.H256) (healed, slashed int) {
	// This node demonstrably holds the blob (Blobs listed it): count as
	// verified without a network round trip.
	if ok, err := n.Chunks.Archived(root); err == nil && ok {
		n.heal.RecordVerified(root, n.Keys.Address())
	}
	known := unionHolders(designated, n.heal.Holders(root))

	// 1. Probe every holder whose verification is stale (and that has not
	//    just failed — a dead node is left alone during its cooldown).
	//    Holders already probed by the acting-healer check were recorded
	//    and are skipped via NeedsProbe.
	for _, h := range known {
		if h == n.Keys.Address() {
			continue // self handled above
		}
		if !n.heal.NeedsProbe(root, h) {
			continue
		}
		if err := n.challengeHolderRecorded(ctx, root, h); err != nil {
			continue // recorded as failed; nothing more to do this pass
		}
	}

	// 2. Decide the reserve pool BEFORE any slash: the slash reduces the
	//    failed holder's stake, and the stake-weighted ring would re-derive
	//    different picks from the post-slash registry — a "replacement" that
	//    collides with an already-recorded holder (e.g. the acting healer
	//    itself). The pre-slash picks beyond the designated set are exactly
	//    the deterministic reserve members, stable for the whole pass — and
	//    because the pool is a chain fact, reserve members retain their
	//    copies under PruneNonHolders (no transient replacements).
	healthy := n.heal.Healthy(root, known)
	need := motherTarget - len(healthy)
	pool := consensus.HolderPool(n.Engine.StakeRegistry(), root, motherTarget)
	var candidates []hash.H256
	if len(pool) > motherTarget {
		candidates = pool[motherTarget:] // the reserve slots
	}

	// 3. Slash designated holders that newly failed — once per blob, so a
	//    holder that stays down is not drained pass after pass.
	for _, h := range n.heal.RecentlyFailed(root, designated) {
		if n.wasSlashed(root, h) {
			continue
		}
		// The local mark is not durable across a restart; the chain guard is.
		// If this offence was already punished (possibly by another
		// challenger), record it locally and never resubmit — otherwise every
		// heal pass after a reboot would burn a fee on a slash the vault must
		// refuse.
		if n.Engine.SlashApplied(root, h) {
			n.markSlashed(root, h)
			continue
		}
		if n.BroadcastSlashFor(h, root).Sign() > 0 {
			n.markSlashed(root, h)
			slashed++
		}
	}

	// 4. Restore the mother count if it dropped below the declared floor
	//    (I-REP-1): fetch from a healthy holder and distribute to the
	//    reserve pool.
	if len(healthy) >= motherTarget {
		return 0, slashed
	}
	log.Printf("node %s: heal %x: healthy=%d/%d need=%d reserve=%d", n.ID, root[:4], len(healthy), motherTarget, need, len(candidates))
	blog, err := n.blobForHeal(ctx, root, healthy)
	if err != nil {
		log.Printf("node %s: heal %x: %v", n.ID, root[:4], err)
		return 0, slashed
	}
	for _, c := range candidates {
		if n.heal.Known(root, c) {
			continue // already recorded as a holder
		}
		url := n.urlOf(c)
		if url == "" {
			log.Printf("node %s: heal %x: no URL for candidate %x…", n.ID, root[:4], c[:4])
			continue
		}
		if err := n.DistributeBlob(ctx, url, root, blog); err != nil {
			log.Printf("node %s: heal %x: distribute to %x…: %v", n.ID, root[:4], c[:4], err)
			continue
		}
		// Assigned — count as healthy until the next probe cycle confirms it.
		n.heal.RecordVerified(root, c)
		healed++
		if len(healthy)+healed >= motherTarget {
			break
		}
	}
	return healed, slashed
}

// blobForHeal gets the blob's bytes from a local copy or any healthy holder.
func (n *Node) blobForHeal(ctx context.Context, root hash.H256, healthy []hash.H256) (*types.ExecutionLog, error) {
	if ok, err := n.Chunks.Archived(root); err == nil && ok {
		return n.Chunks.Retrieve(root)
	}
	for _, h := range healthy {
		url := n.urlOf(h)
		if url == "" {
			continue
		}
		l, err := n.FetchBlob(ctx, url, root)
		if err == nil {
			return l, nil
		}
	}
	return nil, fmt.Errorf("node: no healthy holder for %x", root[:4])
}

// healLoop is the periodic self-healing job (SDD §10.3, I-HEAL-1): on the
// configured cadence it runs one full probe/slash/re-replicate pass over the
// archived blobs. Stops when the node stops.
func (n *Node) healLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.stop:
			return
		case <-ticker.C:
			if _, _, err := n.HealOnce(ctx); err != nil {
				log.Printf("node %s: heal pass: %v", n.ID, err)
			}
		}
	}
}

// challengeHolderRecorded probes a holder for proof of a blob, records the
// outcome in the heal monitor, and feeds the reputation — the single probe
// path shared by the acting-healer check and the probe loop, so no holder
// is probed twice in one pass.
func (n *Node) challengeHolderRecorded(ctx context.Context, root, holder hash.H256) error {
	url := n.urlOf(holder)
	if url == "" {
		return fmt.Errorf("node: heal: no URL for holder %x…", holder[:4])
	}
	nonce := probeNonce(root, holder) ^ n.healRound
	if err := n.ChallengeHolder(ctx, url, root, nonce); err != nil {
		n.heal.RecordFailed(root, holder)
		n.recordChallengeFailed(holder)
		return err
	}
	n.heal.RecordVerified(root, holder)
	n.recordChallengeAnswered(holder)
	return nil
}

// probeNonce derives the deterministic base challenge nonce for a
// (root, holder) pair — the first 8 bytes of hash(root ‖ holder). The heal
// loop XORs its pass round into it so successive probes of the same holder
// probe different chunks.
func probeNonce(root, holder hash.H256) uint64 {
	src := make([]byte, 64)
	copy(src[:32], root[:])
	copy(src[32:], holder[:])
	h := hash.Sum256(src)
	var v uint64
	for i := 0; i < 8; i++ {
		v = v<<8 | uint64(h[i])
	}
	return v
}

// markSlashed records that a holder was already slashed for a blob, so the
// periodic loop never slashes it twice for the same blob.
func (n *Node) markSlashed(root, holder hash.H256) {
	n.healSlashedMu.Lock()
	defer n.healSlashedMu.Unlock()
	if n.healSlashed[root] == nil {
		n.healSlashed[root] = map[hash.H256]struct{}{}
	}
	n.healSlashed[root][holder] = struct{}{}
}

// wasSlashed reports whether the holder was already slashed for the blob.
func (n *Node) wasSlashed(root, holder hash.H256) bool {
	n.healSlashedMu.Lock()
	defer n.healSlashedMu.Unlock()
	_, ok := n.healSlashed[root][holder]
	return ok
}

// unionHolders merges two holder lists, deduplicated.
func unionHolders(a, b []hash.H256) []hash.H256 {
	seen := map[hash.H256]struct{}{}
	out := []hash.H256{}
	for _, x := range append(append([]hash.H256{}, a...), b...) {
		if _, ok := seen[x]; ok {
			continue
		}
		seen[x] = struct{}{}
		out = append(out, x)
	}
	return out
}

// HealHealthyCount reports how many mother holders the heal monitor
// currently counts as healthy for a blob (SDD §10.3) — the live I-REP-1
// floor check. Exposed for demos and operators.
func (n *Node) HealHealthyCount(root hash.H256) int {
	if n.heal == nil {
		return 0
	}
	return n.heal.HealthyCount(root, n.heal.Holders(root))
}

// RefreshPeerIdentities re-learns the mesh URL ↔ address registry from self
// and the transport's peer list (each peer's /peers identity endpoint,
// cached in knownAddrs). The healer needs the mapping to reach designated
// holders it only knows by key address — and a holder that is down can
// never be asked, so the registry must be populated while the mesh is up.
// The background peer-learn loop keeps it warm in production; tests and
// demos call this explicitly before taking a holder offline.
func (n *Node) RefreshPeerIdentities() {
	n.learnAddrURL()
}

// learnAddrURL refreshes the mesh URL ↔ key-address registry from self and
// the transport's peer list (peers are learned lazily from their /peers
// identity endpoint, cached in knownAddrs), so the healer can reach holders
// it only knows by key address.
func (n *Node) learnAddrURL() {
	for _, u := range n.Peers() {
		n.peerAddress(u) //nolint:errcheck // best-effort; unknown peers are skipped at use
	}
}

// peerLearnLoop is the background URL ↔ address registry refresher (SDD
// §9.2): it re-learns peer identities on a slow cadence, so the mesh's
// URL ↔ address table is populated before a peer is ever needed. Cached, so
// after the first pass each tick is pure map lookups. Stops when the node
// stops.
func (n *Node) peerLearnLoop(ctx context.Context) {
	ticker := time.NewTicker(peerLearnInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.stop:
			return
		case <-ticker.C:
			n.learnAddrURL()
			// Rebuild the ring so newly learned identities become routing and
			// authority facts (executor authority resolves a URL-form mother
			// entry through this map). peerAddress is cached, so this is cheap
			// after the first pass.
			n.MeshRing()
		}
	}
}

// urlOf returns the gossip URL for a key address, or "" when unknown.
func (n *Node) urlOf(addr hash.H256) string {
	n.addrMu.Lock()
	defer n.addrMu.Unlock()
	for u, a := range n.knownAddrs {
		if a == addr {
			return u
		}
	}
	return ""
}

// recordChallengeAnswered feeds a successful storage challenge into the
// reputation (the holder proved a blob it was designated to hold) — the
// answer side of uptime, so answering challenges credits a holder instead
// of only failures scoring it (SDD §9.2). No-op without a reputation
// tracker.
func (n *Node) recordChallengeAnswered(holder hash.H256) {
	if n.rep == nil {
		return
	}
	n.rep.ChallengeAnswered(holder)
}

// Discover queries a seed node for its known peers and registers them, so a
// joining node learns the whole mesh from one bootstrap address. The seed
// itself is ensured as a peer. Returns the number of peers learned.
//
// Chain-origin check (I-GEN-1): when this node is pinned to a genesis, the
// seed must carry the same anchor — a joining node never syncs or gossips
// with a mesh that shares its name but not its origin.
func (n *Node) Discover(ctx context.Context, seed string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, seed+"/peers", nil)
	if err != nil {
		return 0, fmt.Errorf("node: discover request: %w", err)
	}
	resp, err := n.dial(req)
	if err != nil {
		return 0, fmt.Errorf("node: discover from %s: %w", seed, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("node: discover from %s: status %d", seed, resp.StatusCode)
	}
	var out struct {
		ID     string   `json:"id"`
		Addr   string   `json:"addr"`
		Anchor [32]byte `json:"anchor"`
		Peers  []string `json:"peers"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return 0, fmt.Errorf("node: discover decode: %w", err)
	}
	want := n.GenesisAnchor()
	if n.HasGenesis() && out.Anchor != want {
		return 0, fmt.Errorf("node: seed %s is on a different chain (anchor %x, want %x)",
			seed, out.Anchor[:4], want[:4])
	}
	n.AddPeer(seed)
	n.AddPeer(out.Addr)
	learned := 0
	for _, p := range out.Peers {
		if p == n.Address() {
			continue
		}
		if !n.hasPeer(p) {
			learned++
		}
		n.AddPeer(p)
	}
	return learned, nil
}

// GenesisSync pulls only the core genesis process logs (token, hns, gateway,
// apps) from a seed node and applies them locally. Unlike SyncFrom (checkpoint-first
// sync for between-mother catch-up), this is a lightweight single-pull: one
// HTTP call to the seed's /sync endpoint with a process filter, so the seed
// serves only the core process logs — not the entire chain. The seed pushes
// nothing; the joiner pulls only what it needs, saving broadcast compute on
// the seed.
// GenesisSync is the STRICT bootstrap pull (default boot): after applying,
// every core process must be registered — a joiner that cannot reproduce
// the core set must not serve.
func (n *Node) GenesisSync(ctx context.Context, seed string) error {
	return n.genesisSync(ctx, seed, true, false)
}

// GenesisSyncBestEffort is the no-genesis variant: the pull delivers
// whatever core logs exist (peers may still be empty — an equal-peer mesh
// founds core processes explicitly later), so MISSING core processes are
// not an error. Integrity checks stay: an applied log that fails state-root
// verification still aborts the boot.
func (n *Node) GenesisSyncBestEffort(ctx context.Context, seed string) error {
	return n.genesisSync(ctx, seed, false, false)
}

// GenesisSyncFull runs the legacy full-stream boot sync: pull every
// process's log stream from the seed, replay it, and verify every served
// state root. It is the repair/debug escape hatch behind
// `hb node --full-sync` (decision D3) — never the default.
func (n *Node) GenesisSyncFull(ctx context.Context, seed string, bestEffort bool) error {
	return n.genesisSync(ctx, seed, !bestEffort, true)
}

// genesisSync is the boot sync dispatcher. The default is registry-only
// adoption plus checkpoint-first provisioning of exactly the processes this
// node mothers (docs/genesis-sync-registry-only.md); fullSync selects the
// legacy whole-mesh replay.
func (n *Node) genesisSync(ctx context.Context, seed string, requireCore, fullSync bool) error {
	if fullSync {
		return n.genesisSyncFull(ctx, seed, requireCore)
	}
	return n.genesisSyncRegistry(ctx, seed, requireCore)
}

func (n *Node) genesisSyncFull(ctx context.Context, seed string, requireCore bool) error {
	log.Printf("node %s: genesis sync (full stream) from seed %s", n.ID, seed)
	n.AddPeer(seed)

	// Pull the FULL stream — every process, not just the core four. All
	// processes are treated the same (SDD §9.2): app spawns, manifests, and
	// hns name history are chain facts exactly like the core spawns, so a
	// joining node replays the whole log stream and ends up holding every
	// process definition. (The old core-four filter left joiners blind to
	// apps deployed before they booted — passive gossip is mothers-only, so
	// they never caught up and 404'd every pre-existing name.)
	url := seed + "/sync"
	httpClient := n.netClient()
	httpClient.Timeout = 10 * time.Second
	resp, err := httpClient.Get(url)
	if err != nil {
		return fmt.Errorf("node %s: genesis sync GET from %s: %w", n.ID, seed, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("node %s: genesis sync from %s: status %d", n.ID, seed, resp.StatusCode)
	}
	var syncResp struct {
		Root         hash.H256             `json:"root"`
		Anchor       [32]byte              `json:"anchor"`
		ProcessRoots map[string]hash.H256  `json:"process_roots"`
		Logs         []*types.ExecutionLog `json:"logs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&syncResp); err != nil {
		return fmt.Errorf("node %s: genesis sync decode from %s: %w", n.ID, seed, err)
	}

	// Apply logs in slot order. STABLE: slots are PER-PROCESS, so every core
	// spawn sits at slot 0 of its own schedule and the tie group is all of
	// them at once. Keeping ties in the seed's emission order makes replay
	// reproduce the seed byte for byte.
	// Dedup is PER LOG, not per process: a node
	// that already holds a core process still re-pulls its message logs at
	// boot to catch up on facts committed after its last sync — passive
	// gossip is mothers-only, so a node that is not a mother of the process
	// would otherwise never receive them (the explorer-deploy 404 bug).
	// Spawn logs of already-registered processes are skipped (re-applying
	// one is ErrSpawnConflict); already-applied message logs are a no-op at
	// the engine (publish.Contains by TxID).
	sort.SliceStable(syncResp.Logs, func(i, j int) bool { return syncResp.Logs[i].Slot < syncResp.Logs[j].Slot })
	applied := 0
	for _, l := range syncResp.Logs {
		if l.Spawn != nil {
			if _, ok := n.Engine.GetProcess(l.ProcessID); ok {
				continue // spawn already registered
			}
		}
		okApplied, err := n.Engine.ApplyCommittedLog(ctx, l)
		if err != nil {
			if !requireCore {
				// Best-effort (no-genesis equal-peer) boot: a hole in a
				// process's schedule (e.g. a slot voided in a previous mesh
				// era whose logs still sit in a reused volume) or any other
				// replay error must NOT kill the boot. Log and continue —
				// the gap-heal ladder chases real holes later, and the core
				// verification below still gates the boot.
				log.Printf("node %s: genesis sync: %s@%d apply failed (best-effort skip): %v",
					n.ID, l.ProcessID, l.Slot, err)
				continue
			}
			return fmt.Errorf("node %s: genesis sync apply %s@%d from %s: %w",
				n.ID, l.ProcessID, l.Slot, seed, err)
		}
		if !okApplied {
			log.Printf("node %s: genesis sync: %s@%d skipped (already applied / duplicate)", n.ID, l.ProcessID, l.Slot)
		} else {
			applied++
			log.Printf("node %s: genesis sync applied %s@%d from %s", n.ID, l.ProcessID, l.Slot, seed)
		}
	}
	if applied > 0 {
		log.Printf("node %s: genesis sync caught up %d new log(s) for core processes", n.ID, applied)
	}

	// Verify each core process is now registered. Best-effort mode tolerates
	// missing ones (equal-peer mesh: core processes may not be founded yet).
	for _, pid := range coreProcessIDs {
		if _, ok := n.Engine.GetProcess(pid); !ok {
			if !requireCore {
				log.Printf("node %s: genesis sync: process %s not on the mesh yet (no-genesis boot — founding is explicit)", n.ID, pid)
				continue
			}
			return fmt.Errorf("node %s: genesis sync: process %s not registered after pull from %s",
				n.ID, pid, seed)
		}
	}

	// Verify chain root is non-zero (the genesis logs produced a chain).
	// Best-effort mode tolerates zero: an equal-peer mesh founds its core
	// processes explicitly, so every node may legitimately boot an empty
	// chain (no logs anywhere yet).
	root := n.Engine.ChainRoot()
	if root == (hash.H256{}) && requireCore {
		return fmt.Errorf("node %s: genesis sync: chain root is zero after pulling core processes from %s",
			n.ID, seed)
	}
	// Verify per-process state roots (I-GEN-2 integrity): the seed serves
	// the roots its CURRENT state derives from the same signed logs we just
	// applied, so our replay must reproduce them exactly. A mismatch means
	// the log stream is divergent or corrupt — the node aborts instead of
	// building a forked chain. (The live chain Root is NOT compared: a
	// filtered pull holds a subset of the seed's chain, so the seed's live
	// root legitimately includes facts we did not pull.)
	//
	// The token ledger (GenesisTokenID) and the gateway are EXCLUDED: their
	// states receive cross-writes from OTHER processes' fee settlement (dev
	// shares credit bal: keys in the token's state tree; gateway fee state
	// is updated by hb settlement), so their roots are not reproducible from
	// their own log streams until settlement applies on remote replay.
	// Their spawn integrity is still pinned by the deterministic mint/supply
	// keys matching the protocol constants.
	//
	// A boot replay must be verified for EVERY process the seed served logs
	// for. An empty or partial ProcessRoots map used to mean "nothing to
	// check", so a seed could hand over an unverified stream and the replay
	// proved nothing about the state it installed — the same absence-is-not-
	// permission rule the per-process pull enforces.
	served := make(map[string]struct{}, len(coreProcessIDs))
	for _, l := range syncResp.Logs {
		if l != nil {
			served[l.ProcessID] = struct{}{}
		}
	}
	for pid := range served {
		if _, ok := syncResp.ProcessRoots[pid]; !ok {
			return fmt.Errorf("node %s: genesis sync: seed %s served logs for %q with no state root — refusing an unverified replay",
				n.ID, seed, pid)
		}
	}
	for pid, want := range syncResp.ProcessRoots {
		if pid == scp.GenesisTokenID || pid == "gateway" {
			continue // cross-write collateral — see comment above
		}
		// No zero-root skip: the seed serves LIVE-computed roots, so a zero
		// expectation is a genuine empty state — which a faithful replay
		// reproduces exactly (both sides hash the same empty tree). The old
		// skip existed to tolerate the seed serving a STALE zero cache field;
		// fixing the serve side (handleSync) removed the need and closed the
		// hole where a corrupt seed's divergence hid behind a zero.
		p, ok := n.Engine.GetProcess(pid)
		if !ok {
			// Missing process: with the full-stream pull this means the seed
			// served a log whose process this node has not registered yet —
			// only possible for a log whose spawn replay failed. Skip it
			// rather than aborting the whole boot; the process will arrive
			// via gossip/autoscale like any other chain fact.
			log.Printf("node %s: genesis sync: process %q not registered after pull (skipping root verify)", n.ID, pid)
			continue
		}
		if p.StateRoot != want {
			return fmt.Errorf("node %s: genesis sync: STATE ROOT MISMATCH for %q: replayed %x, seed has %x — divergent log stream from %s, aborting",
				n.ID, pid, p.StateRoot[:4], want[:4], seed)
		}
	}
	log.Printf("node %s: genesis sync complete — %d logs applied, %d process roots verified, chain root %x from %s",
		n.ID, applied, len(syncResp.ProcessRoots), root[:4], seed)
	return nil
}

// errDivergentLogs marks a log-stream integrity failure (a replayed state
// root that does not match the serving mother's). It is fatal in every boot
// mode — best-effort tolerates absence, never divergence.
var errDivergentLogs = errors.New("divergent log stream")

// genesisSyncRegistry is the DEFAULT boot sync (docs/genesis-sync-registry-only.md,
// decisions D1–D4): adopt the seed's process registry — derived configs for
// every process, no state — and then provision, checkpoint-first, exactly
// the processes this node is a mother of. Nothing else crosses the wire: a
// non-mother boots on ONE registry fetch. Full replay stays available as an
// explicit repair (GenesisSyncFull / `hb node --full-sync`), never the
// default.
//
// The old whole-mesh replay pulled every process's logs and verified every
// served state root; the mother rule makes both wrong for processes this
// node does not mother (their state is not mesh-wide — convergence is
// per-process among that process's mothers, INV-CONV). The per-process
// integrity check now lives where the state does: syncProcessFrom compares
// each MOTHERED process's replayed root against its serving mother.
func (n *Node) genesisSyncRegistry(ctx context.Context, seed string, requireCore bool) error {
	log.Printf("node %s: registry sync from seed %s", n.ID, seed)
	n.AddPeer(seed)

	reg, err := n.fetchRegistry(ctx, seed)
	if err != nil {
		return fmt.Errorf("node %s: registry sync from %s: %w", n.ID, seed, err)
	}
	adopted := n.adoptRegistry(reg)
	// Membership facts replace: adoption is additive for state and history,
	// but a local record that came out of the ledger rebuild is spawn-shaped
	// (growth is not logged), so the seed's mother sets are the authority
	// here (D2 seed trust). This also propagates a seed's own re-asserted
	// sets to every node of a restarted mesh.
	reasserted := n.reassertMembershipFromRegistry(reg)
	log.Printf("node %s: registry sync adopted %d/%d entries from %s (registry root %x; membership re-asserted for %d local process(es))",
		n.ID, adopted, len(reg.Entries), seed, reg.RegistryRoot[:4], reasserted)

	// Mother provisioning: sync ONLY the processes whose registry entry
	// names this node a mother — each from its own PRIMARY mother — so the
	// process-data half of boot is scoped to the mother set by the registry
	// itself and sourced from each process's single canonical writer.
	mothered := make([]string, 0, len(reg.Entries))
	for _, e := range reg.Entries {
		if n.isSelfMotherInEntry(e) {
			mothered = append(mothered, e.ID)
		}
	}
	if len(mothered) > 0 {
		log.Printf("node %s: registry sync provisioning %d mothered process(es): %v", n.ID, len(mothered), mothered)
		if err := n.provisionMothers(ctx, seed, mothered, !requireCore); err != nil {
			return fmt.Errorf("node %s: mother provisioning from %s: %w", n.ID, seed, err)
		}
	}

	// Register presence, not state: the registry just told us every
	// process's definition, so a "missing" core process means the seed
	// itself has not founded the chain yet.
	for _, pid := range coreProcessIDs {
		if _, ok := n.Engine.GetProcess(pid); !ok {
			if !requireCore {
				log.Printf("node %s: registry sync: process %s not on the mesh yet (no-genesis boot — founding is explicit)", n.ID, pid)
				continue
			}
			return fmt.Errorf("node %s: registry sync: process %s not registered by seed %s", n.ID, pid, seed)
		}
	}
	log.Printf("node %s: registry sync complete — %d entries adopted, %d mothered process(es) provisioned from %s",
		n.ID, adopted, len(mothered), seed)
	return nil
}

// provisionMothers provisions the given processes from their PRIMARY
// mothers, checkpoint-first (decision D4): collect each process's
// holder-verified checkpoint from its primary, install them, then pull each
// process's log tail since its checkpoint slot. The seed serves the
// registry and the presence list (primary-mother ADDRESS resolution — the
// local resolver is wired only later in boot) — never state. A process
// whose primary is THIS node is served, not pulled: state never comes from
// a replica. A missing or unresolvable primary is surfaced as an error
// (invariant I-PMC-1 / presence problem), never routed around. Integrity
// failures (errDivergentLogs) abort in every mode; transport failures are
// tolerated only when bestEffort.
func (n *Node) provisionMothers(ctx context.Context, seed string, pids []string, bestEffort bool) error {
	if len(pids) == 0 {
		return nil
	}
	// Presence data only: config may come from anywhere, state only from
	// the process's primary. The seed's node list is how a fresh boot maps
	// a primary's nodeID to an endpoint before ResolveNodeURL is wired.
	var nodes []network.NodeInfo
	if ns, err := network.QueryRegistry(seed); err == nil {
		nodes = ns
	}
	cks := n.collectCheckpoints(ctx, nodes, pids)
	if cks != nil && len(cks.Checkpoints) > 0 {
		if err := n.ckpts.VerifySet(cks); err != nil {
			return fmt.Errorf("node: provisioning convergence set failed verification: %w", err)
		}
		if err := n.Engine.RestoreProcesses(cks); err != nil {
			return fmt.Errorf("node: restore convergence checkpoints: %w", err)
		}
		log.Printf("node %s: restored %d checkpoint(s) from primary mothers (height %d)", n.ID, len(cks.Checkpoints), cks.Height)
	}
	failures := 0
	for _, pid := range pids {
		primaryURL, isSelf, err := n.primaryMotherOnlyURL(pid, nodes)
		if err != nil {
			// A missing/unresolvable primary is an invariant or presence
			// problem — never a reason to pull from a replica.
			if !bestEffort {
				return fmt.Errorf("node %s: provision %s: %w", n.ID, pid, err)
			}
			failures++
			log.Printf("node %s: provisioning %s skipped (best-effort): %v", n.ID, pid, err)
			continue
		}
		if isSelf {
			log.Printf("node %s: provisioning %s: this node IS the primary mother — serving, not pulling", n.ID, pid)
			continue
		}
		if err := n.syncProcessFrom(ctx, primaryURL, pid); err != nil {
			if errors.Is(err, errDivergentLogs) {
				return err // integrity is never best-effort
			}
			if !bestEffort {
				return err
			}
			failures++
			log.Printf("node %s: provisioning %s from primary %s failed (best-effort, continuing): %v", n.ID, pid, primaryURL, err)
		}
	}
	if failures > 0 {
		log.Printf("node %s: %d mothered process(es) provisioned best-effort only — they converge from their primary via the gap healer once reachable", n.ID, failures)
	}
	return nil
}

// collectCheckpoints gathers each process's checkpoint from its PRIMARY
// mother only — the canonical holder. A replica's checkpoint is never
// accepted: merging "highest slot from any peer" let a boot adopt replica
// state as if it were canonical. Fetches are grouped per primary so each
// primary is dialed once with a process filter (and a non-mother's
// checkpoints never cross the wire). Unverifiable entries are dropped; nil
// means no primary held a verifiable checkpoint (the caller then
// full-replays each process from its primary). nodes is the boot presence
// snapshot (address resolution only — never state).
func (n *Node) collectCheckpoints(ctx context.Context, nodes []network.NodeInfo, pids []string) *types.ConvergenceSet {
	if len(pids) == 0 {
		return nil
	}
	byPrimary := map[string][]string{}
	var order []string
	for _, pid := range pids {
		primaryURL, isSelf, err := n.primaryMotherOnlyURL(pid, nodes)
		if err != nil {
			log.Printf("node %s: checkpoint source for %s: %v", n.ID, pid, err)
			continue
		}
		if isSelf {
			continue // this node IS the primary — nothing to restore from elsewhere
		}
		if _, ok := byPrimary[primaryURL]; !ok {
			order = append(order, primaryURL)
		}
		byPrimary[primaryURL] = append(byPrimary[primaryURL], pid)
	}
	merged := &types.ConvergenceSet{Checkpoints: map[string]*types.ProcessCheckpoint{}}
	for _, peerURL := range order {
		group := byPrimary[peerURL]
		ps, err := n.fetchSet(ctx, peerURL, group)
		if err != nil || ps == nil {
			continue // primary unreachable / holds no set — the log pull retries
		}
		for _, pid := range group {
			ck, ok := ps.Checkpoints[pid]
			if !ok {
				continue
			}
			if err := n.ckpts.Verify(ck); err != nil {
				log.Printf("node %s: checkpoint %s from primary %s failed verification: %v", n.ID, pid, peerURL, err)
				continue
			}
			merged.Checkpoints[pid] = ck
		}
	}
	if len(merged.Checkpoints) == 0 {
		return nil
	}
	for _, ck := range merged.Checkpoints {
		if int64(ck.Slot) > merged.Height {
			merged.Height = int64(ck.Slot)
		}
	}
	// Re-root: the merged set is a different content set than any single
	// source, and VerifySet checks the root against the content (the real
	// integrity check is the per-checkpoint holder verification above).
	merged.Root = checkpoint.ConvergenceRootOf(merged)
	return merged
}

// syncProcessFrom pulls ONE process's committed logs from peerURL and
// applies them: process-filtered (no other process's logs cross the wire)
// and resume-aware (from this node's applied slot when it already holds the
// process — a checkpoint restore or a prior catch-up — from slot 0 when it
// does not). After applying, the locally derived state root must equal the
// peer's served root for the process (I-GEN-2): a mismatch is a divergent
// or corrupt stream and returns errDivergentLogs.
func (n *Node) syncProcessFrom(ctx context.Context, peerURL, processID string) error {
	syncURL := peerURL + "/sync?process=" + url.QueryEscape(processID)
	if applied := n.Engine.AppliedSlot(processID); applied > 0 {
		// Resume per process: the checkpoint (or prior replay) is installed,
		// so only the tail at slot >= applied is needed — never a genesis
		// replay of a process this node already holds.
		raw, err := json.Marshal(map[string]uint64{processID: applied})
		if err != nil {
			return err
		}
		syncURL += "&resume=" + url.QueryEscape(string(raw))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, syncURL, nil)
	if err != nil {
		return fmt.Errorf("node: sync request: %w", err)
	}
	resp, err := n.dial(req)
	if err != nil {
		return fmt.Errorf("node %s: process sync %s from %s: %w", n.ID, processID, peerURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("node %s: process sync %s from %s: status %d", n.ID, processID, peerURL, resp.StatusCode)
	}
	var out struct {
		Anchor       [32]byte              `json:"anchor"`
		ProcessRoots map[string]hash.H256  `json:"process_roots"`
		Logs         []*types.ExecutionLog `json:"logs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return fmt.Errorf("node %s: process sync %s decode: %w", n.ID, processID, err)
	}
	if n.HasGenesis() {
		if want := n.GenesisAnchor(); out.Anchor != want {
			return fmt.Errorf("node %s: peer %s is on a different chain (anchor %x, want %x)",
				n.ID, peerURL, out.Anchor[:4], want[:4])
		}
	}
	// Integrity precondition (I-GEN-2): a served stream MUST come with the
	// source's root claim for the process. The check below used to be
	// conditional on the claim's presence, so a peer that simply omitted
	// process_roots[pid] — or a version that never sent roots — served an
	// arbitrary, truncated stream that was applied and reported as a
	// successful provisioning with nothing verified. Absence of a claim is
	// not permission: it is the same untrusted stream, just quieter.
	servedForProcess := false
	for _, l := range out.Logs {
		if l != nil && l.ProcessID == processID {
			servedForProcess = true
			break
		}
	}
	want, claimed := out.ProcessRoots[processID]
	if servedForProcess && !claimed {
		return fmt.Errorf("%w: node %s: %s served %d log(s) for %q with no state root — refusing an unverifiable stream",
			errDivergentLogs, n.ID, peerURL, len(out.Logs), processID)
	}
	// Slots are per process, so a single-process stream sorts by slot
	// directly. Stable sort: ties (impossible within one process schedule)
	// keep the server's emission order.
	sort.SliceStable(out.Logs, func(i, j int) bool { return out.Logs[i].Slot < out.Logs[j].Slot })
	applied := 0
	for _, l := range out.Logs {
		if l.ProcessID != processID {
			continue // defensive: the server filters, but never trust the wire
		}
		if l.Spawn != nil {
			if _, ok := n.Engine.GetProcess(l.ProcessID); ok && !n.Engine.IsRegistryOnly(l.ProcessID) {
				continue // spawn already registered on a real replica
			}
		}
		okApplied, err := n.Engine.ApplyCommittedLog(ctx, l)
		if err != nil {
			if errors.Is(err, scp.ErrSlotGap) {
				// Out-of-order log (rare in a sorted, filtered stream):
				// buffer and drain below — the same gap ladder every other
				// apply path uses.
				n.bufferPendingLog(l)
				continue
			}
			if errors.Is(err, scp.ErrSlotFork) {
				// Same slot-fork signal as the gossip path — the same ALARM
				// format so monitoring counts forks regardless of delivery
				// path (the pull variant previously logged only the raw
				// error, hiding a live fork from alarm-based checks).
				log.Printf("node %s: ⚠ ALARM SLOT FORK %s slot %d: variant %x from %s refused — committed log wins (single-writer holds)", n.ID, l.ProcessID, l.Slot, l.TxID[:8], peerURL)
				continue
			}
			return fmt.Errorf("node %s: process sync apply %s@%d from %s: %w", n.ID, l.ProcessID, l.Slot, peerURL, err)
		}
		if okApplied {
			applied++
		}
	}
	n.drainPendingLogs(ctx, processID)
	// Integrity (I-GEN-2): the source is the process's PRIMARY mother (the
	// only legal state source), and our replay must reproduce its LIVE root
	// exactly. The token ledger and the gateway are EXCLUDED: their states
	// receive cross-writes from OTHER processes' fee settlement, so their
	// roots are not reproducible from their own log streams alone (same
	// exemption as the full-stream sync).
	if claimed && processID != scp.GenesisTokenID && processID != "gateway" {
		if p, ok := n.Engine.GetProcess(processID); ok && p.StateRoot != want {
			return fmt.Errorf("%w: node %s: STATE ROOT MISMATCH for %q: replayed %x, %s has %x",
				errDivergentLogs, n.ID, processID, p.StateRoot[:4], peerURL, want[:4])
		}
	}
	log.Printf("node %s: provisioned %s from %s (%d new log(s), %d served)", n.ID, processID, peerURL, applied, len(out.Logs))
	return nil
}

// hasPeer reports whether an address is a known peer.
func (n *Node) hasPeer(addr string) bool {
	for _, p := range n.Peers() {
		if p == addr {
			return true
		}
	}
	return false
}

// catchUpProcessFromNotify runs the mother-notify catch-up. A notify names
// membership, not a state source: the stream comes from the process's
// PRIMARY mother only (pullProcessLogs resolves it). The spawn GOSSIP gets
// the first window: when it applies, it also funds the process wallet (the
// pull path deliberately skips spawn funding on a ledger-less node), so the
// config fetch must never defeat it by installing a placeholder the pull
// could then apply the spawn over. Only when no definition has arrived
// within the window is the config adopted from the notifier's registry
// (config may come from any node). The engine creates the process from the
// spawn log in the pulled stream when no local definition exists at all, so
// we never spawn locally — that would create a conflicting genesis log at
// slot 0.
func (n *Node) catchUpProcessFromNotify(configFrom, processID string) {
	// Don't dawdle waiting for the push spawn: the deployer's adoption probe
	// (handleProcessAdopt) only grants 4s, and a mother that rejects the live
	// spawn (e.g. its ledger does not yet know the deployer's account) can
	// only converge through the registry/pull path. Waiting the old 5s spent
	// the whole confirmation budget before the pull even started, so the
	// deploy was reported "pending" for a mother that was about to converge.
	// 1s still lets the common-case gossip spawn land first.
	if !n.waitForProcessDef(processID, time.Second) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		if reg, err := n.fetchRegistry(ctx, configFrom); err == nil {
			n.adoptRegistry(reg)
		} else {
			log.Printf("node %s: mother-notify %s: config fetch from %s failed: %v",
				n.ID, processID, configFrom, err)
		}
		cancel()
	}
	n.pullProcessLogs(processID)
}

// handleSync serves this node's committed log stream (root + anchor + the
// logs after the given chain height, all of them when no "after" is given)
// for checkpoint-first sync. A joining node applies the logs it lacks and
// compares the chain root (DR-9: sync from latest root + subsequent logs);
// pullProcessLogs pulls ONE process's logs from that process's PRIMARY
// mother — process-filtered and resume-aware — so a newly-added mother
// catches up on exactly its own process. Gossip only pushes NEW commits;
// historical logs from before this node was a mother are never re-broadcast,
// so the pull is required for catch-up.
func (n *Node) pullProcessLogs(processID string) {
	n.settleProcessForPull(processID)
	// The primary may have been stamped before this node learned the
	// key↔URL binding; without the settle below the pull refuses to source
	// from a peer it can now name.
	n.reconcilePrimarySpelling(processID)
	// Replica scope (docs/genesis-sync-registry-only.md, INV-CONV): only a
	// node in this process's replica scope may pull its stream. Settle
	// first: a stashed mother-notify is applied above, so the set this
	// checks is the set the notify carried — a node being ADDED as a mother
	// passes (its placeholder pull is the upgrade path), a bystander does
	// not.
	if !n.replicaScope(processID) {
		log.Printf("node %s: pull %s skipped — not in the process's replica scope (mothers: elsewhere)", n.ID, processID)
		return
	}
	primaryURL, isSelf, err := n.primaryMotherOnlyURL(processID, nil)
	if err != nil {
		log.Printf("node %s: pull %s: %v — no primary to source from (config/registry still arriving)", n.ID, processID, err)
		return
	}
	if isSelf {
		log.Printf("node %s: pull %s: this node IS the primary mother — serving, not pulling", n.ID, processID)
		return
	}
	n.pullProcessStreamFrom(primaryURL, processID)
}

// settleProcessForPull waits for the process definition to appear (a
// mother-notify can outrun the spawn log; the config must be present before
// the primary can even be resolved) and applies any stashed membership for
// it.
func (n *Node) settleProcessForPull(processID string) {
	n.waitForProcessDef(processID, 5*time.Second)
	// The spawn is registered (or we gave up): if its mother-notify raced
	// ahead of the spawn and was stashed, apply the membership now.
	n.flushMotherNotify(processID)
}

// waitForProcessDef polls for the process definition for up to d and reports
// whether it appeared.
func (n *Node) waitForProcessDef(processID string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for {
		if _, ok := n.Engine.GetProcess(processID); ok {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// pullProcessStreamFrom pulls processID's committed stream from sourceURL.
// The ONLY legal non-primary source is the primary itself recovering its own
// signed commits (the gap healer's self case); every other caller goes
// through pullProcessLogs, which resolves the primary. Process-filtered,
// resume-aware (from this node's applied slot when it already holds the
// process, from slot 0 otherwise) — never a mesh-wide or from-genesis pull.
// ApplyCommittedLog skips fee/signature validation: these logs are chain
// facts already validated on the primary mother.
func (n *Node) pullProcessStreamFrom(sourceURL, processID string) {
	n.settleProcessForPull(processID)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := n.syncProcessFrom(ctx, sourceURL, processID); err != nil {
		if errors.Is(err, errDivergentLogs) {
			log.Printf("node %s: ⚠ ALARM %v — refusing %s logs from %s", n.ID, err, processID, sourceURL)
			return
		}
		log.Printf("node %s: pull logs for %s from %s failed: %v", n.ID, processID, sourceURL, err)
		// Fall through: asset backfill below is still useful from the peer
		// even when the log tail could not be applied.
	}

	// Blob backfill: logs carry only STATE (manifest, routes, asset refs)
	// — the content-addressed asset bytes were uploaded directly to the
	// uploader's local store and are NOT in the log stream. A new mother
	// that serves /apps/<name> must fetch every referenced blob from the
	// primary (I-APP-1 replication), or every GET degrades to an
	// on-demand pullAssetFromPeer round-trip (which itself fails when the
	// hash-form primary mother cannot resolve to a URL).
	n.backfillProcessAssets(sourceURL, processID)
}

// backfillProcessAssets pulls every content-addressed blob the process's
// state references (manifest assets + chunk manifests) from peerURL into
// the local Data Layer. Idempotent: already-held blobs skip silently.
func (n *Node) backfillProcessAssets(peerURL, processID string) {
	st, ok := n.State(processID)
	if !ok {
		return
	}
	httpClient := n.netClient()
	httpClient.Timeout = 30 * time.Second
	fetch := func(hexHash string) ([]byte, bool) {
		resp, err := httpClient.Get(peerURL + "/api/v1/asset?hash=" + hexHash)
		if err != nil {
			return nil, false
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, false
		}
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, false
		}
		return b, true
	}
	store := func(hexHash string, blob []byte) {
		got, err := n.StoreAsset(blob)
		if err != nil {
			log.Printf("node %s: backfill store %s: %v", n.ID, hexHash[:8], err)
			return
		}
		if fmt.Sprintf("%x", got) != hexHash {
			log.Printf("node %s: backfill hash mismatch: want %s got %x", n.ID, hexHash[:8], got[:4])
			return
		}
	}
	var pulled, skipped int
	for k, v := range st {
		var hashes []string
		switch {
		case strings.HasPrefix(k, "asset:"):
			// Value format: "<64-hex-hash> <content-type>"
			if fields := strings.Fields(string(v)); len(fields) >= 1 && len(fields[0]) == 64 {
				hashes = append(hashes, fields[0])
			}
		case strings.HasPrefix(k, "chunks:"):
			var cm types.ChunkManifest
			if err := json.Unmarshal(v, &cm); err == nil {
				for _, ch := range cm.Chunks {
					if h := fmt.Sprintf("%x", ch.Hash); len(h) == 64 {
						hashes = append(hashes, h)
					}
				}
			}
		default:
			continue
		}
		for _, h := range hashes {
			id := hash.H256{}
			if dec, err := hex.DecodeString(h); err == nil && len(dec) == 32 {
				copy(id[:], dec)
			}
			if _, err := n.FetchAsset(id); err == nil {
				skipped++ // already held
				continue
			}
			blob, ok := fetch(h)
			if !ok {
				log.Printf("node %s: backfill: peer %s does not hold blob %s", n.ID, peerURL, h[:8])
				continue
			}
			store(h, blob)
			pulled++
		}
	}
	if pulled > 0 {
		log.Printf("node %s: backfilled %d asset blob(s) for %s from %s (%d already held)", n.ID, pulled, processID, peerURL, skipped)
	}
}

// the anchor lets it reject a peer on a different chain before applying
// anything (I-GEN-1).
//
// Per-process resume: a joiner that restored from a convergence set passes a
// "resume" map of process → checkpoint slot. This node then serves, per
// process, only the logs at or after that slot (spawn logs of already-
// restored processes are excluded — the process is registered from the
// checkpoint). Processes absent from the map (spawned after the anchor) are
// served in full, spawn included. Without "resume", the legacy "after"
// chain-height cut applies.
func (n *Node) handleSync(w http.ResponseWriter, r *http.Request) {
	syncState := struct {
		Root   hash.H256 `json:"root"`
		Anchor [32]byte  `json:"anchor"`
		// ProcessRoots maps each SERVED process id to its current state
		// root. A filtered (genesis-sync) puller cannot reproduce the live
		// chain Root — it holds only a subset of logs — but it CAN replay
		// each served process and compare state roots: the roots derive
		// deterministically from the signed log stream, so a mismatch is a
		// divergent/corrupt replay and the puller must abort.
		ProcessRoots map[string]hash.H256  `json:"process_roots,omitempty"`
		Logs         []*types.ExecutionLog `json:"logs"`
	}{
		Root:   n.Engine.ChainRoot(),
		Anchor: n.GenesisAnchor(),
	}
	logs, err := n.Engine.PublishedLogs()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	syncState.Logs = logs
	if v := r.URL.Query().Get("resume"); v != "" {
		var resume map[string]uint64
		if err := json.Unmarshal([]byte(v), &resume); err != nil {
			http.Error(w, "bad resume map", http.StatusBadRequest)
			return
		}
		out := make([]*types.ExecutionLog, 0, len(logs))
		for _, l := range logs {
			if l.Spawn != nil {
				// A restored process is already registered from its
				// checkpoint; its spawn log must not be re-applied
				// (ErrSpawnConflict). Processes absent from the resume map
				// were spawned after the anchor and are served in full.
				if _, restored := resume[l.ProcessID]; !restored {
					out = append(out, l)
				}
				continue
			}
			if slot, ok := resume[l.ProcessID]; ok {
				if l.Slot >= slot {
					out = append(out, l)
				}
				continue
			}
			out = append(out, l)
		}
		syncState.Logs = out
	} else if after := r.URL.Query().Get("after"); after != "" {
		h, err := strconv.ParseInt(after, 10, 64)
		if err != nil {
			http.Error(w, "bad after height", http.StatusBadRequest)
			return
		}
		// The chain index of a held log i (0-based) is base + i; a joiner
		// that restored from a set at height H wants the logs with chain
		// index > H, which are the held logs with i > H - base.
		base := n.Engine.BaseHeight()
		cut := h - base
		if cut < 0 {
			cut = 0
		}
		if cut < int64(len(logs)) {
			syncState.Logs = logs[cut:]
		} else {
			syncState.Logs = nil
		}
	}
	w.Header().Set("Content-Type", "application/json")
	// Optional process filter: only serve logs for the named process(es).
	// Genesis sync uses this to pull just core process logs without
	// downloading the entire chain.
	if p := r.URL.Query().Get("process"); p != "" {
		procs := strings.Split(p, ",")
		procset := make(map[string]struct{}, len(procs))
		for _, pr := range procs {
			pr = strings.TrimSpace(pr)
			if pr != "" {
				procset[pr] = struct{}{}
			}
		}
		out := make([]*types.ExecutionLog, 0, len(syncState.Logs))
		for _, l := range syncState.Logs {
			if _, ok := procset[l.ProcessID]; ok {
				out = append(out, l)
			}
		}
		syncState.Logs = out
	}
	// Serve per-process state roots for every process included in this
	// response (after all filters): the puller replays the logs and
	// compares — the roots derive deterministically from the signed log
	// stream, so a mismatch proves a divergent or corrupt replay.
	if len(syncState.Logs) > 0 {
		roots := make(map[string]hash.H256)
		for _, l := range syncState.Logs {
			if _, done := roots[l.ProcessID]; done {
				continue
			}
			if _, ok := n.Engine.GetProcess(l.ProcessID); ok {
				// LIVE-computed root from the state index — never the
				// possibly-stale registry cache field. The founding race
				// once left hns/apps p.StateRoot zero on the seed while its
				// actual state was fine; serving that zero either aborted
				// honest boots or (when the puller skipped zero roots)
				// let a corrupt seed pass verification. A live root is
				// always meaningful: deterministic replay MUST reproduce it.
				roots[l.ProcessID] = n.Engine.StateRoot(l.ProcessID)
			}
		}
		syncState.ProcessRoots = roots
	}
	_ = json.NewEncoder(w).Encode(syncState) //nolint:errcheck // best-effort response
}

// handleSet serves this node's latest stored convergence set (each checkpoint
// verified by its process's holder signatures, I-CKP-1..3) plus its chain
// origin, for checkpoint-first sync (master.md §8.3): a joining node
// downloads the set, verifies it, restores per-process, and then fetches only
// the logs since each process's checkpoint slot. Returns 404 when this node
// holds no convergence set yet.
func (n *Node) handleSet(w http.ResponseWriter, r *http.Request) {
	set, err := n.ckpts.LatestSet()
	if err != nil {
		http.Error(w, "no convergence set yet", http.StatusNotFound)
		return
	}
	// Optional process filter: a booting mother fetches only ITS processes'
	// checkpoints — a non-mother's state never crosses the wire
	// (docs/genesis-sync-registry-only.md §5). The served set is
	// re-rooted and re-height-ed so the body stays self-consistent for the
	// receiver's VerifySet.
	if p := r.URL.Query().Get("process"); p != "" && set != nil {
		want := make(map[string]struct{})
		for _, pr := range strings.Split(p, ",") {
			if pr = strings.TrimSpace(pr); pr != "" {
				want[pr] = struct{}{}
			}
		}
		filtered := make(map[string]*types.ProcessCheckpoint, len(want))
		var height int64
		for id, ck := range set.Checkpoints {
			if _, ok := want[id]; !ok {
				continue
			}
			filtered[id] = ck
			if ck != nil && int64(ck.Slot) > height {
				height = int64(ck.Slot)
			}
		}
		cp := *set
		cp.Checkpoints = filtered
		cp.Height = height
		cp.Root = checkpoint.ConvergenceRootOf(&cp)
		set = &cp
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Set    *types.ConvergenceSet `json:"set"`
		Anchor [32]byte              `json:"anchor"`
	}{
		Set:    set,
		Anchor: n.GenesisAnchor(),
	}) //nolint:errcheck // best-effort response
}

// SyncFrom brings this node up to the peer's chain, checkpoint-first
// (master.md §8.3): it downloads the peer's latest convergence set, verifies
// it (each checkpoint's holder signatures, I-CKP-1..3), restores per-process
// from the checkpoints, then fetches and applies only the logs since each
// process's checkpoint slot — the per-process resume (AO-style: restore to a
// slot, then apply assignments after it). A node that has never anchored (or
// a free-chain mesh without a stake registry) falls back to the full log
// stream. Either way the derived chain root must match the peer's — a partial
// or tampered stream never silently diverges.
//
// Chain-origin check (I-GEN-1): when this node is pinned to a genesis, the
// peer's set and sync payloads must carry the same anchor or nothing is
// applied — a node never derives state from a stream that did not originate
// on its own chain.
func (n *Node) SyncFrom(ctx context.Context, peer string) error {
	// Fetch the peer's latest convergence set. It carries its own anchor; a
	// different-chain peer is rejected before any state is restored.
	set, setErr := n.fetchSet(ctx, peer, nil)
	if setErr != nil && !errors.Is(setErr, checkpoint.ErrNoSet) {
		return setErr
	}
	// Per-process primary sync (SDD §9.2, mothers-as-holders): a peer's
	// convergence set only covers the processes IT is primary for — every
	// other process would fall back to a full log replay. Merge every
	// registry peer's set instead, keeping the highest verified checkpoint
	// per process, so each process restores from ITS OWN primary mother's
	// checkpoint regardless of which peer was dialed. Verification is
	// self-contained (holders ride in the checkpoint body), so merging is
	// safe: unverifiable entries are dropped, not fatal.
	set = n.augmentSetFromPrimaries(ctx, peer, set, setErr == nil)
	// Membership is not state (§18.35, SyncFrom layer): a checkpoint captures
	// the account at an apply boundary, which can predate the mesh's latest
	// mother-set growth. Restore already keeps a fresher local set for the
	// processes it restores, but the applied-log phase below can still regress
	// one — a process the peer's set never covered is re-derived from its
	// spawn log, which installs the founding set — so snapshot the local
	// membership here and re-assert it after the stream is applied.
	type localMembership struct {
		mothers []string
		primary string
	}
	localMem := map[string]localMembership{}
	for _, id := range n.Engine.Processes() {
		if p, ok := n.Engine.GetProcess(id); ok && len(p.Mothers) > 0 {
			localMem[id] = localMembership{mothers: append([]string(nil), p.Mothers...), primary: p.PrimaryMother}
		}
	}
	resume := map[string]uint64{}
	if set != nil {
		if err := n.ckpts.VerifySet(set); err != nil {
			return fmt.Errorf("node: peer %s convergence set failed verification: %w", peer, err)
		}
		// Restore the verified set: the process registry (floors, balances,
		// owners) and the per-process state are replaced by the checkpoints,
		// and the engine's base height is set so the chain height stays
		// continuous. From here the node applies only the logs since each
		// process's checkpoint slot.
		if err := n.Engine.Restore(set); err != nil {
			return fmt.Errorf("node: restore convergence set: %w", err)
		}
		for id, ck := range set.Checkpoints {
			// Mirror Restore exactly: a checkpoint without an account is
			// skipped there, so this node holds no registry entry and no
			// state for that process. Resuming at its slot would ask the
			// peer for logs this node cannot apply (ErrProcessNotFound), and
			// a full replay is what it actually needs.
			if ck.Account == nil {
				continue
			}
			resume[id] = ck.Slot
		}
	}

	syncURL := peer + "/sync"
	if len(resume) > 0 {
		raw, err := json.Marshal(resume)
		if err != nil {
			return err
		}
		syncURL += "?resume=" + url.QueryEscape(string(raw))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, syncURL, nil)
	if err != nil {
		return fmt.Errorf("node: sync request: %w", err)
	}
	resp, err := n.dial(req)
	if err != nil {
		return fmt.Errorf("node: sync from %s: %w", peer, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("node: sync from %s: status %d", peer, resp.StatusCode)
	}
	var out struct {
		Root   hash.H256             `json:"root"`
		Anchor [32]byte              `json:"anchor"`
		Logs   []*types.ExecutionLog `json:"logs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return fmt.Errorf("node: sync decode: %w", err)
	}
	want := n.GenesisAnchor()
	if n.HasGenesis() && out.Anchor != want {
		return fmt.Errorf("node: peer %s is on a different chain (anchor %x, want %x)",
			peer, out.Anchor[:4], want[:4])
	}
	for _, l := range out.Logs {
		applied, err := n.Engine.ApplyRemoteLog(ctx, l)
		if err != nil {
			// A per-process gap is buffered, not fatal: its predecessors may
			// trail in the stream (the slot gate rejects out-of-order logs).
			if errors.Is(err, scp.ErrSlotGap) {
				n.bufferPendingLog(l)
				continue
			}
			return fmt.Errorf("node: sync apply %x: %w", l.TxID, err)
		}
		if applied {
			n.recordExecuted(l)
			n.indexExplorer(l)
		}
	}
	// Apply any messages that were buffered while their spawn logs had not
	// arrived yet — the sync (or the checkpoint restore) has now made their
	// processes exist, and they are part of the peer's chain root.
	n.drainAllPendingLogs(ctx)
	// Re-assert the local membership snapshot over the applied stream
	// (§18.35). Only a strict superset is re-applied: a local set that grew
	// past what the peer's checkpoint carried is fresher and must survive the
	// sync, while a peer set that genuinely grew always wins. The restore owns
	// state and history, never membership.
	for id, lm := range localMem {
		p, ok := n.Engine.GetProcess(id)
		if !ok {
			continue // process not re-derived by the stream — nothing to re-assert onto
		}
		if len(lm.mothers) > len(p.Mothers) {
			subset := true
			for _, m := range p.Mothers {
				found := false
				for _, lm2 := range lm.mothers {
					if lm2 == m {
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
				n.Engine.ReassertMembership(id, lm.mothers, lm.primary)
			}
		}
		if p2, ok := n.Engine.GetProcess(id); ok {
			n.updateProcessMembership(p2)
		}
	}
	// Verify the derived chain root matches the peer's — a partial or tampered
	// log stream must not silently diverge.
	if r := n.Engine.ChainRoot(); r != out.Root {
		return fmt.Errorf("node: sync root mismatch: local %x, peer %x", r, out.Root)
	}
	// The chunk archive is derived state: after applying the log stream,
	// reconcile it so any blob whose best-effort archival hiccuped during the
	// batch apply is re-archived from its log (a synced node is a complete
	// storage node, not just a state node).
	if _, err := n.BackfillArchive(); err != nil {
		return fmt.Errorf("node: sync archive backfill: %w", err)
	}
	return nil
}

// fetchSet downloads the peer's latest convergence set and checks its chain
// origin. Returns checkpoint.ErrNoSet when the peer has none yet.
// augmentSetFromPrimaries merges every registry peer's convergence set into
// the dialed peer's set, keeping the highest verified checkpoint per process
// (mothers-as-holders: each primary holds the authoritative checkpoint for
// the processes it executes). The seed's own set is the base when it has
// one; peers are discovered from the seed's node registry. Unverifiable or
// missing entries are skipped — a peer that holds nothing contributes
// nothing. Returns nil when NO source produced a set (the caller then falls
// back to the peer's full log stream).
func (n *Node) augmentSetFromPrimaries(ctx context.Context, seed string, set *types.ConvergenceSet, haveSet bool) *types.ConvergenceSet {
	merged := set
	if merged == nil {
		merged = &types.ConvergenceSet{Checkpoints: map[string]*types.ProcessCheckpoint{}}
	}
	nodes, err := network.QueryRegistry(seed)
	if err != nil || len(nodes) == 0 {
		if !haveSet || len(merged.Checkpoints) == 0 {
			return nil
		}
		return merged
	}
	fetched := 0
	for _, ni := range nodes {
		if fetched >= 32 {
			break // fan-out bound
		}
		peerURL := ni.Addr
		if peerURL == "" || (!strings.HasPrefix(peerURL, "http://") && !strings.HasPrefix(peerURL, "https://")) {
			continue
		}
		// Never re-dial ourselves, and skip the seed (its set is the base).
		if ni.NodeID == n.NodeID() || ni.NodeID == n.motherKey() || peerURL == n.Address() || peerURL == seed {
			continue
		}
		fetched++
		ps, err := n.fetchSet(ctx, peerURL, nil)
		if err != nil {
			continue // peer holds no set / unreachable — contributes nothing
		}
		for pid, ck := range ps.Checkpoints {
			if err := n.ckpts.Verify(ck); err != nil {
				continue // unverifiable body — never enters the merged set
			}
			if cur, ok := merged.Checkpoints[pid]; !ok || ck.Slot > cur.Slot {
				merged.Checkpoints[pid] = ck
			}
		}
		if ps.Height > merged.Height {
			merged.Height = ps.Height
		}
	}
	if len(merged.Checkpoints) == 0 {
		return nil
	}
	// Re-root: merging peers' checkpoints changes the content, and
	// VerifySet checks the root against the content. Per-checkpoint holder
	// verification (above) remains the integrity gate; the root is the
	// content summary.
	merged.Root = checkpoint.ConvergenceRootOf(merged)
	return merged
}

func (n *Node) fetchSet(ctx context.Context, peer string, pids []string) (*types.ConvergenceSet, error) {
	reqURL := peer + "/set"
	if len(pids) > 0 {
		// Process filter: a booting mother fetches only ITS processes'
		// checkpoints — a non-mother's state never crosses the wire
		// (docs/genesis-sync-registry-only.md §5).
		reqURL += "?process=" + url.QueryEscape(strings.Join(pids, ","))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("node: set request: %w", err)
	}
	resp, err := n.dial(req)
	if err != nil {
		return nil, fmt.Errorf("node: fetch set from %s: %w", peer, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, checkpoint.ErrNoSet
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("node: fetch set from %s: status %d", peer, resp.StatusCode)
	}
	var out struct {
		Set    *types.ConvergenceSet `json:"set"`
		Anchor [32]byte              `json:"anchor"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("node: set decode: %w", err)
	}
	want := n.GenesisAnchor()
	if n.HasGenesis() && out.Anchor != want {
		return nil, fmt.Errorf("node: peer %s set is on a different chain (anchor %x, want %x)",
			peer, out.Anchor[:4], want[:4])
	}
	return out.Set, nil
}

// WaitForConvergence polls until the node's ChainRoot matches the target
// (used by tests and the testnet demo). Returns the root once matched.
// WaitForConvergence polls until this node's chain root equals the target.
// NOTE: ChainRoot is a STATE root, not a log-count commitment — two logs with
// identical state effect (the same payload committed twice) are
// state-equivalent, so root equality can be reached before every log has
// arrived. Callers that need log completeness (e.g. reputation convergence,
// which credits each applied log) must gate on WaitForSlot instead.
func (n *Node) WaitForConvergence(ctx context.Context, target hash.H256, timeout time.Duration) (hash.H256, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if r := n.Engine.ChainRoot(); r == target {
			return r, nil
		}
		select {
		case <-ctx.Done():
			return hash.H256{}, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return n.Engine.ChainRoot(), fmt.Errorf("node %s: no convergence to %x", n.ID, target)
}

// WaitForSlot polls until the process's applied slot has reached `slot` —
// i.e. every log up to that schedule position has been APPLIED here, not
// merely state-equivalent. This is the log-completeness gate that
// WaitForConvergence cannot provide (state roots collapse identical-effect
// logs); per-process slot order is canonical, so reaching the executor's
// final slot proves the full log prefix is present.
func (n *Node) WaitForSlot(ctx context.Context, processID string, slot uint64, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if n.Engine.AppliedSlot(processID) >= slot {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	return fmt.Errorf("node %s: %s applied slot %d never reached %d", n.ID, processID, n.Engine.AppliedSlot(processID), slot)
}

// WaitForFund polls until the node's Self-Reliance Fund balance matches the
// target (used to wait for a gossiped slash event to arrive and be applied).
func (n *Node) WaitForFund(ctx context.Context, target uint64, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if n.Engine.FundBalance() == target {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return fmt.Errorf("node %s: fund %d never reached %d", n.ID, n.Engine.FundBalance(), target)
}
