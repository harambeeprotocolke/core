// Package types defines the core Harambee data model: chunks, execution logs,
// processes, messages, and the storage-term lifecycle. These are the units that
// flow through the SCP pipeline (Execute → Log → Verify → Commit).
package types

import (
	crypto_rand "crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"sort"
	"strings"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
)

// Auto-scaling defaults (SDD §22).
// Benchmarked: 512 mothers = 99.5ms convergence (just under 100ms target).
const (
	// DefaultMinMothers is the minimum mother count for any process.
	//
	// 1, deliberately. A process needs exactly ONE mother to live — the
	// node that founded it — and every mother beyond that is a cost paid
	// for durability nobody may be using. Holding every process at 3 made
	// two things impossible:
	//
	//   * A NODE could not leave. The load-independent floor refilled any
	//     shortfall within one autoscale tick, so "pause" was not a state a
	//     node could occupy: it paused, and a replacement was added before
	//     it had stopped serving. That is why an operator whose disk was
	//     filling had no option between "keep serving and hope" and "withdraw
	//     and lose the early-withdrawal penalty".
	//
	//   * A PROCESS could not be cheap. An app nobody uses held three
	//     mothers for ever.
	//
	// Durability beyond a process's declared minimum is DEMAND-DRIVEN: the
	// autoscaler adds mothers when a process's mempool is deep and drops
	// them when it is quiet (see autoScaleTick). A process that is used
	// gets as many mothers as use justifies, up to DefaultMaxMothers; a
	// process that is not used keeps its declared minimum, which for an
	// app is one. Admission past the founder is gated on the stake vault,
	// so the extra capacity is always a BONDED node's.
	//
	// The trade, stated plainly: an unused process is a single point of
	// failure until demand proves otherwise. That is the cost of making
	// pause possible, and it is the right one to pay.
	DefaultMinMothers uint8 = 1
	// DefaultCoreMinMothers is the declared minimum mother count for the
	// PROTOCOL'S OWN core processes: hb, hns, gateway, apps, stakevault.
	//
	// MinMothers is the number a process WANTS: the autoscaler grows a set
	// up to it whenever bonded, live nodes are available — no demand needed
	// — and never shrinks below it (see autoScaleTick). Mempool demand
	// pushes replication ABOVE it, up to MaxMothers.
	//
	// DefaultMinMothers = 1 is right for an app: a process nobody uses is a
	// single point of failure until use proves otherwise, and charging it
	// three mothers for durability nobody asked for is what made pause
	// impossible in the first place. But the chain's own log stream is not
	// an app. A core process carries the ledger, the name registry and the
	// bonding truth for every node on the mesh; leaving that on one node's
	// uptime between bursts is exactly the fragility staking exists to
	// price out. So core grows to three as soon as the mesh can supply two
	// more bonded nodes, and holds there when the queue drains.
	//
	// This is a DEPLOY-TIME VALUE, stamped by foundCoreProcess and carried
	// in the spawn log like every other process field — not a rule hidden
	// in the scaler that overrides what a deployer declared. A node treats
	// a core process exactly as its chain fact says it should, and every
	// node derives the same floor from the same bytes.
	//
	// It does not retrofit: a mesh founded before this constant existed
	// keeps DefaultMinMothers until it is re-founded.
	DefaultCoreMinMothers uint8 = 3
	// DefaultMaxMothers is the maximum mother count supported by the protocol.
	// 512 = 99.5ms convergence (benchmarked). Any process can scale up to this.
	DefaultMaxMothers uint16 = 512
	// DefaultCheckpointInterval is the per-process checkpoint cadence in
	// slots used when a node configures none (SDD §9.2). Checkpoint capture
	// is a SAFETY DEFAULT, not an opt-in, and it runs AFTER EVERY BATCH: a
	// cadence of 1 checkpoints a process at every applied slot, so the
	// latest checkpoint always reflects the just-committed state and a
	// crash (or fresh join) replays nothing. Operators of heavy write loads
	// may raise the cadence to trade replay depth for capture cost.
	DefaultCheckpointInterval uint64 = 1
)

// MotherHolders derives a process's designated checkpoint signer set: its
// OWN mother list — the nodes that execute and converge on the process's
// state (SDD §9.2, mothers-as-holders). NOT the global stake pool: the
// nodes that hold a process's state are the ones that sign its checkpoints.
// Mother entries in other identity forms (URLs, gossip node IDs) cannot
// name a signer address and are skipped; canonical mother sets are
// owner-address form. Falls back to the primary mother when the list is
// empty, so a process with no explicit set is still checkpointed and
// verifiable by its stamped primary.
func MotherHolders(p *Process) []hash.H256 {
	holders := mothersToHashes(p.Mothers)
	if len(holders) == 0 && p.PrimaryMother != "" {
		holders = mothersToHashes([]string{p.PrimaryMother})
	}
	return holders
}

func mothersToHashes(mothers []string) []hash.H256 {
	out := make([]hash.H256, 0, len(mothers))
	seen := make(map[hash.H256]struct{}, len(mothers))
	for _, m := range mothers {
		b, err := hex.DecodeString(strings.TrimPrefix(m, "0x"))
		if err != nil || len(b) != len(hash.H256{}) {
			continue // URL or gossip-node-ID form — not a signer address
		}
		var h hash.H256
		copy(h[:], b)
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	return out
}

// StorageTerm is the declared data-lifecycle tier of a log (§7.2 of master.md).
type StorageTerm uint8

const (
	// TermEphemeral: 7–30 days.
	TermEphemeral StorageTerm = iota
	// TermStandard: 1–2 years.
	TermStandard
	// TermExtended: 5–10 years.
	TermExtended
	// TermLongTerm: 25–100 years.
	TermLongTerm
	// TermPermanent: forever.
	TermPermanent
)

// String returns the canonical tier name.
func (t StorageTerm) String() string {
	switch t {
	case TermEphemeral:
		return "EPHEMERAL"
	case TermStandard:
		return "STANDARD"
	case TermExtended:
		return "EXTENDED"
	case TermLongTerm:
		return "LONG_TERM"
	case TermPermanent:
		return "PERMANENT"
	}
	return "INVALID"
}

// FeeMultiplier returns the storage multiplier used by the banded fee formula.
func (t StorageTerm) FeeMultiplier() float64 {
	switch t {
	case TermEphemeral:
		return 0.1
	case TermStandard:
		return 0.5
	case TermExtended:
		return 1.0
	case TermLongTerm:
		return 2.0
	case TermPermanent:
		return 5.0
	}
	return 0
}

// Valid reports whether the term is one of the known tiers.
func (t StorageTerm) Valid() bool {
	return t >= TermEphemeral && t <= TermPermanent
}

// Priority is the transaction priority band (SDD §7.3). It prices a message
// through the banded fee formula (priority × storage × children × ussd) and
// is bound into the message id and log body, so it cannot be re-declared
// after signing.
type Priority uint8

const (
	// PriorityLow: telemetry, casual, AI logs (fee × 0.5).
	PriorityLow Priority = iota
	// PriorityNormal: tokens, dApps, games (fee × 1.0).
	PriorityNormal
	// PriorityHigh: DeFi, DAO proposals (fee × 2.0).
	PriorityHigh
	// PriorityCritical: land registry, regulated finance, voting (fee × 5.0).
	PriorityCritical
)

// String returns the canonical band name.
func (p Priority) String() string {
	switch p {
	case PriorityLow:
		return "LOW"
	case PriorityNormal:
		return "NORMAL"
	case PriorityHigh:
		return "HIGH"
	case PriorityCritical:
		return "CRITICAL"
	}
	return "INVALID"
}

// FeeMultiplier returns the priority multiplier used by the banded fee
// formula (SDD §11.2).
func (p Priority) FeeMultiplier() float64 {
	switch p {
	case PriorityLow:
		return 0.5
	case PriorityNormal:
		return 1.0
	case PriorityHigh:
		return 2.0
	case PriorityCritical:
		return 5.0
	}
	return 0
}

// Valid reports whether p is a known priority band.
func (p Priority) Valid() bool {
	return p >= PriorityLow && p <= PriorityCritical
}

// FeePolicy defines who pays for transaction execution on a process (SDD §11.3).
// The policy is declared at spawn (part of the signed body) and can be changed
// by the owner via a signed "setfeepolicy" message.
type FeePolicy uint8

const (
	// FeePolicyOwnerPays: the process's gas tank covers execution fees.
	// This is the current reverse-gas model. The process owner tops up
	// the balance; senders pay nothing.
	FeePolicyOwnerPays FeePolicy = iota
	// FeePolicySenderPays: the message sender pays the fee directly from
	// their wallet. The process has no gas tank (or it is irrelevant).
	// The SCP engine debits the sender's address at commit.
	FeePolicySenderPays
	// FeePolicySplit: the process pays a configurable percentage and the
	// sender pays the rest. The split ratio is stored in Process.FeeSplit.
	FeePolicySplit
)

// String returns the canonical name.
func (f FeePolicy) String() string {
	switch f {
	case FeePolicyOwnerPays:
		return "OWNER"
	case FeePolicySenderPays:
		return "SENDER"
	case FeePolicySplit:
		return "SPLIT"
	}
	return "INVALID"
}

// Valid reports whether f is a known policy.
func (f FeePolicy) Valid() bool {
	return f >= FeePolicyOwnerPays && f <= FeePolicySplit
}

// IdentityProof is the identity artifact a message carries when the sender
// uses an Identity wallet (SDD §9.1): an IDP-issued credential bound to the
// holder's address. The wallet package builds and verifies it; DApps decide
// whether to require one (Process.RequireIdentity).
type IdentityProof struct {
	// Holder is the wallet address the credential was issued to. Admission
	// requires it to equal the message's From address.
	Holder hash.H256 `json:"holder"`
	// Credential is the JSON-serialized IDP credential (attested claims +
	// the IDP's ECDSA (secp256k1) signature).
	Credential []byte `json:"credential"`
}

// BodyBytes serializes the proof for inclusion in the signed message body, so
// swapping a proof after signing breaks the signature.
func (p *IdentityProof) BodyBytes() []byte {
	b := make([]byte, 0, len(p.Credential)+40)
	b = append(b, p.Holder[:]...)
	b = append(b, 0)
	b = append(b, p.Credential...)
	return b
}

// LogStatus tracks where a log is in the Submit → Publish lifecycle.
type LogStatus uint8

const (
	// StatusSubmitted: the log is in the Submit ledger, awaiting verification.
	StatusSubmitted LogStatus = iota
	// StatusAttested: the log gathered its required child attestations.
	StatusAttested
	// StatusPublished: the log was promoted to the Publish ledger and its
	// state_diff applied. This is the finality boundary.
	StatusPublished
)

// String returns the canonical status name.
func (s LogStatus) String() string {
	switch s {
	case StatusSubmitted:
		return "SUBMITTED"
	case StatusAttested:
		return "ATTESTED"
	case StatusPublished:
		return "PUBLISHED"
	}
	return "UNKNOWN"
}

// Chunk is a 256 KB slice of a data blob (last chunk may be smaller), with its
// Merkle data path tying it to the data root. Mirrors the irys UnpackedChunk
// concept, ported to Go.
type Chunk struct {
	// DataRoot is the Merkle root of the whole blob this chunk belongs to.
	DataRoot hash.H256
	// DataSize is the total size of the blob in bytes.
	DataSize uint64
	// DataPath is the raw Merkle proof bytes connecting chunk hash to DataRoot.
	DataPath []byte
	// Bytes is the raw chunk content, CHUNK_SIZE unless it is the last chunk.
	Bytes []byte
	// TxOffset is the 0-based chunk index within the blob.
	TxOffset uint32
}

// ExecutionLog is the immutable record of one process execution — the unit of
// consensus and the unit of storage in Harambee (§5.2 of master.md).
type ExecutionLog struct {
	// TxID is the BLAKE3 hash of the log body (inputs, keys, outputs, diff).
	TxID hash.H256
	// ProcessID identifies the process that executed.
	ProcessID string
	// MsgID ties the log to the message that triggered it, so nodes can
	// dedupe replayed submissions against the verified log stream (the
	// mempool's cross-node duplicate filter).
	MsgID hash.H256
	// Inputs is the message data the process received.
	Inputs []byte
	// ReadKeys are the state keys read during execution.
	ReadKeys []string
	// WriteKeys are the state keys written during execution.
	WriteKeys []string
	// DeclaredKeys is the write footprint the sender declared when the
	// message was built (Message.DeclaredKeys, or the VM's own static
	// derivation when the message carried none). It is part of the signed
	// body: the mother schedules on it, and every node rejects a log whose
	// declared footprint does not match the keys actually written (SDD §9.2
	// key-aware scheduling — a lying declaration is caught at commit and at
	// remote apply).
	DeclaredKeys []string
	// ConflictHash is BLAKE3 of the sorted union of ReadKeys and WriteKeys.
	ConflictHash hash.H256
	// Outputs is the computation result.
	Outputs []byte
	// StateDiff is the exact state changes to apply (JSON-encoded map).
	StateDiff []byte
	// Failed marks a log whose execution failed with a NON-RETRYABLE (dev)
	// error — unknown action, malformed data, invalid transfer. The failure
	// is a chain fact: the log still commits, its banded fee is still
	// settled (BURNED — no payment split is credited, SDD §11 deflation),
	// and the sender is notified with the recorded Error (SDD §11 dev
	// errors go back to the developer). Empty diff — no state changes.
	Failed bool
	// Error carries the terminal execution error for a Failed log.
	Error string
	// Children is the declared verification dial, 0–10.
	Children uint8
	// StorageTerm is the declared data-lifecycle tier.
	StorageTerm StorageTerm
	// MotherTarget is the declared number of stored copies.
	MotherTarget uint8
	// Slot is the process's canonical per-process sequence number, assigned
	// by the process's mother (the single writer of its ordering, AO-SU
	// style). It is part of the signed body: a node cannot re-order a log
	// after signing. Per-process slots replace the global arrival-order
	// height as the ordering fact — two nodes applying the same process's
	// slots in order can never diverge, no matter how gossip interleaves
	// (SDD §9.2 per-process model). Spawn logs carry no slot (registration
	// precedes all messages); the first message of a process is slot 0.
	Slot uint64
	// Priority is the priority band the log was priced under.
	Priority Priority
	// USSD marks a USSD-originated interaction (fee × 1.5, SDD §11.2).
	USSD bool
	// Fee is the banded fee debited from the process balance at commit
	// (reverse gas, SDD §11.3). Verifiers recompute it from the signed
	// Priority/StorageTerm/Children/USSD and reject a mismatch, so an
	// executor cannot under-price its own log.
	Fee uint64
	// ChildIDs are the addresses of the child verifiers that attested this
	// log (SDD §7.2). They are part of the signed body, so the 70/30 child
	// payment split derived from them cannot be re-targeted after signing.
	ChildIDs []hash.H256
	// Messages is the set of outgoing inter-process messages this execution
	// emitted (SDD §17 — the caller's Result.Messages). It is part of the
	// signed body, so the emitted set is a chain fact: a child that
	// re-executes the caller re-derives the same set (I-IPC-6 tree replay),
	// and the node dispatches each async message to its target after
	// commit.
	Messages []OutgoingMessage
	// FromProcess, when non-empty, marks this log as an inter-process
	// message (SDD §17): the sender is the named process, attested by its
	// parent log (ParentTxID) instead of a user signature. It is part of
	// the signed body — the authenticated sender a callee's `caller` op
	// reads (I-IPC-8) and what a child re-executing the log must see to
	// reproduce the same outputs (I-IPC-6 tree replay).
	FromProcess string
	// ParentTxID links an inter-process log to the caller's committed log
	// that emitted it (SDD §17.7). Part of the signed body, so the
	// provenance chain is a chain fact. Zero for user messages.
	ParentTxID hash.H256
	// Spawn, when non-nil, marks this log as a process-registration event
	// (a chain-derived spawn, SDD §9.2): the payload is the full process
	// registry entry — owner, module format, floors, and balance. A node
	// applies a spawn log by registering the process, so the registry
	// converges mesh-wide from the committed log stream instead of local
	// configuration. The initial state travels in StateDiff. Fee stays 0
	// (registration is free in this model) and no payment split is settled.
	Spawn *Process
	// Owner is the process owner's address, recorded so the 10% dev revenue
	// share is paid to the same developer on every node (payments are derived
	// from the signed log, never from a node's local process config).
	Owner hash.H256
	// Sender is the message sender's wallet address (set from the signed
	// message's From field). Used for FeePolicySenderPays and FeePolicySplit:
	// the SCP engine debits the sender's wallet instead of (or in addition to)
	// the process balance. Part of the signed body: a node cannot swap the
	// sender after signing.
	Sender hash.H256
	// ExecutorID is the mother node's address (secp256k1-derived).
	ExecutorID hash.H256
	// ExecutorPubKey carries the executor's raw secp256k1 public key so any
	// node can verify this log without a key registry ("verifiable forever").
	// It is part of the signed body, so swapping it breaks the signature.
	ExecutorPubKey []byte
	// Signature is the executor's ECDSA (secp256k1) signature over the log body.
	Signature []byte
	// Timestamp is the execution time in Unix seconds.
	Timestamp int64
	// Status tracks lifecycle position.
	Status LogStatus
}

// BodyBytes serializes the log content that is hashed into TxID and signed.
// Signature and TxID themselves are excluded (they cannot sign themselves).
func (l *ExecutionLog) BodyBytes() []byte {
	b := make([]byte, 0, 256)
	b = append(b, []byte(l.ProcessID)...)
	b = append(b, 0)
	b = append(b, l.MsgID[:]...)
	b = append(b, 0)
	b = append(b, l.Inputs...)
	b = append(b, 0)
	for _, k := range l.ReadKeys {
		b = append(b, []byte(k)...)
		b = append(b, 0)
	}
	b = append(b, 0)
	for _, k := range l.WriteKeys {
		b = append(b, []byte(k)...)
		b = append(b, 0)
	}
	b = append(b, 0)
	// The declared write footprint is part of the signed body: an executor
	// cannot change the keys it declared to the mother's scheduler after
	// signing (SDD §9.2 key-aware scheduling).
	dk := append([]string(nil), l.DeclaredKeys...)
	sort.Strings(dk)
	for _, k := range dk {
		b = append(b, []byte(k)...)
		b = append(b, 0)
	}
	b = append(b, 0)
	// ConflictHash is part of the signed body so the declared read/write
	// footprint is tamper-evident: a process cannot alter its declared keys
	// without breaking the signature (SDD §7.5).
	b = append(b, l.ConflictHash[:]...)
	b = append(b, 0)
	b = append(b, l.Outputs...)
	b = append(b, 0)
	b = append(b, l.StateDiff...)
	b = append(b, 0)
	// The failure outcome is part of the signed body: a Failed log's error
	// is a chain fact — a node cannot flip a failure into a success after
	// signing (SDD §11 dev-error recording).
	if l.Failed {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	b = append(b, []byte(l.Error)...)
	b = append(b, 0)
	b = append(b, byte(l.Children), byte(l.StorageTerm), byte(l.MotherTarget))
	// The per-process slot is part of the signed body: an executor cannot
	// re-order its own log after signing (per-process ordering, SDD §9.2).
	b = append(b, byte(l.Slot>>56), byte(l.Slot>>48), byte(l.Slot>>40), byte(l.Slot>>32))
	b = append(b, byte(l.Slot>>24), byte(l.Slot>>16), byte(l.Slot>>8), byte(l.Slot))
	// Priority, USSD and Fee are part of the signed body: an executor cannot
	// re-price its own log after signing (the Phase 6 exact-match gate).
	b = append(b, byte(l.Priority))
	if l.USSD {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	b = append(b, byte(l.Fee>>56), byte(l.Fee>>48), byte(l.Fee>>40), byte(l.Fee>>32))
	b = append(b, byte(l.Fee>>24), byte(l.Fee>>16), byte(l.Fee>>8), byte(l.Fee))
	// Child verifier addresses are part of the signed body: the 70/30 child
	// payment split derived from them cannot be re-targeted after signing.
	for _, c := range l.ChildIDs {
		b = append(b, c[:]...)
		b = append(b, 0)
	}
	// The spawn payload is part of the signed body: a node cannot re-target
	// the process owner, floors, or balance after the log is signed. The
	// process's StateRoot at sign time is the pre-registration zero (the
	// engine recomputes it on registration, identically on every node).
	if l.Spawn != nil {
		b = append(b, 1)
		b = append(b, []byte(l.Spawn.ID)...)
		b = append(b, 0)
		b = append(b, l.Spawn.Owner[:]...)
		b = append(b, []byte(l.Spawn.ModuleFormat)...)
		b = append(b, 0)
		// ModuleID is part of the signed spawn body: the artifact bytes a
		// process runs must be a chain fact. Without this a relay could
		// repoint Spawn.ModuleID at different — still gate-valid — bytes
		// after the log was signed, and two mothers would execute
		// different code under a signature that still verifies. Zero for
		// built-in runtimes (native formats sign 32 zero bytes) (I-PKG-2).
		b = append(b, l.Spawn.ModuleID[:]...)
		b = append(b, l.Spawn.StateRoot[:]...)
		b = append(b, byte(l.Spawn.Children), byte(l.Spawn.StorageTerm), byte(l.Spawn.MotherTarget))
		b = append(b, l.Spawn.Wallet[:]...)
		if l.Spawn.RequireIdentity {
			b = append(b, 1)
		} else {
			b = append(b, 0)
		}
		// FeePolicy and ExpiresAt are part of the signed spawn body: the
		// fee model and lifetime are chain facts, immutable after signing.
		b = append(b, byte(l.Spawn.FeePolicy))
		var exp [8]byte
		binary.BigEndian.PutUint64(exp[:], uint64(l.Spawn.ExpiresAt))
		b = append(b, exp[:]...)
	} else {
		b = append(b, 0)
	}
	// Inter-process provenance is part of the signed body (SDD §17.7): the
	// authenticated sender (FromProcess) and the parent log (ParentTxID)
	// that attested it. A node cannot swap a callee's authenticated sender
	// after the log is signed (I-IPC-8), and a child re-executing the log
	// sees the same caller the execution saw — so `caller`-dependent
	// outputs reproduce identically on every node (I-IPC-6 tree replay).
	if l.FromProcess != "" {
		b = append(b, 1)
		b = append(b, []byte(l.FromProcess)...)
		b = append(b, 0)
		b = append(b, l.ParentTxID[:]...)
	} else {
		b = append(b, 0)
	}
	b = append(b, l.Owner[:]...)
	b = append(b, l.Sender[:]...)
	b = append(b, l.ExecutorID[:]...)
	b = append(b, l.ExecutorPubKey...)
	b = append(b, 0)
	// The emitted inter-process messages are part of the signed body (SDD
	// §17.7): the set of messages an execution emitted is a chain fact — a
	// child that re-executes the caller re-derives the same set (I-IPC-6
	// tree replay), and the dispatcher routes exactly what the log signed.
	// Each message serializes Target, Action, Data, Tags, and the Sync
	// flag in deterministic (emission) order.
	for _, om := range l.Messages {
		b = append(b, []byte(om.Target)...)
		b = append(b, 0)
		b = append(b, []byte(om.Action)...)
		b = append(b, 0)
		b = append(b, om.Data...)
		b = append(b, 0)
		tags := make([]string, 0, len(om.Tags))
		for k := range om.Tags {
			tags = append(tags, k+"="+om.Tags[k])
		}
		sort.Strings(tags)
		for _, t := range tags {
			b = append(b, []byte(t)...)
			b = append(b, 0)
		}
		b = append(b, 0)
		if om.Sync {
			b = append(b, 1)
		} else {
			b = append(b, 0)
		}
	}
	b = append(b, 0)
	b = append(b, byte(l.Timestamp>>56), byte(l.Timestamp>>48), byte(l.Timestamp>>40), byte(l.Timestamp>>32))
	b = append(b, byte(l.Timestamp>>24), byte(l.Timestamp>>16), byte(l.Timestamp>>8), byte(l.Timestamp))
	return b
}

// Process is a persistent, shared execution state owned by a mother node.
type Process struct {
	// ID is the process identifier.
	ID string
	// Name is the human-readable HNS name (e.g. "occupykenya.hb").
	// Stored so mother-notify can include it for local caching.
	Name string
	// Owner is the deploying developer's address.
	Owner hash.H256
	// ModuleFormat names the runtime (e.g. "harambee.core.kv.0.0.0").
	ModuleFormat string
	// ModuleID is the content address of the artifact the process runs (SDD
	// §20): the hash of the published module bytes on the Data Layer. Zero
	// for built-in runtimes (the native KV process is the runtime itself).
	// A deploy binds it into the signed spawn log, so what a process runs is
	// a chain fact, and anyone can fetch the artifact by this id and verify
	// it (I-PKG-2).
	ModuleID hash.H256
	// StateRoot is the continuous 32-byte root of the process state.
	StateRoot hash.H256
	// Children is the verification floor enforced for this process.
	Children uint8
	// StorageTerm is the storage floor enforced for this process.
	StorageTerm StorageTerm
	// MotherTarget is the declared durability.
	MotherTarget uint8
	// Compute declares the compute requirement: "cpu" (default), "gpu",
	// "hybrid", or "auto". GPU processes are scheduled on GPU-capable nodes.
	Compute string
	// GPUMemory is the minimum GPU memory required (bytes). 0 = no minimum.
	GPUMemory int64
	// Mothers is an explicit list of 32-byte nodeIDs that can execute this
	// process. NodeIDs are SHA256(pubkey+URL+timestamp) — unique per node
	// instance. To contact a mother, resolve nodeID → address via the
	// registry. This is the canonical identifier — addresses change, nodeIDs
	// don't (unless the node is restarted).
	Mothers []string
	// PrimaryMother is the designated slot authority and mempool owner for
	// this process. The developer chooses which mother handles slot assignment
	// and batches transactions. Must be in the Mothers list. If empty,
	// defaults to Mothers[0].
	PrimaryMother string
	// Wallet is the process's HB account (single-ledger model): the process
	// pays execution fees and scale costs from it, and can transfer out via
	// attested IPC. Fixed at spawn (explicit or derived). The OWNER is never
	// used as the wallet — owner is admin only. Zero means "derive".
	Wallet hash.H256
	// RequireIdentity is a DApp-declared floor (SDD §9.4): when true, inbound
	// messages must carry a valid identity proof from an accredited IDP.
	RequireIdentity bool
	// FeePolicy is who pays for transaction execution (owner or sender).
	// Mutable by the process owner via a signed "setfeepolicy" message.
	// Default is FeePolicyOwnerPays (current reverse-gas behavior).
	FeePolicy FeePolicy
	// FeeSplit is the owner's share (0–100) when FeePolicy is FeePolicySplit.
	// Stored in state only (mutable by owner); not in the signed spawn body.
	// 70 means 70% owner / 30% sender.
	FeeSplit uint8
	// ExpiresAt is the hard TTL cap: the Unix timestamp after which the process
	// is permanently expired and deleted. Zero means no TTL cap (lives until
	// balance runs out or the owner kills it). Immutable after spawn.
	ExpiresAt int64
	// Suspended is set when the process's gas tank is empty (and FeePolicy
	// != SenderPays). A suspended process cannot receive messages. Cleared
	// when the owner tops up. NOT set for TTL expiry — that is permanent
	// deletion.
	Suspended bool

	// ── Auto-scaling (SDD §22) ──────────────────────────────────────────
	// AutoScale enables automatic mother scaling based on mempool depth.
	// The primary mother monitors its mempool every second and adds/removes
	// mothers to maintain throughput. Scaling operations cost tokens.
	AutoScale bool
	// MinMothers is the process's declared minimum replica count: the
	// autoscaler GROWS the set up to it whenever bonded, live nodes are
	// available (no mempool demand needed) and never SHRINKS below it. A
	// process with a deep mempool grows above this, up to MaxMothers.
	// Every admission past the founder still requires a bond, so growth to
	// the minimum is a staked node's, never a liveness bystander's.
	//
	// Default 1 — the founder, which the set already holds, so an app that
	// declares the default grows only on demand and an unused app stays
	// cheap. Core processes declare DefaultCoreMinMothers (3) instead, so
	// the ledger is replicated three ways as soon as the mesh can supply
	// two more bonded nodes.
	MinMothers uint8
	// MaxMothers is the ceiling — never scale above this count.
	// Default 512 (benchmarked: 99.5ms convergence, just under 100ms).
	MaxMothers uint16
	// ScaleUpThreshold is the pending tx count that triggers adding a mother.
	ScaleUpThreshold int
	// ScaleDownThreshold is the pending tx count below which a mother is removed.
	ScaleDownThreshold int
	// ScaleCooldownSec is the minimum seconds between scaling events.
	// Prevents flapping. Default 3s if zero.
	ScaleCooldownSec uint32
	// ScaleCost is the token cost per scaling operation (add or remove).
	// Deducted from the process balance.
	ScaleCost uint64
}

// Clone returns a deep copy of p. The SCP engine stores its own copy at
// spawn time so a caller mutating the original afterwards (sharing one
// *Process across engines or goroutines) can never race or corrupt the
// engine's registry — the registry entry must be engine-owned.
func (p *Process) Clone() *Process {
	cp := *p
	if p.Mothers != nil {
		cp.Mothers = append([]string(nil), p.Mothers...)
	}
	return &cp
}

// MotherEndpoint is one read-routing target returned when a non-mother node
// refuses a process read. NodeID is the stable mother identity; URL is a
// dialable endpoint when known. Primary is true for the process's designated
// primary mother (the first target clients should try).
type MotherEndpoint struct {
	NodeID  string `json:"node_id"`
	URL     string `json:"url,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

// ReadRoute is the machine-readable routing detail attached to a
// 421 not_mother read refusal and to NotMotherError. It names the process's
// actual mothers (primary first) so the client can retarget its read directly
// without any server-side forwarding.
type ReadRoute struct {
	ProcessID  string           `json:"process"`
	NodeID     string           `json:"node_id,omitempty"`
	Primary    string           `json:"primary,omitempty"`
	PrimaryID  string           `json:"primary_id,omitempty"`
	PrimaryURL string           `json:"primary_url,omitempty"`
	Mothers    []MotherEndpoint `json:"mothers,omitempty"`
	SelfID     string           `json:"self,omitempty"`
	SelfURL    string           `json:"self_url,omitempty"`
}

// the routes, processes, and content-addressed assets that make up an app.
// The manifest is a chain fact — a message to the app registry process — and
// the registry keeps the current version under the app's name, so a redeploy
// is ONE committed manifest that atomically flips every pointer (I-APP-3,
// §20.5): the edge serves the new version at the same URL, and rollback
// re-points the name at an older committed version.
type AppManifest struct {
	// Name is the app name (its stable URL, e.g. "myshop").
	Name string
	// Version is the deployer-supplied version label of this manifest.
	Version string
	// Routes maps URL paths to their target: "asset:<path>" serves a
	// content-addressed asset, "process:<id>" routes to a process via the
	// URL pipeline (I-APP-2).
	Routes []AppRoute
	// Processes are the backend functions of the app (serverless
	// "functions"), each deployed as a chain-derived process.
	Processes []AppProcess
	// Assets are the static content (index.html, app.js, …): content-
	// addressed and immutable for their storage term (I-APP-1).
	Assets []AppAsset
}

// AppRoute maps a URL path to an app target.
type AppRoute struct {
	// Path is the app-relative URL path ("/", "/app.js", "/api/users").
	Path string
	// Target is "asset:<path>" or "process:<process-id>".
	Target string
}

// AppProcess is a backend function of an app: a process to spawn with the
// given module and floors.
type AppProcess struct {
	// ID is the process id (also the route target "process:<id>").
	ID string
	// ModuleFormat is the runtime format the process runs on.
	ModuleFormat string
	// ModuleID is the content address of the artifact the process runs
	// (zero for built-in runtimes).
	ModuleID hash.H256
	// Children is the verification floor.
	Children uint8
	// StorageTerm is the storage floor.
	StorageTerm StorageTerm
	// MotherTarget is the declared durability.
	MotherTarget uint8
}

// AppAsset is a static app file on the Data Layer: content-addressed (the
// hash IS the identity — immutable, I-APP-1) with a content type for serving.
type AppAsset struct {
	// Path is the app-relative path of the file ("index.html").
	Path string
	// Hash is the content address of the bytes.
	Hash hash.H256
	// ContentType is the HTTP content type to serve ("text/html").
	ContentType string
}

// LogSummary is the explorer's bounded record of a committed log (SDD §20
// explorer): the index keeps only the metadata the UI needs — the full body
// stays in the content-addressed chunk archive, retrievable by its data root.
type LogSummary struct {
	// Seq is the global index sequence of the log (chain-wide commit order).
	Seq uint64
	// TxID is the log's transaction id.
	TxID hash.H256
	// MsgID is the originating message id.
	MsgID hash.H256
	// ProcessID is the process the log executed on.
	ProcessID string
	// Slot is the per-process slot of the log.
	Slot uint64
	// Timestamp is the log's commit timestamp.
	Timestamp int64
	// ExecutorID is the node that executed it.
	ExecutorID hash.H256
}

// ProcessSummary is the explorer's per-process index entry: the latest slot,
// how many logs, and the most recent log's sequence and id.
type ProcessSummary struct {
	ID       string
	LastSlot uint64
	LogCount uint64
	LastSeq  uint64
	LastTxID hash.H256
}

// ExplorerStats is the explorer's headline numbers (the UI's dashboard).
type ExplorerStats struct {
	// Height is the number of indexed logs (the chain height as the explorer
	// sees it).
	Height uint64
	// Processes is the number of indexed processes.
	Processes int
}

// NameRecord is a Harambee Name System entry (SDD §21 / #29): a stable,
// purchasable name (`tiktok.hb`) whose ALIAS (Target) the owner points at
// whatever version is current — `app:<name>` (a serverless app's current
// manifest, the Vercel model), `process:<id>` (a single process), or
// `asset:<path>`. The name never changes (I-NAME-3); only the owner may
// retarget or transfer it (I-NAME-2); resolution returns the record — target
// plus routing hints — so the Read Mesh can pick the optimal serving node
// (I-NAME-4, GeoDNS-style). The record is a chain fact: every action is a
// signed message to the name registry process.
type NameRecord struct {
	// Name is the registered name, e.g. "tiktok.hb".
	Name string `json:"name"`
	// Owner is the wallet address that controls the name.
	Owner hash.H256 `json:"owner"`
	// Target is the mutable alias: "app:<name>" | "process:<id>" |
	// "asset:<path>". Empty until the owner sets it.
	Target string `json:"target"`
	// Routes are per-path routing hints (from the serverless manifest).
	Routes []AppRoute `json:"routes"`
	// Nodes are routing hints: nodes hosting the target and their locality.
	Nodes []NodeRef `json:"nodes"`
	// ExpiresAt is the rental expiry in Unix seconds; a renewed name extends
	// it, an expired name may be re-registered (anti-squatting, §21.5).
	ExpiresAt int64 `json:"expiresAt"`
}

// NodeRef is a routing hint: a node hosting the name's target plus its
// locality, so resolution can route to the optimal edge node (I-NAME-4).
type NodeRef struct {
	// ID is the node's mesh address.
	ID string `json:"id"`
	// Locality is a coarse location hint ("nairobi-07").
	Locality string `json:"locality"`
}

// Module is a published artifact record in the Harambee Package Registry
// (SDD §20): the content-addressed identity of a process's code. The record
// is a chain fact — a message to the registry process, signed and committed
// like any log — so the registry is replicated and queryable like any other
// process. ModuleID is the hash of the artifact bytes (I-PKG-2: anyone with
// the artifact recomputes the id and matches the record); SourceHash and
// GoSumHash bind the build inputs, so a rebuild from source + go.sum is
// checkable even before a real toolchain produces the artifact.
type Module struct {
	// Name is the registry name (e.g. "harambee.dev/x/token").
	Name string
	// Version is the semantic version of this artifact.
	Version string
	// Format is the module format the artifact runs on (a registered VM
	// format, e.g. the WASM KV format).
	Format string
	// ModuleID is the content address: hash of the artifact bytes.
	ModuleID hash.H256
	// SourceHash is the hash of the buildable source (the .wat for a WASM
	// module compiled by hand; go module source for a toolchain build).
	SourceHash hash.H256
	// GoSumHash is the hash of the go.sum lockfile (reproducible builds).
	GoSumHash hash.H256
	// WASMSafe reports that the artifact is pure-Go, side-effect-free except
	// the deterministic host functions (I-PKG-1).
	WASMSafe bool
	// Author is the publishing developer's address.
	Author hash.H256
	// PublishedAt is the message timestamp of the publishing log.
	PublishedAt int64
}

// OutgoingMessage is a message a process emits during its execution (SDD §17
// — the "Result.Messages" of the caller). The process specifies the target
// and the payload; the node stamps From (the verified executing process),
// ParentTxID, and the per-pair ordering key when it routes the message. A
// process cannot forge a From: the routed form's From is set by the node
// from the verified executing identity, never by the message itself.
type OutgoingMessage struct {
	// Target is the target process ID.
	Target string
	// Action is the named function to invoke on the target.
	Action string
	// Data is the payload delivered to the target.
	Data []byte
	// Tags carries structured metadata (SDD §17.2).
	Tags map[string]string
	// Sync marks a synchronous call: the target executes within the
	// caller's transaction context and the whole call tree commits
	// atomically (SDD §17.4). Async messages (Sync=false) are logged for
	// delivery and processed as separate transactions.
	Sync bool
}

// InterProcessMessage is the routed, logged form of an emitted message (SDD
// §17.2): From is the caller's process ID — set by the NODE from the verified
// executing identity, never by the message — ParentTxID links the message to
// the caller's committed log that emitted it, and (ParentSlot, EmitIndex)
// order messages between a given (From, To) pair. The message is itself a
// logged transaction on the target, so it is replayable and verifiable like
// any other.
type InterProcessMessage struct {
	// ID is the BLAKE3 hash of the routed content (the signed body).
	ID hash.H256
	// From is the caller's process ID (node-stamped, unforgeable).
	From string
	// FromWallet is the caller process's fixed-at-spawn wallet address
	// (single-ledger D1): the identity that actually SPENDS when this
	// message moves HB. Node-stamped from the registry and bound into the
	// id below, so a relay cannot redirect a spend by swapping From (the
	// tampered id fails the preimage check at the door).
	FromWallet hash.H256
	// To is the target process ID.
	To string
	// Action is the named function to invoke on the target.
	Action string
	// Data is the payload.
	Data []byte
	// Tags carries structured metadata.
	Tags map[string]string
	// ParentTxID is the caller's committed log that emitted this message.
	ParentTxID hash.H256
	// ParentSlot is the caller log's per-process slot — the first half of
	// the per-(From,To) ordering key (parent slots are chain-ordered).
	ParentSlot uint64
	// EmitIndex is the message's index within the parent log's emitted set
	// — the second half of the per-(From,To) ordering key.
	EmitIndex uint64
	// Sync mirrors the emission: synchronous calls commit with the caller.
	Sync bool
}

// ipcBody serializes the routed content of an inter-process message: From,
// To, Action, Data, Tags, ParentTxID, ParentSlot, EmitIndex and Sync are the
// content; ID is derived from it. From is part of the body (owner-in-message,
// AO-style), so two different callers emitting identical content are distinct
// messages and the target's id-dedupe can never collapse them.
func (m *InterProcessMessage) ipcBody() []byte {
	b := make([]byte, 0, 192)
	b = append(b, []byte(m.From)...)
	b = append(b, 0)
	// The spender's wallet, bound into the preimage (I-IPC-8): the id
	// commits to WHO pays, not just who emitted.
	b = append(b, m.FromWallet[:]...)
	b = append(b, []byte(m.To)...)
	b = append(b, 0)
	b = append(b, []byte(m.Action)...)
	b = append(b, 0)
	b = append(b, m.Data...)
	b = append(b, 0)
	tags := make([]string, 0, len(m.Tags))
	for k := range m.Tags {
		tags = append(tags, k+"="+m.Tags[k])
	}
	sort.Strings(tags)
	for _, t := range tags {
		b = append(b, []byte(t)...)
		b = append(b, 0)
	}
	b = append(b, 0)
	b = append(b, m.ParentTxID[:]...)
	b = append(b, byte(m.ParentSlot>>56), byte(m.ParentSlot>>48), byte(m.ParentSlot>>40), byte(m.ParentSlot>>32))
	b = append(b, byte(m.ParentSlot>>24), byte(m.ParentSlot>>16), byte(m.ParentSlot>>8), byte(m.ParentSlot))
	b = append(b, byte(m.EmitIndex>>56), byte(m.EmitIndex>>48), byte(m.EmitIndex>>40), byte(m.EmitIndex>>32))
	b = append(b, byte(m.EmitIndex>>24), byte(m.EmitIndex>>16), byte(m.EmitIndex>>8), byte(m.EmitIndex))
	if m.Sync {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	return b
}

// BodyBytes serializes the routed content an InterProcessMessage's ID hashes
// (the signed body of the IPC message).
func (m *InterProcessMessage) BodyBytes() []byte { return m.ipcBody() }

// NewInterProcessMessageID computes the id of a routed inter-process message
// from its content — including From and its spender wallet, so two different
// callers can never collide (I-IPC-8: the from is unforgeable because it is
// node-stamped and bound into the id, and the wallet it spends from is bound
// alongside it — a relay that swaps the wallet invalidates the id).
func NewInterProcessMessageID(from string, fromWallet hash.H256, to, action string, data []byte, tags map[string]string, parentTxID hash.H256, parentSlot, emitIndex uint64, sync bool) hash.H256 {
	m := &InterProcessMessage{
		From:       from,
		FromWallet: fromWallet,
		To:         to,
		Action:     action,
		Data:       data,
		Tags:       tags,
		ParentTxID: parentTxID,
		ParentSlot: parentSlot,
		EmitIndex:  emitIndex,
		Sync:       sync,
	}
	return hash.Sum256(m.ipcBody())
}

// Message is the universal data unit (AO-Core semantics): a map of named
// functions or a binary payload delivered to a process.
type Message struct {
	// ID is the BLAKE3 hash of the message content.
	ID hash.H256
	// ProcessID is the target process.
	ProcessID string
	// From is the sender address.
	From hash.H256
	// FromProcess, when non-empty, marks this message as an inter-process
	// message (SDD §17): the sender is the named process, attested by its
	// parent log (ParentTxID) instead of a user signature. The node stamps
	// it from the verified executing identity — a process cannot forge
	// another's. FromProcess is bound into the message id, so two different
	// processes' messages are distinct transactions.
	FromProcess string
	// ParentTxID links an inter-process message to the caller's committed
	// log that emitted it (SDD §17.7): admission verifies the parent log
	// committed and emitted exactly this message. Empty for user messages.
	ParentTxID hash.H256
	// Sync marks a synchronous call (atomic tree, SDD §17.4): the target
	// executes within the caller's transaction context.
	Sync bool
	// Action is the named function to invoke on the process.
	Action string
	// Data is the payload.
	Data []byte
	// Tags carries structured metadata for inter-process messages (SDD
	// §17.2) — bound into the message id via the routed ipc body, so two
	// emissions differing only in tags are distinct transactions.
	Tags map[string]string
	// EmitIndex is the message's index within the parent log's emitted set
	// (SDD §17.3) — the second half of the per-(From,To) ordering key. The
	// node stamps it; admission re-derives the message id from it and the
	// parent log, so it cannot be forged. Zero for user messages.
	EmitIndex uint64
	// Nonce orders messages within a process scheduler (hashpath position).
	Nonce uint64
	// Priority is the sender's declared priority band (SDD §7.3). It prices
	// the message via the banded fee and is bound into the message id.
	Priority Priority
	// USSD marks a USSD-originated interaction (fee × 1.5, SDD §11.2).
	USSD bool
	// Children is the per-message verification dial: how many child verifiers
	// re-execute and attest this log. Must be >= the process's spawn-time
	// floor (Process.Children); a lower value is rejected at admission. Zero
	// is only valid for processes whose floor is 0 (probabilistic/trust mode).
	// Bound into the message id and signed body, so it cannot be swapped after
	// signing. Prices the tx via ChildrenMultiplier.
	Children uint8
	// Identity, when set, is the sender's identity proof (Identity wallet).
	// DApps requiring identity (Process.RequireIdentity) reject messages
	// without one at the admission boundary.
	Identity *IdentityProof
	// Timestamp is the message creation time in Unix seconds.
	Timestamp int64
	// SenderPubKey carries the sender's raw secp256k1 public key so a message
	// is self-verifying: From must be its address hash and Signature must
	// verify over MessageBodyBytes. Mempool admission rejects anything else.
	SenderPubKey []byte
	// DeclaredKeys is the sender's declared write footprint — the state keys
	// this message will write (SDD §9.2 key-aware scheduling). The mother
	// assigns ordering on this footprint (conflicting keys queue, disjoint
	// keys proceed instantly), so it is bound into the message id and the
	// signed body: a sender cannot swap its declared keys after signing. The
	// engine re-checks the declaration against the keys actually written at
	// commit, so a lying declaration is rejected, never scheduled past its
	// true footprint. Empty means "no declaration" (read-only messages, or
	// module formats that cannot statically derive their keys — e.g. WASM);
	// the engine falls back to the VM's own derivation for scheduling and
	// skips the strict equality check.
	DeclaredKeys []string
	// Signature is the sender's ECDSA (secp256k1) signature over MessageBodyBytes.
	Signature []byte
}

// messageContent serializes the message's content fields. The timestamp is
// included only in the signed body (MessageBodyBytes), not in the content
// identity (NewMessageID): dedupe ignores time, authenticity attests to it.
// A single encoder keeps the two serializations from drifting apart.
//
// The sender (From) is part of the content — exactly as the owner is part of
// an ANS-104/AO message in hymx and HyperBEAM — so the message id and the
// signed body bind the sender. This is what keeps every actor's messages
// distinct: a process (or user) A sending identical content to process B
// produces a different id, so the mempool's id-dedupe can never collapse two
// different senders' transactions into one, and inter-process messaging
// stays correct.
func messageContent(m *Message, includeTimestamp bool) []byte {
	b := make([]byte, 0, 160)
	b = append(b, m.From[:]...)
	b = append(b, 0)
	b = append(b, []byte(m.ProcessID)...)
	b = append(b, 0)
	b = append(b, []byte(m.Action)...)
	b = append(b, 0)
	b = append(b, m.Data...)
	b = append(b, 0)
	b = append(b, byte(m.Nonce>>56), byte(m.Nonce>>48), byte(m.Nonce>>40), byte(m.Nonce>>32))
	b = append(b, byte(m.Nonce>>24), byte(m.Nonce>>16), byte(m.Nonce>>8), byte(m.Nonce))
	// Priority, USSD and the identity proof are content: a message differing
	// in any priced attribute is a different transaction, and the signed
	// body binds the sender to the declared identity artifact.
	b = append(b, byte(m.Priority), 0)
	if m.USSD {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	// Children dial is priced: a message differing in its verification dial
	// is a different transaction, and the signed body binds the sender to it.
	b = append(b, byte(m.Children), 0)
	if m.Identity != nil {
		b = append(b, m.Identity.BodyBytes()...)
		b = append(b, 0)
	} else {
		b = append(b, 0)
	}
	// The declared write footprint is content: the mother schedules on it,
	// so two messages differing in declared keys are different transactions,
	// and the signed body binds the sender to the declaration.
	dk := append([]string(nil), m.DeclaredKeys...)
	sort.Strings(dk)
	for _, k := range dk {
		b = append(b, []byte(k)...)
		b = append(b, 0)
	}
	b = append(b, 0)
	// Inter-process provenance is content (SDD §17): when FromProcess is
	// set, the sender is the named process, its parent log (ParentTxID) is
	// the attestation, and the Sync flag marks a synchronous call — all
	// bound into the id and the attested body, so a process-originated
	// message is a distinct transaction and its provenance cannot be
	// swapped after the fact. Zero for user messages (the serialization is
	// unchanged for them).
	if m.FromProcess != "" {
		b = append(b, 1)
		b = append(b, []byte(m.FromProcess)...)
		b = append(b, 0)
		b = append(b, m.ParentTxID[:]...)
		b = append(b, 0)
		if m.Sync {
			b = append(b, 1)
		} else {
			b = append(b, 0)
		}
	}
	if includeTimestamp {
		b = append(b, byte(m.Timestamp>>56), byte(m.Timestamp>>48), byte(m.Timestamp>>40), byte(m.Timestamp>>32))
		b = append(b, byte(m.Timestamp>>24), byte(m.Timestamp>>16), byte(m.Timestamp>>8), byte(m.Timestamp))
	}
	return b
}

// MessageBodyBytes serializes the message content that is hashed into ID and
// signed by the sender. ID, From, SenderPubKey and Signature are excluded:
// ID is derived from this body, From is derived from SenderPubKey, and a
// signature cannot sign itself.
func (m *Message) MessageBodyBytes() []byte { return messageContent(m, true) }

// GenerateProcessID creates a globally unique, collision-resistant process
// identifier: a 32-byte random hash encoded as base64url (43 chars).
// Format: hb1<base64url-of-32-random-bytes> — matches HyperBEAM's human_id
// convention. Every process gets a unique ID at spawn time; short names
// ("payments", "dex") are reserved for built-in processes only.
func GenerateProcessID() string {
	var b [32]byte
	if _, err := crypto_rand.Read(b[:]); err != nil {
		panic("harambee: crypto/rand failed: " + err.Error())
	}
	return "hb1" + base64.RawURLEncoding.EncodeToString(b[:])
}

// NewMessageID computes the message identifier from its content (timestamp
// excluded — the identity of a message does not depend on when it was sent).
func NewMessageID(processID, action string, data []byte, nonce uint64) hash.H256 {
	return NewMessageIDFull(hash.H256{}, processID, action, data, nonce, 0, false, nil, nil, 0)
}

// NewMessageIDFull computes the message identifier from the full content —
// the sender, priority band, USSD flag, identity proof, and the declared
// write footprint — so messages differing in any sender, priced, or
// scheduled attribute are distinct transactions. The sender is bound into
// the id (owner-in-message, AO-style): two different senders sending
// identical content with the same nonce are different transactions, so the
// mempool's id-dedupe can never collapse one actor's message into another's
// (and process-originated messages stay distinct per process).
func NewMessageIDFull(from hash.H256, processID, action string, data []byte, nonce uint64, priority Priority, ussd bool, identity *IdentityProof, declaredKeys []string, children uint8) hash.H256 {
	m := &Message{
		From:         from,
		ProcessID:    processID,
		Action:       action,
		Data:         data,
		Nonce:        nonce,
		Priority:     priority,
		USSD:         ussd,
		Children:     children,
		Identity:     identity,
		DeclaredKeys: declaredKeys,
	}
	return hash.Sum256(messageContent(m, false))
}

// StateSnapshot is a periodic anchor of the full state (SDD §9.2): the
// serialized account/process state at a block height, its Merkle root, and
// the 3-of-5 signatures of the epoch's stake-sampled committee. A new node
// downloads the latest snapshot and applies only the logs since — never
// replaying from genesis.
type StateSnapshot struct {
	// Height is the block height captured.
	Height int64
	// Timestamp is the capture time in Unix seconds.
	Timestamp int64
	// Epoch identifies the committee that signed it (height / interval); the
	// signer set is derived deterministically from the epoch (I-SNAP-4).
	Epoch int64
	// SnapshotID is the BLAKE3 hash of the snapshot body — the value the
	// committee signs.
	SnapshotID hash.H256
	// StateRoot is the Merkle root of the serialized state (I-SNAP-3) — and
	// equals the chain root at capture (per-process roots over the state
	// index, then the outer root over them, mirroring scp.StateRoot).
	StateRoot hash.H256
	// Processes is the serialized per-process state, keyed by process id.
	Processes map[string]map[string][]byte
	// Accounts is the process registry at capture: each process's owner,
	// module format, storage floor, mother floor, verification dial,
	// identity floor, and reverse-gas balance. A node restoring from the
	// snapshot must recover these floors and balances, not just the state
	// values — otherwise it cannot enforce fees or terms on later logs.
	Accounts map[string]*Process
	// StorageTerm is always Permanent (I-SNAP-2): a snapshot anchors state
	// forever, even after the logs that produced it are pruned.
	StorageTerm StorageTerm
	// Signatures are the committee's ECDSA (secp256k1) signatures over SnapshotID.
	// Each carries the member address and raw public key so verification is
	// self-contained (like an execution log's embedded executor key): any
	// node can check a signature without a key registry.
	Signatures []SnapshotSignature
}

// SnapshotSignature is one signer's signature on a snapshot/checkpoint body:
// the member address, its raw secp256k1 public key, and the signature over
// the body id. For per-process checkpoints the signers are the process's
// designated holders (SDD §9.2); for legacy global snapshots they were the
// stake-sampled committee.
type SnapshotSignature struct {
	Member  hash.H256 `json:"member"`
	PubKey  []byte    `json:"pubKey"`
	Payload []byte    `json:"signature"`
}

// ProcessCheckpoint is the per-process state anchor (SDD §9.2, the
// AO/hymx-style model): one process's full state, registry entry, and
// continuous state root at a given per-process slot, co-signed by the
// process's designated holders (its mother set — default 3). There is no
// global snapshot: each process checkpoints independently at its own slot
// boundaries, and the convergence set (ConvergenceSet) Merkle-roots the
// latest holder-signed checkpoints into the permanent anchor a fresh node
// bootstraps from. Because per-process slots are canonical (mother-assigned),
// every holder derives the identical body — the holder signatures always
// agree, and a busy node is behind, never divergent.
type ProcessCheckpoint struct {
	// ProcessID is the process this checkpoint anchors.
	ProcessID string `json:"processID"`
	// Slot is the per-process slot captured (the process's applied-slot
	// counter at the boundary). A fresh node restores the process to this
	// slot and applies only logs with slot > this.
	Slot uint64 `json:"slot"`
	// StateRoot is the continuous root of the serialized state (I-CKP-3):
	// derived from exactly the State bytes, mirroring scp.StateRoot.
	StateRoot hash.H256 `json:"stateRoot"`
	// State is the full per-process state map at the captured slot.
	State map[string][]byte `json:"state"`
	// Account is the process's registry entry at capture (owner, module
	// format, floors, reverse-gas balance) — a node restoring from the
	// checkpoint recovers the floors and balance, not just the state values.
	Account *Process `json:"account"`
	// Signatures are the holder set's ECDSA (secp256k1) signatures over
	// CheckpointID. Each carries the member address and raw public key so
	// verification is self-contained. A checkpoint is valid with a majority
	// of its holder set (I-CKP-1: ≥ half of motherTarget + 1, so 2-of-3 at the
	// default).
	Signatures []SnapshotSignature `json:"signatures"`
	// Timestamp is the capture time in Unix seconds.
	Timestamp int64 `json:"timestamp"`
	// StorageTerm is always Permanent (I-CKP-2): a checkpoint anchors state
	// forever, even after the logs that produced it are pruned.
	StorageTerm StorageTerm `json:"storageTerm"`
}

// CheckpointID is the BLAKE3 hash of the checkpoint body — the value the
// holder set signs.
func (c *ProcessCheckpoint) CheckpointID() hash.H256 {
	return hash.Sum256(c.BodyBytes())
}

// BodyBytes serializes the checkpoint body (state, account, slot, process).
// Signatures themselves are excluded (they cannot sign themselves).
func (c *ProcessCheckpoint) BodyBytes() []byte {
	b := make([]byte, 0, 256)
	b = append(b, []byte(c.ProcessID)...)
	b = append(b, 0)
	b = append(b, byte(c.Slot>>56), byte(c.Slot>>48), byte(c.Slot>>40), byte(c.Slot>>32))
	b = append(b, byte(c.Slot>>24), byte(c.Slot>>16), byte(c.Slot>>8), byte(c.Slot))
	keys := make([]string, 0, len(c.State))
	for k := range c.State {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b = append(b, []byte(k)...)
		b = append(b, 0)
		b = append(b, c.State[k]...)
		b = append(b, 0)
	}
	if c.Account != nil {
		b = append(b, 1)
		b = append(b, c.Account.Owner[:]...)
		b = append(b, []byte(c.Account.ModuleFormat)...)
		b = append(b, 0)
		// ModuleID signs with the account: this checkpoint is the bootstrap
		// anchor a fresh node restores from, so it must attest WHICH
		// artifact bytes the process runs — not merely the runtime name.
		// Unlike MotherTarget (below) ModuleID is identical on every node:
		// it comes from the signed spawn log, so including it cannot make
		// the same boundary hash differently (I-PKG-2).
		b = append(b, c.Account.ModuleID[:]...)
		// MotherTarget is deliberately EXCLUDED: it is async scaling metadata
		// that legitimately diverges across nodes mid-convergence (the
		// mother set grows/shrinks via notify, and MotherTarget follows it).
		// Embedding it made the same boundary's checkpoint ID differ per
		// node, so holder signatures could never aggregate. The state and
		// the deterministic config fields define the checkpoint identity.
		b = append(b, byte(c.Account.Children), byte(c.Account.StorageTerm))
		b = append(b, c.Account.Wallet[:]...)
	} else {
		b = append(b, 0)
	}
	return b
}

// ConvergenceSet is the permanent bootstrap anchor (SDD §9.2): a background
// job Merkle-roots the latest holder-signed per-process checkpoints into one
// compact root, stored permanently (via the storage layer) and served to
// fresh nodes. Trust comes from the per-process holder signatures inside each
// checkpoint — there is no separate signing committee — so the anchor is
// just a pointer to a set of individually-verified chain facts.
type ConvergenceSet struct {
	// Height is the chain height at build time (the highest per-process
	// checkpoint slot in the set), used to keep a fresh node's chain height
	// continuous across the restore boundary.
	Height int64 `json:"height"`
	// Timestamp is the build time in Unix seconds.
	Timestamp int64 `json:"timestamp"`
	// Root is the Merkle root over the per-process checkpoint roots (the
	// freshness label; verification is per-checkpoint, not root-based).
	Root hash.H256 `json:"root"`
	// Checkpoints holds the latest verified per-process checkpoints that
	// anchor this convergence point, keyed by process id.
	Checkpoints map[string]*ProcessCheckpoint `json:"checkpoints"`
}

// BodyBytes serializes the snapshot content that is hashed into SnapshotID
// and signed by the committee (process ids sorted for determinism).
func (s *StateSnapshot) BodyBytes() []byte {
	ids := make([]string, 0, len(s.Processes))
	for id := range s.Processes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	b := make([]byte, 0, 128)
	b = append(b, byte(s.Height>>56), byte(s.Height>>48), byte(s.Height>>40), byte(s.Height>>32))
	b = append(b, byte(s.Height>>24), byte(s.Height>>16), byte(s.Height>>8), byte(s.Height))
	b = append(b, byte(s.Epoch>>56), byte(s.Epoch>>48), byte(s.Epoch>>40), byte(s.Epoch>>32))
	b = append(b, byte(s.Epoch>>24), byte(s.Epoch>>16), byte(s.Epoch>>8), byte(s.Epoch))
	b = append(b, s.StateRoot[:]...)
	for _, id := range ids {
		b = append(b, []byte(id)...)
		b = append(b, 0)
		keys := make([]string, 0, len(s.Processes[id]))
		for k := range s.Processes[id] {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			b = append(b, []byte(k)...)
			b = append(b, 0)
			b = append(b, s.Processes[id][k]...)
			b = append(b, 0)
		}
	}
	// The account registry is part of the signed body: a restored node must
	// recover the exact floors, balances, and owner of every process, so the
	// committee signs them (process ids already sorted above).
	for _, id := range ids {
		if p, ok := s.Accounts[id]; ok {
			b = append(b, []byte(id)...)
			b = append(b, 0)
			b = append(b, p.Owner[:]...)
			b = append(b, []byte(p.ModuleFormat)...)
			b = append(b, 0)
			// ModuleID signs with the rest of the account: a restored node
			// must recover the exact artifact bytes, not merely the runtime
			// name — otherwise the checkpoint can attest a process while
			// leaving what it executes unsigned (I-PKG-2).
			b = append(b, p.ModuleID[:]...)
			b = append(b, p.StateRoot[:]...)
			b = append(b, byte(p.Children))
			b = append(b, byte(p.StorageTerm))
			b = append(b, byte(p.MotherTarget))
			b = append(b, p.Wallet[:]...)
			if p.RequireIdentity {
				b = append(b, 1)
			} else {
				b = append(b, 0)
			}
		}
	}
	return b
}

// ── App Store types (SDD §20.6) ────────────────────────────────────────────

// AppCategory classifies a deployed app for the store UI.
const (
	AppCategoryWebsite = "website" // PWA / static site
	AppCategoryMobile  = "mobile"  // Android APK or iOS IPA
	AppCategoryDesktop = "desktop" // Electron / Tauri / native desktop
)

// AppPlatform identifies the binary target platform.
const (
	PlatformAndroid = "android"
	PlatformIOS     = "ios"
	PlatformWeb     = "web"
	PlatformWindows = "windows"
	PlatformMacOS   = "macos"
	PlatformLinux   = "linux"
)

// AppEntry is a rich metadata record for an app in the App Store.
// Stored in the app store process state under key "app:<name>".
// The store is a process that catalogs all deployed apps with their
// metadata, so phone gateways can dynamically discover and list apps.
type AppEntry struct {
	// Name is the app's unique name (also its HNS name, e.g. "explorer").
	Name string `json:"name"`
	// Category is the app type: "website", "mobile", or "desktop".
	Category string `json:"category"`
	// Platform is the target platform ("android", "ios", "web", etc.).
	Platform string `json:"platform"`
	// Version is the semantic version (e.g. "1.2.0").
	Version string `json:"version"`
	// Description is a short description for the store listing.
	Description string `json:"description"`
	// Logo is the asset hash of the app's logo/icon (PNG/SVG, <512KB).
	Logo hash.H256 `json:"logo,omitempty"`
	// BinaryHash is the content hash of the deployable binary (APK/IPA/EXE).
	// Empty for websites (they use the manifest's asset hashes).
	BinaryHash hash.H256 `json:"binary_hash,omitempty"`
	// BinarySize is the size of the binary in bytes.
	BinarySize int64 `json:"binary_size,omitempty"`
	// BinaryURL is the on-chain asset path to download the binary.
	// Format: "/api/v1/asset?hash=<hex>" — works for any gateway.
	BinaryURL string `json:"binary_url,omitempty"`
	// MinOS is the minimum OS version required (e.g. "Android 8.0", "iOS 14").
	MinOS string `json:"min_os,omitempty"`
	// Owner is the wallet address that deployed and signs this app.
	Owner hash.H256 `json:"owner"`
	// Signature is the owner's Ed25519 signature of SHA256(BinaryHash).
	// Proves the owner vouches for the binary's integrity.
	Signature []byte `json:"signature,omitempty"`
	// HNSName is the registered HNS name (e.g. "explorer.hb").
	HNSName string `json:"hns_name,omitempty"`
	// Reviews is the number of user reviews (updated by the review process).
	Reviews int `json:"reviews,omitempty"`
	// Rating is the average rating (0.0–5.0).
	Rating float64 `json:"rating,omitempty"`
	// Downloads is the total download count.
	Downloads int64 `json:"downloads,omitempty"`
	// PublishedAt is the Unix timestamp of first publication.
	PublishedAt int64 `json:"published_at"`
	// UpdatedAt is the Unix timestamp of the last update.
	UpdatedAt int64 `json:"updated_at"`
}

// AppChunk is a 1MB chunk of a large binary upload.
// Chunks are stored as separate assets and reassembled on download.
// Key format in process state: "chunk:<name>:<index>".
type AppChunk struct {
	Name  string    `json:"name"`  // app name
	Index int       `json:"index"` // chunk sequence (0-based)
	Hash  hash.H256 `json:"hash"`  // content hash of this chunk
	Size  int       `json:"size"`  // bytes in this chunk (last may be <1MB)
}

// ChunkManifest tracks all chunks for a binary.
// Key format: "chunks:<name>".
type ChunkManifest struct {
	Name       string     `json:"name"`
	TotalSize  int64      `json:"total_size"`
	ChunkCount int        `json:"chunk_count"`
	Chunks     []AppChunk `json:"chunks"`     // ordered by index
	FinalHash  hash.H256  `json:"final_hash"` // SHA256 of reassembled binary
}

// Read-epoch constants for parallel reads (MVP).
//
// ReadEpochSlots is the slot count of one read epoch. At the boundary
// (slot % ReadEpochSlots == 0) the primary mother opens a new epoch,
// splits the read allowance among mothers, and at the close debits the
// process wallet once for all reads served in the epoch.
const (
	ReadEpochSlots        uint64 = 100
	ReadEpochGraceSlots   uint64 = 10
	ReadRefillCapMultiple uint64 = 2
	ReadEpochBudgetCap    uint64 = 0 // 0 = no cap (reserve all spendable balance above floor)
)

// Now returns the current Unix timestamp in seconds.
func Now() int64 {
	return time.Now().Unix()
}
