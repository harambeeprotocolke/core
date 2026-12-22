// Package network implements Harambee's P2P abstraction layer (SDD DR-7): a
// transport-agnostic gossip interface with HTTP as the first backend and
// libp2p as a later option. Messages are typed envelopes gossiped across a
// mesh with a hop limit; nodes discover peers via configured bootstrap URLs.
package network

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"sort"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/types"
)

// Topic is a gossiped message channel.
type Topic string

const (
	// TopicLog carries committed execution logs.
	TopicLog Topic = "log"
	// TopicStateRoot carries state-root update notifications.
	TopicStateRoot Topic = "state-root"
	// TopicSlash carries signed slash events (SDD §6.6 + §11.7): a holder
	// that failed a storage challenge loses 25% of its bond. The event is
	// gossiped so every node derives the same reputation from it; the
	// deduction itself is a stakevault log, raised once by the challenger
	// and replicated like any other chain fact (progress.md §18.5).
	TopicSlash Topic = "slash"
	// TopicCheckpointSig carries one designated holder's signature on a
	// per-process checkpoint body (SDD §9.2): holder nodes broadcast their
	// signature at each per-process slot boundary, and receivers aggregate
	// them until the stored checkpoint reaches its holder threshold (I-CKP-1:
	// half of motherTarget + 1, so 2-of-3 at the default) without any
	// coordinator.
	TopicCheckpointSig Topic = "checkpoint-sig"
	// TopicVoid carries a signed void record (SDD §9.2 dead-grant
	// recovery): the TERMINAL recovery step. The mother first recovers a
	// stale grant by executing the retained message at its held slot; only
	// a message that can never execute (a deterministic failure — no real
	// log for the slot can exist anywhere) is voided, so the mesh advances
	// past the dead slot and releases its held keys instead of stalling
	// the process forever.
	TopicVoid Topic = "void"
	// TopicMessage carries a pending, signed message whose holder cannot
	// execute it because every designated mother is unreachable (SDD §9.2
	// slot-aura failover): the holder rebroadcasts the message so other
	// nodes' mempools hold it too — whoever reaches a mother first executes
	// it. Receivers validate and enqueue; the mempool's id-dedupe and the
	// committed set make the rebroadcast exactly-once.
	TopicMessage Topic = "message"
	// TopicGrant carries a granted-but-uncommitted per-process slot (SDD §9.2
	// slot-aura failover): the granting mother broadcasts every grant to the
	// mesh so the whole designated mother set shares one grant ledger. A
	// successor that takes over then NEVER re-grants a slot the outgoing
	// mother already handed out (the failover double-grant that forks the
	// mesh), and any member can confirm a commit or recover a dead grant with
	// the full ledger.
	TopicGrant Topic = "grant"
	// TopicMotherNotify is sent by the birth node to each mother in the
	// process's mother set when a process is created. It tells the receiving
	// node: "You are a mother for process X — here is the full mother list.
	// Add the sender as a peer and start gossiping with the other mothers."
	// Without this, mothers don't know they're mothers and gossip can't flow.
	TopicMotherNotify Topic = "mother-notify"
)

// SlashEvent is the shared types.SlashEvent; the type and its constructors
// live in types so the engine can use them without importing network.
type SlashEvent = types.SlashEvent

// NewSlashEvent signs a slash of the given holder by the challenger key.
func NewSlashEvent(kp *keys.KeyPair, holder hash.H256, amount *big.Int) (*SlashEvent, error) {
	return types.NewSlashEvent(kp, holder, amount)
}

// NewSlashEventFor signs a slash that names the OFFENCE.
func NewSlashEventFor(kp *keys.KeyPair, holder, offence hash.H256, amount *big.Int) (*SlashEvent, error) {
	return types.NewSlashEventFor(kp, holder, offence, amount)
}

// CheckpointSig is one designated holder's signature on a per-process
// checkpoint body: the holder's identity (member + pubkey, self-contained
// like a slash event's challenger) and the signature over the checkpoint id.
// Because per-process slots are canonical (mother-assigned), every node
// derives the same state at the same boundary, so each derives the same
// checkpoint id; receivers aggregate signatures that verify against their own
// checkpoint until it reaches its holder threshold (I-CKP-1).
type CheckpointSig struct {
	// ID is the checkpoint id being signed (the hash of the body).
	ID hash.H256 `json:"id"`
	// Process is the process the checkpoint anchors.
	Process string `json:"process"`
	// Slot is the per-process slot captured.
	Slot uint64 `json:"slot"`
	// Member is the signing holder's address.
	Member hash.H256 `json:"member"`
	// PubKey is the member's secp256k1 ECDSA public key.
	PubKey []byte `json:"pubKey"`
	// Signature covers the checkpoint id.
	Signature []byte `json:"signature"`
}

// Verify checks the signature against its embedded public key and the
// checkpoint id (the identity check — membership in the process's designated
// holder set — is the node layer's job, since it holds the holder selector).
func (s *CheckpointSig) Verify() bool {
	kp, err := keys.FromPublicKey(s.PubKey)
	if err != nil {
		return false
	}
	if kp.Address() != s.Member {
		return false
	}
	return kp.Verify(s.ID[:], s.Signature)
}

// VoidRecord is a signed dead-grant recovery fact (SDD §9.2): the terminal
// step of the recovery ladder — the mother recovers a stale grant by
// executing the retained message at its held slot, and voids only a slot
// whose message can never execute (a deterministic execution failure, so no
// real log for the slot can exist anywhere) or whose message was not
// retained. The mother emits a void for such a slot; every node applies it
// identically — advancing the process's applied-slot counter past the gap
// WITHOUT state change (no execution, no fee, no checkpoint) and releasing
// the slot's held write keys — so the process un-stalls and same-key
// transactions resume. A void only applies at exactly the next expected slot
// (like a log), and a node that already applied a real log at that slot
// ignores the void (a committed log wins over a void).
//
// The void is signed by the mother — the slot authority that granted and
// can therefore attest that the slot never committed locally within the
// timeout. Receivers additionally check (node layer) that the signer is the
// process's deterministically-derived mother on their own ring, so a rogue
// void from outside the mesh's role assignment is rejected before it can
// advance anyone's schedule.
type VoidRecord struct {
	// ID is the record id — the hash of the signed body — used to dedupe
	// gossip deliveries of the same void.
	ID hash.H256 `json:"id"`
	// Process is the process whose schedule gains the void.
	Process string `json:"process"`
	// Slot is the granted-but-uncommitted slot being voided.
	Slot uint64 `json:"slot"`
	// MsgID is the message the dead grant was for (mother-recorded grants,
	// SDD §9.2), for auditability of which transaction stalled.
	MsgID hash.H256 `json:"msgId"`
	// Mother is the voiding node's address — the process's slot authority.
	Mother hash.H256 `json:"mother"`
	// PubKey is the mother's secp256k1 ECDSA public key, for signature
	// verification on every receiving node.
	PubKey []byte `json:"pubKey"`
	// Timestamp is when the mother emitted the void.
	Timestamp int64 `json:"timestamp"`
	// Signature covers Body().
	Signature []byte `json:"signature"`
}

// GrantRecord is the mesh-wide record of a granted-but-uncommitted slot (SDD
// §9.2 slot-aura failover): the granting mother publishes it the moment it
// grants, so every designated mother observes the same grant ledger and the
// acting-mother selection (max granted counter) and the commit confirmation
// see in-flight grants issued by ANY member — not just the local counter. The
// retained message travels with the record, so any mother can recover a dead
// grant by executing the message at its held slot even when the granting
// mother is gone.
type GrantRecord struct {
	// Process is the process the slot was granted for.
	Process string `json:"process"`
	// Slot is the granted slot.
	Slot uint64 `json:"slot"`
	// MsgID is the message the grant was for.
	MsgID hash.H256 `json:"msgId"`
	// Msg is the retained message (the /slot binding), for dead-grant
	// recovery on any mother.
	Msg *types.Message `json:"msg,omitempty"`
	// Mother is the granting node's address — the process's slot authority.
	// A receiver must NOT trust the name: it verifies SignerPubKey owns it.
	Mother hash.H256 `json:"mother"`

	// SignerPubKey / Signature authenticate the grant. Without them `Mother`
	// was a self-declared claim: anyone could publish a grant naming a real
	// mother, reserve a slot, and stall the process (the grant ledger marks
	// the slot taken, and the legitimate executor's pre-commit probe aborts).
	SignerPubKey []byte `json:"signer_pubkey,omitempty"`
	Signature    []byte `json:"signature,omitempty"`
}

// BodyBytes is the canonical signed content of a grant: everything except the
// signature and the public key. The retained message is included — dead-grant
// recovery executes it, so a swapped Msg behind an unchanged MsgID must not
// verify.
func (g *GrantRecord) BodyBytes() []byte {
	type grantBody struct {
		Process string         `json:"process"`
		Slot    uint64         `json:"slot"`
		MsgID   hash.H256      `json:"msgId"`
		Mother  hash.H256      `json:"mother"`
		Msg     *types.Message `json:"msg,omitempty"`
	}
	raw, _ := json.Marshal(grantBody{g.Process, g.Slot, g.MsgID, g.Mother, g.Msg})
	return raw
}

// Body returns the signed bytes of the record (everything except the
// signature), so every node verifies the identical payload.
func (v *VoidRecord) Body() []byte {
	raw, _ := json.Marshal(struct {
		Process   string    `json:"process"`
		Slot      uint64    `json:"slot"`
		MsgID     hash.H256 `json:"msgId"`
		Mother    hash.H256 `json:"mother"`
		Timestamp int64     `json:"timestamp"`
	}{v.Process, v.Slot, v.MsgID, v.Mother, v.Timestamp})
	return raw
}

// NewVoidRecord signs a void of the given slot by the mother key.
func NewVoidRecord(kp *keys.KeyPair, process string, slot uint64, msgID hash.H256) (*VoidRecord, error) {
	v := &VoidRecord{
		Process:   process,
		Slot:      slot,
		MsgID:     msgID,
		Mother:    kp.Address(),
		PubKey:    kp.PublicKeyBytes(),
		Timestamp: time.Now().Unix(),
	}
	v.ID = hash.Sum256(v.Body())
	sig, err := kp.Sign(v.Body())
	if err != nil {
		return nil, err
	}
	v.Signature = sig
	return v, nil
}

// Verify checks the record's signature against its embedded public key and
// the mother identity. The mother-role check (is this signer the process's
// designated mother on MY ring?) is the node layer's job, since it holds the
// ring.
func (v *VoidRecord) Verify() bool {
	kp, err := keys.FromPublicKey(v.PubKey)
	if err != nil {
		return false
	}
	if kp.Address() != v.Mother {
		return false
	}
	return kp.Verify(v.Body(), v.Signature)
}

// MotherNotify is sent by the birth node to each mother when a process is
// created. It tells the receiving node: "You are a mother for process X —
// here is the full mother list. Add the sender as a peer and start gossiping
// with the other mothers."
type MotherNotify struct {
	// Process is the process ID being created.
	Process string `json:"process"`
	// Name is the HNS name for this process (e.g. "occupykenya.hb").
	// The receiving node caches name → processID locally so it never
	// needs to call the HNS backend for that name again.
	Name string `json:"name,omitempty"`
	// Mothers is the full list of mother node IDs for this process.
	Mothers []string `json:"mothers"`
	// BirthNode is the address of the node that created the process.
	BirthNode string `json:"birth_node"`
	// StateHash is the primary mother's current state root hash.
	// The receiver compares it with its local state to determine if
	// delta sync is needed (efficient: pull only missing logs).
	StateHash string `json:"state_hash,omitempty"`
	// FeeBase is the primary mother's base fee in mHB. The receiver uses
	// this to validate the primary's logs during pull-sync. Each node may
	// have a different base fee, but logs created on the primary must be
	// validated with the primary's fee parameters.
	FeeBase uint64 `json:"fee_base,omitempty"`
	// MotherTarget is the current mother count for the process, which
	// may have changed via AddMother/RemoveMother. The receiver must
	// update its local MotherTarget to match so fee validation stays in
	// sync across all mothers.
	MotherTarget uint8 `json:"mother_target,omitempty"`
	// PrimaryMother + Epoch (P1.2/P1.3): the process's designated primary
	// and the time-based membership version that authorizes it. Receivers
	// adopt the primary iff the carried epoch is strictly newer than the one
	// they last adopted (quorum-approved changes propagate this way).
	PrimaryMother string `json:"primary_mother,omitempty"`
	Epoch         uint64 `json:"epoch,omitempty"`

	// ── Authentication (progress.md §18.37 addendum) ─────────────────────
	// A mother set is authority: it decides who may write the process, which
	// node holds the slot, and where fees flow. An unsigned notify let anyone
	// rewrite it (membership + primary takeover) and re-flood it mesh-wide.
	//
	// SignerID is the sender's cryptographic identity, hex(BLAKE3(pubkey)) —
	// the SAME value a mother entry carries in its nodeID form and the value
	// ExecutionLog.ExecutorID is derived from. SignerPubKey lets any receiver
	// verify without a key registry ("verifiable forever").
	SignerID     string `json:"signer_id,omitempty"`
	SignerPubKey []byte `json:"signer_pubkey,omitempty"`
	// Signature is SignerID's signature over BodyBytes().
	Signature []byte `json:"signature,omitempty"`
	// NodeIDs binds a mother entry (a transport URL) to that node's
	// cryptographic identity. This is the URL→key binding the executor gate
	// needs: a process's Mothers list is mostly URLs, and an address-bearing
	// log can only be attributed to one of them through this map. Crypto-form
	// entries map to themselves and are omitted.
	NodeIDs map[string]string `json:"node_ids,omitempty"`
}

// BodyBytes is the canonical signed content of a mother-notify. Mothers keep
// their order (the set is ordered: Mothers[0] is the primary); the NodeIDs map
// is sorted so the encoding is deterministic. Signature/SignerPubKey are
// excluded — a signature cannot sign itself.
func (m *MotherNotify) BodyBytes() []byte {
	b := make([]byte, 0, 256)
	add := func(s string) {
		b = append(b, []byte(s)...)
		b = append(b, 0)
	}
	add(m.Process)
	add(m.Name)
	add(m.BirthNode)
	add(m.StateHash)
	add(m.PrimaryMother)
	for _, mother := range m.Mothers {
		add(mother)
	}
	b = append(b, 0)
	keys := make([]string, 0, len(m.NodeIDs))
	for k := range m.NodeIDs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		add(k)
		add(m.NodeIDs[k])
	}
	b = append(b, 0)
	var num [8]byte
	binary.BigEndian.PutUint64(num[:], m.Epoch)
	b = append(b, num[:]...)
	binary.BigEndian.PutUint64(num[:], m.FeeBase)
	b = append(b, num[:]...)
	b = append(b, m.MotherTarget)
	return b
}

// Envelope is the wire format of a gossiped message.
type Envelope struct {
	// From is the origin node's address.
	From string `json:"from"`
	// Topic identifies the message channel.
	Topic Topic `json:"topic"`
	// Payload is the message body.
	Payload []byte `json:"payload"`
	// Hop is the number of times this envelope has been forwarded.
	Hop int `json:"hop"`
	// Anchor is the origin's chain-origin fingerprint (SDD §16, I-GEN-1). A
	// receiving node drops envelopes whose anchor does not match its own — a
	// mesh never applies gossip that did not originate on its chain. Zero
	// (a free-chain node) matches anything.
	Anchor [32]byte `json:"anchor"`
}

// zeroAnchor is the free-chain sentinel: no genesis, matches any envelope.
var zeroAnchor [32]byte

// Handler receives gossiped messages.
type Handler func(ctx context.Context, from string, topic Topic, payload []byte, hop int)

// Transport is the P2P gossip abstraction. Implementations deliver Envelopes
// to directly-connected peers and invoke the handler for received messages,
// enforcing a hop limit to bound gossip storms. Forwarding (re-gossip) is the
// node layer's decision, expressed via Republish with an explicit hop.
type Transport interface {
	// Address returns this node's reachable address.
	Address() string
	// AddPeer registers a peer URL for direct delivery.
	AddPeer(addr string)
	// RemovePeer unregisters a peer URL (idempotent): gossip delivery and
	// peer enumeration stop targeting it; re-AddPeer restores the link.
	RemovePeer(addr string)
	// Peers returns the known peer URLs.
	Peers() []string
	// Publish sends a payload to all peers on a topic (hop 0).
	Publish(ctx context.Context, topic Topic, payload []byte) error
	// Republish forwards a payload onward with an explicit hop count, used by
	// the node layer to re-gossip received messages with bounded fan-out.
	Republish(ctx context.Context, topic Topic, payload []byte, hop int) error
	// PublishToProcess sends a payload only to the specified peers (typically
	// the mothers of a specific process), avoiding O(N²) amplification.
	PublishToProcess(ctx context.Context, topic Topic, payload []byte, peers []string) error
	// RepublishToProcess forwards a payload onward with an explicit hop count,
	// but only to the specified peers.
	RepublishToProcess(ctx context.Context, topic Topic, payload []byte, hop int, peers []string) error
	// SetHandler installs the message handler.
	SetHandler(h Handler)
	// Close shuts the transport down.
	Close() error
}

// HopLimit bounds gossip fan-out; envelopes exceeding it are dropped.
const HopLimit = 4
