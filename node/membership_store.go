package node

import (
	"encoding/json"
	"log"
	"time"

	"github.com/harambeeprotocolke/core/types"
)

// Membership durability (SDD §9.2). Membership growth is NOT part of the log
// stream: AddMother/RemoveMother/UpdateProcessMothers mutate the registry
// locally, and checkpoints only capture the record at apply boundaries. A
// crash between a mutation and the next applied log therefore used to lose
// the change — observed live in two shapes: a simultaneous restart collapsed
// every mother set to its founding value, and the gateway process's applied
// slot sat at 3 while its mother set grew, so its latest checkpoint carried a
// stale set.
//
// The engine's MembershipHook fires under the registry lock on every
// membership mutation; this file writes the record through to the node's KV
// backend at that moment. Boot then prefers the write-through record over the
// apply-boundary checkpoint fallback (reassertMembershipFromCheckpoints).
// The record is small (primary + <32 mother entries) and written once per
// mutation, not per log.

// membershipStorePrefix namespaces write-through membership records apart
// from checkpoints ("ckpt/…"), convergence sets ("set/…") and the ledgers.
const membershipStorePrefix = "membership/"

// membershipRecord is the durable membership fact set for one process. Slot
// is the process's applied-slot counter at the moment of the write, kept for
// diagnostics and for comparing freshness with a checkpoint if a sidecar is
// ever found stale.
type membershipRecord struct {
	Primary string   `json:"primary"`
	Mothers []string `json:"mothers"`
	Slot    uint64   `json:"slot"`
	At      int64    `json:"at"`
}

// wireMembershipPersistence installs the engine hook that writes membership
// changes through to the KV backend. Called once from New before the boot
// re-assertion, so the boot re-assertion itself also rewrites any record that
// only existed in a checkpoint.
func (n *Node) wireMembershipPersistence() {
	if n.Engine == nil {
		return
	}
	n.Engine.MembershipHook = n.persistMembership
}

// persistMembership is the engine's MembershipHook. It must not call back into
// the engine: the hook runs while the engine's registry lock is held.
func (n *Node) persistMembership(processID string, acct types.Process, appliedSlot uint64) {
	if n == nil || n.store == nil || len(acct.Mothers) == 0 {
		return
	}
	rec := membershipRecord{
		Primary: acct.PrimaryMother,
		Mothers: append([]string(nil), acct.Mothers...),
		Slot:    appliedSlot,
		At:      time.Now().Unix(),
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		log.Printf("node %s: encode membership for %s: %v", n.ID, processID, err)
		return
	}
	if err := n.store.Put(membershipStoreKey(processID), raw); err != nil {
		log.Printf("node %s: persist membership for %s: %v", n.ID, processID, err)
	}
}

// loadMembership reads the write-through record for a process. ok is false
// when no usable record exists (never written, unreadable, or empty set), in
// which case boot falls back to the latest checkpoint account.
func (n *Node) loadMembership(processID string) (membershipRecord, bool) {
	if n == nil || n.store == nil {
		return membershipRecord{}, false
	}
	raw, err := n.store.Get(membershipStoreKey(processID))
	if err != nil || len(raw) == 0 {
		return membershipRecord{}, false
	}
	var rec membershipRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		log.Printf("node %s: decode membership for %s: %v", n.ID, processID, err)
		return membershipRecord{}, false
	}
	if len(rec.Mothers) == 0 || len(rec.Mothers) > 32 {
		return membershipRecord{}, false
	}
	return rec, true
}

func membershipStoreKey(processID string) []byte {
	return []byte(membershipStorePrefix + processID)
}
