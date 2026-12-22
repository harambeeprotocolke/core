// Package types error catalog (SDD v3.0 §26.1): the protocol's canonical
// sentinel errors. The catalog is the authoritative naming; every package
// returns these (wrapped) so callers can distinguish failure classes without
// string-matching.
package types

import "errors"

var (
	// ErrChildrenRange: children not in [0,10].
	ErrChildrenRange = errors.New("types: children dial outside 0..10")
	// ErrMotherTargetRange: motherTarget outside 1..32 (motherTarget < 1 is meaningless —
	// a blob must be held somewhere).
	ErrMotherTargetRange = errors.New("types: mothers outside 1..32")
	// ErrCriticalMustBePermanent: a Critical-priority transaction requires a
	// Permanent storage term (regulated data must outlive the write).
	ErrCriticalMustBePermanent = errors.New("types: critical priority requires permanent storage")
	// ErrTankEmpty: the process's reverse-gas tank cannot cover the fee (the
	// process suspends until topped up — the user is never charged, I-GAS-1).
	ErrTankEmpty = errors.New("types: process gas tank insufficient for fee")
	// ErrNoAttribute: the credential attests no such attribute (selective
	// disclosure, §11.3).
	ErrNoAttribute = errors.New("types: credential has no such attribute")
	// ErrChildrenTooFew: a DApp-declared children floor is not met (I-DAPP-1:
	// the protocol verifies credentials; the DApp decides acceptance).
	ErrChildrenTooFew = errors.New("types: process children below DApp floor")
	// ErrTxStale: a read is rejected as stale by the client (anti-rollback
	// freshness gate, §12.3).
	ErrTxStale = errors.New("types: read rejected as stale")
	// ErrNoHealthyHolder: no healthy mother holder remains to re-replicate
	// a chunk from (the Healer cannot heal, §9.3).
	ErrNoHealthyHolder = errors.New("types: no healthy mother holder to re-replicate from")
	// ErrCallDepthExceeded: an inter-process call tree exceeded the depth
	// bound (I-IPC-1, default 16) — the tree is rejected whole.
	ErrCallDepthExceeded = errors.New("types: inter-process call depth exceeded")
	// ErrReentrantCall: a process was re-entered while on the call stack
	// (I-IPC-2 cycle reject) — a sync call tree may not re-enter a caller.
	ErrReentrantCall = errors.New("types: reentrant inter-process call rejected")
	// ErrParentLogMissing: an inter-process message's parent log is not
	// committed on this node (SDD §17 admission — the message's attestation
	// cannot be verified).
	ErrParentLogMissing = errors.New("types: inter-process message parent log missing")
	// ErrIPCMismatch: an inter-process message does not match its parent
	// log's emitted set (a forged or tampered message — SDD §17 admission).
	ErrIPCMismatch = errors.New("types: inter-process message does not match its parent log")
	// ErrProcessExpired: a message is submitted to a process whose TTL has
	// passed. The process is permanently deleted.
	ErrProcessExpired = errors.New("types: process TTL expired, permanently deleted")
	// ErrProcessSuspended: a message is submitted to a suspended process
	// (gas tank empty, FeePolicy != SenderPays). The owner must top up
	// to resume.
	ErrProcessSuspended = errors.New("types: process suspended, gas tank empty")
	// ErrInsufficientSenderBalance: a SenderPays or Split message is submitted
	// but the sender's wallet cannot cover the fee.
	ErrInsufficientSenderBalance = errors.New("types: sender balance insufficient for fee")
	// ErrFeeSplitTooLarge: FeeSplit exceeds 100 in a Spawn or setfeepolicy.
	ErrFeeSplitTooLarge = errors.New("types: fee split ratio exceeds 100")
)
