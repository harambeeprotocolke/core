package state

import "errors"

// ErrLockTimeout is returned when a per-key lock cannot be acquired in
// time; the caller re-queues the transaction (I-LOCK-2, SDD §26.1).
var ErrLockTimeout = errors.New("state: per-key lock timeout")

// ErrUnknownProcess is returned when applying a diff to an unknown process.
var ErrUnknownProcess = errors.New("state: unknown process")

// ErrUnknownKey is returned when a state proof is requested for a key the
// process does not hold.
var ErrUnknownKey = errors.New("state: unknown key")
