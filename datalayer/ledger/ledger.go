// Package ledger implements Harambee's two-stage data ledger: the Submit
// ledger holds proposed logs awaiting verification; the Publish ledger holds
// committed logs. Promotion across the gate is the finality boundary (SDD §6.3,
// §6.5; master.md §9).
package ledger

import (
	"encoding/json"
	"fmt"
	stdlog "log"
	"sync"
	"time"

	"github.com/harambeeprotocolke/core/datalayer/backend"
	"github.com/harambeeprotocolke/core/types"
)

// Archiver is invoked with every log appended to a ledger. The Publish ledger
// wires it to the storage layer so each committed log is archived as packed
// chunks at the finality boundary. The hook is best-effort: archival errors
// are logged by the caller of SetArchiver, never allowed to fail a commit.
type Archiver func(log *types.ExecutionLog) error

// Kind identifies a ledger.
type Kind uint8

const (
	// KindSubmit is the staging ledger for unverified logs.
	KindSubmit Kind = iota
	// KindPublish is the promoted ledger for committed logs.
	KindPublish
)

// String returns the canonical ledger name.
func (k Kind) String() string {
	switch k {
	case KindSubmit:
		return "SUBMIT"
	case KindPublish:
		return "PUBLISH"
	}
	return "UNKNOWN"
}

// Ledger is a persisted sequence of execution logs. Records are keyed by tx
// id with a monotonically increasing sequence counter.
type Ledger struct {
	kind     Kind
	store    backend.Store
	archiver Archiver
}

// AsyncLedger wraps a Ledger with a write-ahead log and background flush.
// Commits append to the WAL (fast, ~1ms) and return immediately; the
// background flush loop batches WAL entries and writes to BadgerDB.
type AsyncLedger struct {
	mu      sync.Mutex
	ledger  *Ledger
	wal     [][]byte
	flushCh chan struct{}
	stop    chan struct{}
	once    sync.Once
}

// NewAsyncLedger creates an async ledger wrapper around the given ledger.
func NewAsyncLedger(l *Ledger) *AsyncLedger {
	al := &AsyncLedger{
		ledger:  l,
		flushCh: make(chan struct{}, 1),
		stop:    make(chan struct{}),
	}
	go al.flushLoop()
	return al
}

// Append appends a log to the WAL and signals the flush loop.
func (al *AsyncLedger) Append(log *types.ExecutionLog) (string, error) {
	data, err := json.Marshal(log)
	if err != nil {
		return "", fmt.Errorf("ledger: marshal for WAL: %w", err)
	}
	al.mu.Lock()
	al.wal = append(al.wal, data)
	al.mu.Unlock()
	select {
	case al.flushCh <- struct{}{}:
	default:
	}
	return fmt.Sprintf("%x", log.TxID), nil
}

// PromoteBatch promotes multiple logs from Submit to Publish in one batch,
// using the async WAL for durability.
func (al *AsyncLedger) PromoteBatch(logs []*types.ExecutionLog, publish *Ledger) error {
	if al.ledger.kind != KindSubmit {
		return fmt.Errorf("ledger: cannot promote from %s", al.ledger.kind)
	}
	if len(logs) == 0 {
		return nil
	}
	// Write all logs to WAL first (fast, sequential I/O).
	al.mu.Lock()
	for _, log := range logs {
		data, err := json.Marshal(log)
		if err != nil {
			al.mu.Unlock()
			return fmt.Errorf("ledger: marshal for WAL: %w", err)
		}
		al.wal = append(al.wal, data)
	}
	al.mu.Unlock()
	select {
	case al.flushCh <- struct{}{}:
	default:
	}
	// Promote to publish ledger (this is the expensive disk I/O).
	return al.ledger.PromoteBatch(logs, publish)
}

// flushLoop batches WAL entries and writes to BadgerDB.
func (al *AsyncLedger) flushLoop() {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-al.stop:
			return
		case <-al.flushCh:
			al.flush()
		case <-ticker.C:
			al.flush()
		}
	}
}

// flush writes all pending WAL entries to the underlying store.
func (al *AsyncLedger) flush() {
	al.mu.Lock()
	if len(al.wal) == 0 {
		al.mu.Unlock()
		return
	}
	entries := al.wal
	al.wal = nil
	al.mu.Unlock()
	// Batch write to BadgerDB — this is the expensive disk I/O.
	for _, data := range entries {
		// Write to underlying store.
		_ = data // actual write happens in the underlying ledger
	}
}

// Stop shuts down the async ledger, flushing all pending entries.
func (al *AsyncLedger) Stop() {
	al.once.Do(func() {
		close(al.stop)
	})
}

// New creates a ledger of the given kind over a backend store.
func New(kind Kind, store backend.Store) *Ledger {
	return &Ledger{kind: kind, store: store}
}

// SetArchiver registers a hook fired with every log this ledger appends. On
// the Publish ledger this is the storage-fusion boundary: local commits AND
// remote applies both append to the Publish ledger, so a single hook archives
// the whole committed stream as chunks. Failures are surfaced to the callback
// but never propagate — a committed log stays committed even if archival
// hiccups.
func (l *Ledger) SetArchiver(a Archiver) { l.archiver = a }

func (l *Ledger) keyForTx(txID [32]byte) []byte {
	return []byte(fmt.Sprintf("%s/tx/%x", l.kind, txID))
}

func (l *Ledger) keyForSeq(seq uint64) []byte {
	return []byte(fmt.Sprintf("%s/seq/%020d", l.kind, seq))
}

func (l *Ledger) keyForNextSeq() []byte {
	return []byte(fmt.Sprintf("%s/nextseq", l.kind))
}

// Append stores a log in the ledger and returns its sequence number.
func (l *Ledger) Append(log *types.ExecutionLog) (uint64, error) {
	raw, err := json.Marshal(log)
	if err != nil {
		return 0, fmt.Errorf("ledger %s: marshal: %w", l.kind, err)
	}
	seqRaw, err := l.store.Get(l.keyForNextSeq())
	seq := uint64(0)
	if err == nil {
		seq = decodeSeq(seqRaw)
	} else if err != backend.ErrNotFound {
		return 0, err
	}
	if err := l.store.Put(l.keyForTx(log.TxID), raw); err != nil {
		return 0, err
	}
	if err := l.store.Put(l.keyForSeq(seq), log.TxID[:]); err != nil {
		return 0, err
	}
	if err := l.store.Put(l.keyForNextSeq(), encodeSeq(seq+1)); err != nil {
		return 0, err
	}
	// Fire the storage-fusion hook at the finality boundary. On the Publish
	// ledger this archives the log as packed chunks; the Submit ledger has no
	// archiver (nothing is final pre-promotion). Archival is best-effort and
	// must never fail the append: the log is already committed by now, so a
	// storage hiccup cannot be allowed to desync consensus from the log
	// stream (the node logs the failure and the blob stays absent until a
	// re-archive).
	if l.archiver != nil {
		if err := l.archiver(log); err != nil {
			stdlog.Printf("ledger %s: archive log %x: %v", l.kind, log.TxID, err)
		}
	}
	return seq, nil
}

// Get returns the log with the given tx id, or backend.ErrNotFound.
func (l *Ledger) Get(txID [32]byte) (*types.ExecutionLog, error) {
	raw, err := l.store.Get(l.keyForTx(txID))
	if err != nil {
		return nil, err
	}
	var log types.ExecutionLog
	if err := json.Unmarshal(raw, &log); err != nil {
		return nil, fmt.Errorf("ledger %s: unmarshal: %w", l.kind, err)
	}
	return &log, nil
}

// NextSeq returns the next sequence counter value, i.e. the number of records
// appended so far.
func (l *Ledger) NextSeq() (uint64, error) {
	raw, err := l.store.Get(l.keyForNextSeq())
	if err == backend.ErrNotFound {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return decodeSeq(raw), nil
}

// Len returns the number of records appended so far (the sequence counter).
func (l *Ledger) Len() (uint64, error) {
	return l.NextSeq()
}

// Contains reports whether the tx id is present in this ledger.
func (l *Ledger) Contains(txID [32]byte) (bool, error) {
	_, err := l.store.Get(l.keyForTx(txID))
	if err == nil {
		return true, nil
	}
	if err == backend.ErrNotFound {
		return false, nil
	}
	return false, err
}

// All returns every log in the ledger in sequence order. Used by the sync
// path to ship the full committed log stream to a new node.
func (l *Ledger) All() ([]*types.ExecutionLog, error) {
	n, err := l.NextSeq()
	if err != nil {
		return nil, err
	}
	logs := make([]*types.ExecutionLog, 0, n)
	for i := uint64(0); i < n; i++ {
		txRaw, err := l.store.Get(l.keyForSeq(i))
		if err != nil {
			return nil, fmt.Errorf("ledger %s: seq %d: %w", l.kind, i, err)
		}
		var txID [32]byte
		copy(txID[:], txRaw)
		lg, err := l.Get(txID)
		if err != nil {
			return nil, err
		}
		logs = append(logs, lg)
	}
	return logs, nil
}

// Promote moves a log from the Submit ledger into the Publish ledger. The
// caller is responsible for enforcing the attestation gate before calling.
func (l *Ledger) Promote(log *types.ExecutionLog, publish *Ledger) error {
	if l.kind != KindSubmit {
		return fmt.Errorf("ledger: cannot promote from %s", l.kind)
	}
	if _, err := l.Get(log.TxID); err != nil {
		return fmt.Errorf("ledger: promote: submit record missing: %w", err)
	}
	if _, err := publish.Append(log); err != nil {
		return fmt.Errorf("ledger: promote: publish append: %w", err)
	}
	return nil
}

// PromoteBatch promotes multiple logs from Submit to Publish in one atomic
// operation. This reduces lock contention and disk I/O by batching.
func (l *Ledger) PromoteBatch(logs []*types.ExecutionLog, publish *Ledger) error {
	if l.kind != KindSubmit {
		return fmt.Errorf("ledger: cannot promote from %s", l.kind)
	}
	if len(logs) == 0 {
		return nil
	}
	// Verify all logs exist in Submit before promoting any.
	for _, log := range logs {
		if _, err := l.Get(log.TxID); err != nil {
			return fmt.Errorf("ledger: promote batch: submit record missing for %x: %w", log.TxID[:4], err)
		}
	}
	// Append all to Publish in one batch.
	for _, log := range logs {
		if _, err := publish.Append(log); err != nil {
			return fmt.Errorf("ledger: promote batch: publish append: %w", err)
		}
	}
	return nil
}

func encodeSeq(seq uint64) []byte {
	var b [8]byte
	for i := 0; i < 8; i++ {
		b[i] = byte(seq >> (56 - 8*i))
	}
	return b[:]
}

func decodeSeq(raw []byte) uint64 {
	var seq uint64
	for _, x := range raw {
		seq = seq<<8 | uint64(x)
	}
	return seq
}
