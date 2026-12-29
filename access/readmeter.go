package access

import (
	"encoding/binary"
	"sort"
	"sync"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/econ"
	"github.com/harambeeprotocolke/core/state/smt"
)

// Read metering (plan W3, invariants I1-I4).
//
// The meter lives at the SERVING node (I1): it counts what this node actually
// proved and returned, never a client's report. A read is identified by a
// RECEIPT — hash(value, proof, root, slot) — so a retried or replayed request
// cannot be billed twice, and a bill that claims a phantom read cannot be
// fabricated without the proof that would have satisfied it (I4).
//
// Nothing here touches consensus (I2): reads produce no log. Usage accumulates
// in memory per epoch and folds into ONE settlement record per node per epoch
// (see FoldEpoch), never one per read.

// ReadReceipt is the billing identity of one served read (I4). Two identical
// (value, proof, root, slot) responses are the same read; anything that
// differs is a different read and may be billed separately.
func ReadReceipt(value []byte, proof smt.Proof, root hash.H256, slot uint64) hash.H256 {
	b := make([]byte, 0, 32+8+len(proof.Key)+len(proof.Value)+32*len(proof.Siblings)+len(value))
	b = append(b, root[:]...)
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], slot)
	b = append(b, s[:]...)
	b = append(b, proof.Key...)
	b = append(b, 0)
	b = append(b, proof.Value...)
	b = append(b, 0)
	for _, sib := range proof.Siblings {
		b = append(b, sib[:]...)
	}
	b = append(b, value...)
	return hash.Sum256(b)
}

// ReadUsage is one caller's usage of one class against one process.
type ReadUsage struct {
	Caller  string `json:"caller"`
	Process string `json:"process"`
	Class   string `json:"class"`
	Reads   uint64 `json:"reads"`
	Fee     uint64 `json:"feeMHB"`
}

// ReadBill is the per-epoch aggregate folded toward settlement: one line per
// process, not per read.
type ReadBill struct {
	Process string `json:"process"`
	Reads   uint64 `json:"reads"`
	Fee     uint64 `json:"feeMHB"`
}

// readMeter is the node-local meter. It is deliberately in memory: reads are
// not consensus facts, and losing a few seconds of counters on a crash is
// cheaper than writing an epoch of read receipts to disk.
type readMeter struct {
	mu    sync.Mutex
	price econ.ReadPrice

	usage map[string]*ReadUsage // caller|process|class
	// receipts dedupes retries (I4). Bounded: a receipt older than the epoch
	// has already been settled and does not need to be remembered forever.
	receipts map[hash.H256]struct{}
	order    []hash.H256
	maxKept  int

	epoch       uint64
	epochBills  map[string]*ReadBill // process → aggregate
	epochReads  uint64
	duplicates  uint64
	chargedRead uint64
}

func newReadMeter(price econ.ReadPrice) *readMeter {
	return &readMeter{
		price:      price,
		usage:      map[string]*ReadUsage{},
		receipts:   map[hash.H256]struct{}{},
		maxKept:    4096,
		epoch:      1,
		epochBills: map[string]*ReadBill{},
	}
}

func usageKey(caller, process string, class econ.ReadClass) string {
	return caller + "|" + process + "|" + class.String()
}

// Meter records one served read. Returns false when the receipt is a
// duplicate (a retry), in which case nothing is billed. fee must already be
// priced by Price for the same class; a hit is 0 but still counts as a read.
func (m *readMeter) Meter(caller, process string, class econ.ReadClass, receipt hash.H256, fee uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, dup := m.receipts[receipt]; dup {
		m.duplicates++
		return false
	}
	m.receipts[receipt] = struct{}{}
	m.order = append(m.order, receipt)
	for len(m.order) > m.maxKept {
		oldest := m.order[0]
		m.order = m.order[1:]
		delete(m.receipts, oldest)
	}

	k := usageKey(caller, process, class)
	u, ok := m.usage[k]
	if !ok {
		u = &ReadUsage{Caller: caller, Process: process, Class: class.String()}
		m.usage[k] = u
	}
	u.Reads++
	u.Fee += fee

	b := m.epochBills[process]
	if b == nil {
		b = &ReadBill{Process: process}
		m.epochBills[process] = b
	}
	b.Reads++
	b.Fee += fee
	m.epochReads++
	m.chargedRead++
	return true
}

// RecordHit counts a served CACHE HIT (plan 3.3.4). A hit proves nothing and
// costs nothing, so it has no receipt and no fee — billing it would tax the
// cheapest path the node has. It still appears in usage, because a serving node
// that hides its hits is a node that can serve unlimited free reads unnoticed.
func (m *readMeter) RecordHit(caller, process string, nbytes int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	class := econ.ReadStateHit
	k := usageKey(caller, process, class)
	u, ok := m.usage[k]
	if !ok {
		u = &ReadUsage{Caller: caller, Process: process, Class: class.String()}
		m.usage[k] = u
	}
	u.Reads++
	// Fee stays zero: a hit is free. The bytes are not billed but the count is
	// what an operator watches for abuse.
	_ = nbytes
	m.epochReads++
}

// Price returns the table this meter was built with.
func (m *readMeter) Price() econ.ReadPrice {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.price
}

// Snapshot returns a deterministic copy of per-caller usage.
func (m *readMeter) Snapshot() []ReadUsage {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ReadUsage, 0, len(m.usage))
	for _, u := range m.usage {
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Caller != out[j].Caller {
			return out[i].Caller < out[j].Caller
		}
		if out[i].Process != out[j].Process {
			return out[i].Process < out[j].Process
		}
		return out[i].Class < out[j].Class
	})
	return out
}

// Duplicates reports how many retried reads were suppressed.
func (m *readMeter) Duplicates() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.duplicates
}

// HasReceipt reports whether this node already served this response receipt.
// A retry/replay of the same read must not be reserved or billed again.
func (m *readMeter) HasReceipt(receipt hash.H256) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, dup := m.receipts[receipt]
	return dup
}

// FoldEpoch hands the epoch's aggregate to fold EXACTLY once, as one bill per
// process (I2: no per-read settlement). fold returns false to leave the epoch
// open (e.g. settlement unavailable), which makes the call idempotent.
func (m *readMeter) FoldEpoch(fold func(epoch uint64, bills []ReadBill) bool) (uint64, []ReadBill, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	bills := make([]ReadBill, 0, len(m.epochBills))
	for _, b := range m.epochBills {
		bills = append(bills, *b)
	}
	sort.Slice(bills, func(i, j int) bool { return bills[i].Process < bills[j].Process })
	if len(bills) == 0 {
		return m.epoch, nil, false
	}
	if fold != nil && !fold(m.epoch, bills) {
		return m.epoch, bills, false
	}
	epoch := m.epoch
	m.epoch++
	m.epochBills = map[string]*ReadBill{}
	m.epochReads = 0
	return epoch, bills, true
}
