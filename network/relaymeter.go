package network

// relaymeter.go — the relay incentive (SDD §17 economics).
//
// Reachability is not free: a relay spends its bandwidth carrying browser
// traffic for NATed peers. If relaying is unpaid charity, the mesh's public
// edge is whatever nobody turned off — an outage waiting to happen. If it is
// PAID, every public-IP operator on Earth has a standing reason to run a
// relay, and reachability becomes a service the network buys from itself in
// HB — no vendor, no VPS, no charity.
//
// The loop (all through the chain, no trusted middleman):
//
//   1. A browser fetches https://<relay>/gw/<node_id>/…  → relay METERs the
//      request (count + bytes) against that tunnelled node.
//   2. The relay exposes the meter at GET /gw/meter (per-node usage, the
//      fee schedule, the relay's wallet address, and its epoch length).
//   3. The tunnelled node's supervisor polls /gw/meter every epoch and pays
//      the accrued fee with a normal `transfer <relay_wallet> <due>` tx to
//      the hb token process — settlement the whole mesh can audit
//      (/api/v1/state/hb), then reports the txid back (POST /gw/paid).
//   4. Free-loading is cut off: a node whose debt exceeds the grace window
//      gets 503 from /gw/… until it settles. (Honest nodes pay
//      automatically; the cutoff only bites defaulters.)

import (
	"net/http"
	"sort"
	"sync"
	"time"
)

// Relay fee schedule (planck; 1 HB = 1e18 planck by hb convention).
// Priced so a browser page-load (~30 requests, ~1 MB) costs a fraction of a
// cent-equivalent of HB — cheap enough to be invisible, real enough to cover
// a home line's traffic.
const (
	// RelayFeePerRequest charges per relayed HTTP request (the scarce thing
	// is the relay's connection handling, not idle bandwidth).
	RelayFeePerRequest uint64 = 1_000_000_000_000_000 // 0.001 HB
	// RelayFeePerMB charges per megabyte of relayed request bodies.
	RelayFeePerMB uint64 = 5_000_000_000_000_000 // 0.005 HB
	// relayMB is bytes per megabyte (integer divisor).
	relayMB uint64 = 1 << 20
	// RelaySettlementEpoch is how often tunnelled nodes settle their meter.
	RelaySettlementEpoch = 10 * time.Minute
	// RelayGraceEpochs is how many epochs of unpaid debt a tunnelled node
	// may accumulate before the relay cuts it off.
	RelayGraceEpochs = 3
	// relayNodeIdleEvict is how long an inactive tunnelled node's meter is
	// kept before eviction (bounds memory against nodeID spam).
	relayNodeIdleEvict = time.Hour
)

// RelayUsage is one tunnelled node's metered consumption.
type RelayUsage struct {
	NodeID   string `json:"node_id"`
	Requests uint64 `json:"requests"`
	Bytes    uint64 `json:"bytes"`
	FeeDue   uint64 `json:"fee_due"`
	LastSeen int64  `json:"last_seen_unix"`
	LastPaid int64  `json:"last_paid_unix"` // 0 = never paid
	CutOff   bool   `json:"cut_off"`        // debt exceeded the grace window
}

// relayMeter accumulates per-node usage on a relay.
type relayMeter struct {
	mu     sync.Mutex
	usage  map[string]*relayUsageAcc
	wallet string // the relay operator's hb wallet address
}

type relayUsageAcc struct {
	firstSeen time.Time // first metered request — grace anchor for never-payers
	requests  uint64
	bytes     uint64
	lastSeen  time.Time
	lastPaid  time.Time // zero = never
}

func newRelayMeter(wallet string) *relayMeter {
	return &relayMeter{usage: map[string]*relayUsageAcc{}, wallet: wallet}
}

// Meter records one relayed request for nodeID (bytes = request body size).
func (m *relayMeter) Meter(nodeID string, bytes int64) {
	if nodeID == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	acc := m.usage[nodeID]
	if acc == nil {
		// Lazy eviction sweep on first-contact (amortized, bounded work).
		if len(m.usage) > 4096 {
			now := time.Now()
			for k, a := range m.usage {
				if now.Sub(a.lastSeen) > relayNodeIdleEvict {
					delete(m.usage, k)
				}
			}
		}
		acc = &relayUsageAcc{firstSeen: time.Now()}
		m.usage[nodeID] = acc
	}
	acc.requests++
	if bytes > 0 {
		acc.bytes += uint64(bytes)
	}
	acc.lastSeen = time.Now()
}

// MarkPaid records a settlement for nodeID (the txid is chain-auditable via
// the hb state; the relay keeps only the timestamp for grace accounting).
func (m *relayMeter) MarkPaid(nodeID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if acc := m.usage[nodeID]; acc != nil {
		acc.lastPaid = time.Now()
	}
}

// SettledDue is the fee currently owed for nodeID, and whether the node is
// beyond its grace window (unpaid debt older than RelayGraceEpochs).
//
// Grace anchors: a node that has NEVER paid runs its grace from its FIRST
// metered request (an active freeloader cannot outrun the cutoff by staying
// chatty); a node that HAS paid runs it from its last payment. Either way
// the payer's epoch (10 min) is well inside the grace (30 min), so honest
// nodes never see a 503.
func (m *relayMeter) SettledDue(nodeID string) (due uint64, cutOff bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	acc := m.usage[nodeID]
	if acc == nil {
		return 0, false
	}
	due = relayFee(acc.requests, acc.bytes)
	if !acc.lastPaid.IsZero() {
		if time.Since(acc.lastPaid) < RelaySettlementEpoch {
			return 0, false // fresh payment — clean slate until next epoch
		}
		cutOff = time.Since(acc.lastPaid) > RelayGraceEpochs*RelaySettlementEpoch
		return due, cutOff
	}
	// Never paid: grace runs from first contact.
	cutOff = time.Since(acc.firstSeen) > RelayGraceEpochs*RelaySettlementEpoch
	return due, cutOff
}

// relayFee computes the HB due for the given usage totals.
func relayFee(requests, bytes uint64) uint64 {
	return requests*RelayFeePerRequest + (bytes/relayMB)*RelayFeePerMB
}

// Snapshot returns the full meter, cut-off flags applied, worst debt first.
func (m *relayMeter) Snapshot() []RelayUsage {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]RelayUsage, 0, len(m.usage))
	for nodeID, acc := range m.usage {
		due := relayFee(acc.requests, acc.bytes)
		cut := false
		if !acc.lastPaid.IsZero() {
			if time.Since(acc.lastPaid) < RelaySettlementEpoch {
				due = 0 // fresh payment — clean slate until next epoch
			} else {
				cut = time.Since(acc.lastPaid) > RelayGraceEpochs*RelaySettlementEpoch
			}
		} else {
			cut = time.Since(acc.firstSeen) > RelayGraceEpochs*RelaySettlementEpoch
		}
		u := RelayUsage{
			NodeID:   nodeID,
			Requests: acc.requests,
			Bytes:    acc.bytes,
			FeeDue:   due,
			CutOff:   cut,
		}
		if !acc.lastSeen.IsZero() {
			u.LastSeen = acc.lastSeen.Unix()
		}
		if !acc.lastPaid.IsZero() {
			u.LastPaid = acc.lastPaid.Unix()
		}
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FeeDue > out[j].FeeDue })
	return out
}

// Wallet returns the relay operator's hb wallet address.
func (m *relayMeter) Wallet() string { return m.wallet }

// HandleRelayMeter serves GET /gw/meter — the tunnelled nodes' payment
// oracle (step 2 of the loop).
func HandleRelayMeter(m *relayMeter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"wallet":  m.Wallet(),
			"epoch":   int64(RelaySettlementEpoch / time.Second),
			"per_req": RelayFeePerRequest,
			"per_mb":  RelayFeePerMB,
			"usage":   m.Snapshot(),
		})
	}
}

// HandleRelayPaid serves POST /gw/paid?node=<id> — the tunnelled node
// reports its settlement txid (step 3b). The chain is the evidence; this
// timestamp starts the next grace window.
func HandleRelayPaid(m *relayMeter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		nodeID := r.URL.Query().Get("node")
		if nodeID == "" {
			http.Error(w, "missing node", http.StatusBadRequest)
			return
		}
		m.MarkPaid(nodeID)
		writeJSON(w, map[string]any{"ok": true})
	}
}
