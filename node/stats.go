// Package node implements the Harambee mesh node.
// This file implements node stats tracking for the explorer (SDD §23).
package node

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// NodeStats holds live statistics about a node. The explorer polls /api/v1/stats
// to render the network dashboard.
type NodeStats struct {
	// Identity
	NodeID    string `json:"nodeId"`
	Name      string `json:"name"`
	URL       string `json:"url"`
	PublicURL string `json:"publicUrl"` // internet-reachable: domain or public IP
	Role      string `json:"role"`      // "full" / "lite" / "gateway"

	// Chain
	ChainHeight int64  `json:"chainHeight"`
	ChainRoot   string `json:"chainRoot"`

	// Processes
	Processes        int `json:"processes"`
	PrimaryMothers   int `json:"primaryMothers"`
	SecondaryMothers int `json:"secondaryMothers"`

	// Storage
	StorageGB      float64 `json:"storageGb"`
	StorageLimitGB float64 `json:"storageLimitGb"`

	// Transactions
	TransactionsProcessed int64   `json:"transactionsProcessed"`
	TransactionsPerSecond float64 `json:"transactionsPerSecond"`
	TransactionsPending   int     `json:"transactionsPending"`
	TransactionsFailed    int64   `json:"transactionsFailed"`
	PeakTps               float64 `json:"peakTps"`

	// Messages
	MessagesReceived  int64 `json:"messagesReceived"`
	MessagesCommitted int64 `json:"messagesCommitted"`
	MessagesGossiped  int64 `json:"messagesGossiped"`
	MessagesFailed    int64 `json:"messagesFailed"`

	// Mempool
	MempoolDepth         int     `json:"mempoolDepth"`
	MempoolHighWatermark int     `json:"mempoolHighWatermark"`
	BatchSize            float64 `json:"batchSize"`
	BatchLatencyMs       float64 `json:"batchLatencyMs"`
	BatchesPerSecond     float64 `json:"batchesPerSecond"`

	// Network
	Peers               int     `json:"peers"`
	Mothers             int     `json:"mothers"`
	GossipBandwidthKBps float64 `json:"gossipBandwidthKBps"`
	ApiBandwidthKBps    float64 `json:"apiBandwidthKBps"`

	// Rewards
	RewardBalance     uint64  `json:"rewardBalance"`
	RewardEarnedTotal uint64  `json:"rewardEarnedTotal"`
	RewardSpentTotal  uint64  `json:"rewardSpentTotal"`
	RewardRate        float64 `json:"rewardRate"` // HB per hour

	// Gateway (phone gateways only)
	GatewayServes       int64   `json:"gatewayServes,omitempty"`
	GatewayEarnings     uint64  `json:"gatewayEarnings,omitempty"`
	GatewayLatencyMs    float64 `json:"gatewayLatencyMs,omitempty"`
	GatewayCacheHitRate float64 `json:"gatewayCacheHitRate,omitempty"`

	// Consensus
	SlotsGranted      int64   `json:"slotsGranted"`
	SlotsVoided       int64   `json:"slotsVoided"`
	ChildrenAttested  int64   `json:"childrenAttested"`
	ConflictsDetected int64   `json:"conflictsDetected"`
	ConvergenceRate   float64 `json:"convergenceRate"`

	// Auto-Scale
	ScaleUpCount           int   `json:"scaleUpCount"`
	ScaleDownCount         int   `json:"scaleDownCount"`
	LastScaleTime          int64 `json:"lastScaleTime"`
	ScaleCooldownRemaining int64 `json:"scaleCooldownRemaining"`

	// Health
	Uptime          int64   `json:"uptime"`
	CpuUsagePercent float64 `json:"cpuUsagePercent"`
	MemoryUsageMB   float64 `json:"memoryUsageMB"`
	Goroutines      int     `json:"goroutines"`

	// Timestamp
	Timestamp int64 `json:"timestamp"`
}

// StatsHistory is a ring buffer of stats snapshots for charting.
type StatsHistory struct {
	mu        sync.RWMutex
	snapshots []StatsSnapshot
	maxSize   int
}

// StatsSnapshot is a single point-in-time stats capture.
type StatsSnapshot struct {
	Timestamp int64     `json:"timestamp"`
	Stats     NodeStats `json:"stats"`
}

// NewStatsHistory creates a stats history with the given max size.
func NewStatsHistory(maxSize int) *StatsHistory {
	if maxSize <= 0 {
		maxSize = 1000
	}
	return &StatsHistory{
		snapshots: make([]StatsSnapshot, 0, maxSize),
		maxSize:   maxSize,
	}
}

// Record adds a snapshot to the history. Drops the oldest if full.
func (h *StatsHistory) Record(stats NodeStats) {
	h.mu.Lock()
	defer h.mu.Unlock()
	snap := StatsSnapshot{
		Timestamp: time.Now().Unix(),
		Stats:     stats,
	}
	if len(h.snapshots) >= h.maxSize {
		// Drop oldest.
		h.snapshots = h.snapshots[1:]
	}
	h.snapshots = append(h.snapshots, snap)
}

// Recent returns the last n snapshots. If n <= 0, returns all.
func (h *StatsHistory) Recent(n int) []StatsSnapshot {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if n <= 0 || n > len(h.snapshots) {
		n = len(h.snapshots)
	}
	out := make([]StatsSnapshot, n)
	copy(out, h.snapshots[len(h.snapshots)-n:])
	return out
}

// StatsAccumulator tracks running counters for a node.
type StatsAccumulator struct {
	mu sync.Mutex

	startTime time.Time

	// Transaction counters
	transactionsProcessed int64
	transactionsFailed    int64
	transactionsPending   int

	// Message counters
	messagesReceived  int64
	messagesCommitted int64
	messagesGossiped  int64
	messagesFailed    int64

	// Consensus counters
	slotsGranted      int64
	slotsVoided       int64
	childrenAttested  int64
	conflictsDetected int64

	// TPS tracking
	tpsWindow   []int64 // timestamps of recent commits
	tpsCount    int64
	peakTps     float64
	lastTpsCalc time.Time

	// Mempool tracking
	mempoolHighWatermark int

	// Auto-scale tracking
	scaleUpCount   int
	scaleDownCount int
	lastScaleTime  int64
}

// NewStatsAccumulator creates a new accumulator.
func NewStatsAccumulator() *StatsAccumulator {
	return &StatsAccumulator{
		startTime:   time.Now(),
		tpsWindow:   make([]int64, 0, 100),
		lastTpsCalc: time.Now(),
	}
}

// RecordCommit records a committed transaction.
func (a *StatsAccumulator) RecordCommit() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.transactionsProcessed++
	a.messagesCommitted++
	now := time.Now().UnixMilli()
	a.tpsWindow = append(a.tpsWindow, now)
	// Keep only last 10 seconds of commits for TPS calculation.
	cutoff := now - 10000
	i := 0
	for i < len(a.tpsWindow) && a.tpsWindow[i] < cutoff {
		i++
	}
	a.tpsWindow = a.tpsWindow[i:]
}

// RecordFailure records a failed transaction.
func (a *StatsAccumulator) RecordFailure() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.transactionsFailed++
	a.messagesFailed++
}

// RecordReceive records a received message.
func (a *StatsAccumulator) RecordReceive() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.messagesReceived++
}

// RecordGossip records a gossiped message.
func (a *StatsAccumulator) RecordGossip() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.messagesGossiped++
}

// RecordSlotGrant records a slot grant.
func (a *StatsAccumulator) RecordSlotGrant() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.slotsGranted++
}

// RecordSlotVoid records a slot void.
func (a *StatsAccumulator) RecordSlotVoid() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.slotsVoided++
}

// RecordAttestation records a child attestation.
func (a *StatsAccumulator) RecordAttestation() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.childrenAttested++
}

// RecordConflict records a conflict detection.
func (a *StatsAccumulator) RecordConflict() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.conflictsDetected++
}

// SetPending sets the current mempool pending count.
func (a *StatsAccumulator) SetPending(n int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.transactionsPending = n
	if n > a.mempoolHighWatermark {
		a.mempoolHighWatermark = n
	}
}

// RecordScaleUp records a scale-up event.
func (a *StatsAccumulator) RecordScaleUp() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.scaleUpCount++
	a.lastScaleTime = time.Now().Unix()
}

// RecordScaleDown records a scale-down event.
func (a *StatsAccumulator) RecordScaleDown() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.scaleDownCount++
	a.lastScaleTime = time.Now().Unix()
}

// Snapshot returns the current accumulated stats as a NodeStats.
func (a *StatsAccumulator) Snapshot() NodeStats {
	a.mu.Lock()
	defer a.mu.Unlock()

	var tps float64
	now := time.Now()
	if !a.lastTpsCalc.IsZero() {
		elapsed := now.Sub(a.lastTpsCalc).Seconds()
		if elapsed > 0 {
			tps = float64(len(a.tpsWindow)) / elapsed
			if tps > a.peakTps {
				a.peakTps = tps
			}
		}
	}

	return NodeStats{
		TransactionsProcessed: a.transactionsProcessed,
		TransactionsPending:   a.transactionsPending,
		TransactionsFailed:    a.transactionsFailed,
		TransactionsPerSecond: tps,
		PeakTps:               a.peakTps,
		MessagesReceived:      a.messagesReceived,
		MessagesCommitted:     a.messagesCommitted,
		MessagesGossiped:      a.messagesGossiped,
		MessagesFailed:        a.messagesFailed,
		MempoolHighWatermark:  a.mempoolHighWatermark,
		SlotsGranted:          a.slotsGranted,
		SlotsVoided:           a.slotsVoided,
		ChildrenAttested:      a.childrenAttested,
		ConflictsDetected:     a.conflictsDetected,
		ScaleUpCount:          a.scaleUpCount,
		ScaleDownCount:        a.scaleDownCount,
		LastScaleTime:         a.lastScaleTime,
		Uptime:                int64(now.Sub(a.startTime).Seconds()),
		Timestamp:             now.Unix(),
	}
}

// RecentTx is a single committed transaction for the explorer's transaction list.
type RecentTx struct {
	ID        string `json:"id"`
	Process   string `json:"process"`
	Sender    string `json:"sender"`
	Data      string `json:"data"`
	Slot      uint64 `json:"slot"`
	Fee       uint64 `json:"fee"`
	Timestamp int64  `json:"timestamp"`
	Failed    bool   `json:"failed,omitempty"` // dev-error outcome (fee burned)
	Error     string `json:"error,omitempty"`  // terminal execution error, returned to the sender
	// Executor is the committing mother's identity prefix — under batch-
	// parallel execution several mothers commit slots of one process, so
	// the executor is per-tx (the explorer / tests read it to PROVE
	// delegation).
	Executor string `json:"executor,omitempty"`
}

// RecordTx adds a transaction to the ring buffer. Called from CommitHook.
func (n *Node) RecordTx(tx RecentTx) {
	n.recentTxsMu.Lock()
	defer n.recentTxsMu.Unlock()
	n.recentTxs = append(n.recentTxs, tx)
	if len(n.recentTxs) > 500 {
		n.recentTxs = n.recentTxs[len(n.recentTxs)-500:]
	}
}

// RecentTxs returns the last n transactions.
func (n *Node) RecentTxs(count int) []RecentTx {
	n.recentTxsMu.Lock()
	defer n.recentTxsMu.Unlock()
	if count <= 0 || count > len(n.recentTxs) {
		count = len(n.recentTxs)
	}
	out := make([]RecentTx, count)
	copy(out, n.recentTxs[len(n.recentTxs)-count:])
	// Reverse to show newest first.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// NodeStatsMethods provides Stats() and StatsHistory() methods for the Node.
// These are embedded into the Node struct to provide stats access.
type NodeStatsMethods struct {
	accumulator *StatsAccumulator
	history     *StatsHistory
}

// NewNodeStatsMethods creates stats methods for a node.
func NewNodeStatsMethods() *NodeStatsMethods {
	return &NodeStatsMethods{
		accumulator: NewStatsAccumulator(),
		history:     NewStatsHistory(2880),
	}
}

// Stats returns the current node statistics.
func (m *NodeStatsMethods) Stats() NodeStats {
	return m.accumulator.Snapshot()
}

// StatsHistory returns the stats history for charting.
func (m *NodeStatsMethods) StatsHistory() *StatsHistory {
	return m.history
}

// RecordStats takes a snapshot and records it in history.
func (m *NodeStatsMethods) RecordStats() {
	stats := m.accumulator.Snapshot()
	m.history.Record(stats)
}

// ExplorerStats returns the node statistics the explorer dashboard renders:
// the accumulator's counters enriched with identity, chain height, process
// counts, storage, mempool depth, peers and reward balance.
//
// This is the single source of truth for GET /api/v1/stats (both the core and
// CLI stress mounts) and for the history snapshots the charts read. The
// enrichment used to live inline in the HTTP handler, so anything else
// recording stats — like the history loop — wrote a bare counter blob with no
// name and a chain height of 0.
func (n *Node) ExplorerStats() NodeStats {
	stats := n.Stats()
	stats.NodeID = n.NodeID()
	stats.Name = n.ID
	if n.t != nil { // nil in tests that build a bare Node for stats
		stats.URL = n.Address()
	}
	stats.PublicURL = n.PublicURL()
	stats.Role = "full"
	stats.ChainRoot = fmt.Sprintf("%x", n.Engine.ChainRoot())

	nodeID := n.NodeID()
	procs := n.Engine.Processes()
	var totalHeight int64
	for _, pid := range procs {
		totalHeight += int64(n.Engine.AppliedSlot(pid))
	}
	stats.ChainHeight = totalHeight
	stats.Processes = len(procs)

	var totalKeys int
	for _, pid := range procs {
		if p, ok := n.Engine.GetProcess(pid); ok {
			if len(p.Mothers) > 0 && p.Mothers[0] == nodeID {
				stats.PrimaryMothers++
			} else if len(p.Mothers) > 0 {
				stats.SecondaryMothers++
			}
		}
		if st, ok := n.Engine.State(pid); ok {
			totalKeys += len(st)
		}
	}
	// Rough estimate: ~1KB per key average.
	stats.StorageGB = float64(totalKeys) * 1024 / (1024 * 1024 * 1024)
	stats.StorageLimitGB = 10.0

	stats.MempoolDepth = n.Mempool.Len()
	// Peers: DISTINCT node identities, not raw URLs — the same peer can be
	// reachable under its public URL and its container address.
	if n.t != nil { // peer identities come from the transport
		stats.Peers = n.PeerIdentityCount()
	}
	if rewards := n.Engine.HBBalance(n.Keys.Address()); rewards != nil {
		stats.RewardBalance = rewards.Uint64()
	}
	return stats
}

// StatsHistoryInterval is how often the node appends a snapshot to the
// explorer's chart history. The explorer is a dashboard, not a feed: 5s is
// fresh enough for charts, and anything needing live values calls
// /api/v1/stats directly. 2880 slots × 5s keeps roughly four hours.
var StatsHistoryInterval = 5 * time.Second

// statsHistoryLoop fills the history ring buffer the explorer charts read.
//
// Before this loop existed, RecordStats had no caller, so
// GET /api/v1/stats/history always returned an empty list and every sparkline
// rendered "No data". The first snapshot is taken immediately so a fresh node
// charts its current value instead of waiting a full interval.
func (n *Node) statsHistoryLoop(ctx context.Context) {
	record := func() {
		n.StatsHistory().Record(n.ExplorerStats())
	}
	record()
	ticker := time.NewTicker(StatsHistoryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.stop:
			return
		case <-ticker.C:
			record()
		}
	}
}
