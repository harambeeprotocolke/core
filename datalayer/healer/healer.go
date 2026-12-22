// Package healer implements the mother-holder health side of SDD §10.3:
// a Monitor that records the outcome of storage challenges per blob and
// decides which holders are currently healthy, which recently failed, and
// which need a fresh probe. The node's self-healing loop (I-HEAL-1) feeds
// it from live challenge results and uses it to restore a blob's mother
// count when a designated holder fails.
//
// The state is node-local observation (a node only trusts its own
// challenges), but the decisions it feeds — who is designated, who is a
// replacement candidate — are all deterministic chain facts, so every node
// derives the same holder sets (I-REP-1).
package healer

import (
	"sort"
	"sync"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
)

// DefaultTTL is how long a successful challenge keeps a holder counted as
// healthy before it needs a fresh probe.
const DefaultTTL = 30 * time.Second

// Monitor tracks each blob's mother-holder health from storage challenges:
// a holder verified within the TTL is healthy; a holder that failed within
// the cooldown is assumed down and is not re-probed until the cooldown
// lapses (a dead node is not hammered every pass); anything else needs a
// fresh probe.
type Monitor struct {
	mu       sync.Mutex
	verified map[hash.H256]map[hash.H256]time.Time // root → holder → verifiedAt
	failed   map[hash.H256]map[hash.H256]time.Time // root → holder → failedAt
	ttl      time.Duration
	cooldown time.Duration
}

// NewMonitor creates a monitor. ttl <= 0 selects DefaultTTL; cooldown <= 0
// selects 3× the TTL.
func NewMonitor(ttl, cooldown time.Duration) *Monitor {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	if cooldown <= 0 {
		cooldown = 3 * ttl
	}
	return &Monitor{
		verified: map[hash.H256]map[hash.H256]time.Time{},
		failed:   map[hash.H256]map[hash.H256]time.Time{},
		ttl:      ttl,
		cooldown: cooldown,
	}
}

// RecordVerified marks a holder as having just proved a blob. A fresh
// verification clears any prior failure (the holder is back).
func (m *Monitor) RecordVerified(root, holder hash.H256) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.verified[root] == nil {
		m.verified[root] = map[hash.H256]time.Time{}
	}
	m.verified[root][holder] = time.Now()
	delete(m.failed[root], holder)
}

// RecordFailed marks a holder as having failed to prove a blob. A failure
// revokes the holder's health until a later probe succeeds.
func (m *Monitor) RecordFailed(root, holder hash.H256) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failed[root] == nil {
		m.failed[root] = map[hash.H256]time.Time{}
	}
	m.failed[root][holder] = time.Now()
	delete(m.verified[root], holder)
}

// Holders lists every holder recorded for the blob — designated holders and
// replacement holders the healer has assigned — sorted for determinism.
func (m *Monitor) Holders(root hash.H256) []hash.H256 {
	m.mu.Lock()
	defer m.mu.Unlock()
	seen := map[hash.H256]struct{}{}
	for h := range m.verified[root] {
		seen[h] = struct{}{}
	}
	for h := range m.failed[root] {
		seen[h] = struct{}{}
	}
	out := make([]hash.H256, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return string(out[i][:]) < string(out[j][:]) })
	return out
}

// Known reports whether the holder has any recorded state for the blob.
func (m *Monitor) Known(root, holder hash.H256) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.verified[root][holder]; ok {
		return true
	}
	if _, ok := m.failed[root][holder]; ok {
		return true
	}
	return false
}

// Healthy returns the holders whose verification is still fresh (within the
// TTL) — the ones that can currently serve the blob.
func (m *Monitor) Healthy(root hash.H256, holders []hash.H256) []hash.H256 {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	out := []hash.H256{}
	for _, h := range holders {
		if v, ok := m.verified[root][h]; ok && now.Sub(v) <= m.ttl {
			out = append(out, h)
		}
	}
	return out
}

// HealthyCount is len(Healthy) — the current mother-availability count the
// self-healing loop compares against the declared motherTarget (I-REP-1).
func (m *Monitor) HealthyCount(root hash.H256, holders []hash.H256) int {
	return len(m.Healthy(root, holders))
}

// RecentlyFailed returns the holders whose failure is still within the
// cooldown window — the ones to slash for a failed challenge (once per
// blob, tracked by the caller) and to count as down.
func (m *Monitor) RecentlyFailed(root hash.H256, holders []hash.H256) []hash.H256 {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	out := []hash.H256{}
	for _, h := range holders {
		if f, ok := m.failed[root][h]; ok && now.Sub(f) <= m.cooldown {
			out = append(out, h)
		}
	}
	return out
}

// NeedsProbe reports whether the holder should be challenged now: its last
// verification has aged past the TTL and it has not failed within the
// cooldown (a holder that just failed is assumed down and left alone).
func (m *Monitor) NeedsProbe(root, holder hash.H256) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if v, ok := m.verified[root][holder]; ok && now.Sub(v) <= m.ttl {
		return false
	}
	if f, ok := m.failed[root][holder]; ok && now.Sub(f) <= m.cooldown {
		return false
	}
	return true
}
