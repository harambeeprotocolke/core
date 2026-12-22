package node

import "sync/atomic"

// NodeTelemetry is the P2 observability surface: the health-critical counters
// that were previously only visible as log lines. Separated by CAUSE so an
// unresolved-identity eviction (a registry/identity problem) can never be
// confused with a confirmed-dead eviction (a liveness outcome).
type NodeTelemetry struct {
	// Eviction causes (the P0 false-death fix, measured).
	EvictDead             uint64 `json:"evict_dead"`              // confirmed by evictStrikes failed probes
	EvictDuplicate        uint64 `json:"evict_duplicate"`         // duplicate identity hygiene
	EvictUnresolved       uint64 `json:"evict_unresolved"`        // unresolvable entries counted (strike-gated)
	EvictPrimaryBlocked   uint64 `json:"evict_primary_blocked"`   // primary exempted -> failover proposal
	EvictionsDeferredCold uint64 `json:"evictions_deferred_cold"` // cold registry: evictor disarmed
	// Growth gate (P0.1b).
	GrowthDeferredCold uint64 `json:"growth_deferred_cold"`
	// Failover (P1.3).
	FailoverProposals   uint64 `json:"failover_proposals"`
	FailoverCompletions uint64 `json:"failover_completions"`
	// Registry push-through (P1.2).
	RegistryPushes uint64 `json:"registry_pushes"`
	// Invariant checker (P0.4).
	InvariantViolations uint64 `json:"invariant_violations"`
}

// Telemetry returns a point-in-time snapshot of the node's counters.
func (n *Node) Telemetry() NodeTelemetry {
	return NodeTelemetry{
		EvictDead:             atomic.LoadUint64(&n.evictDead),
		EvictDuplicate:        atomic.LoadUint64(&n.evictDuplicate),
		EvictUnresolved:       atomic.LoadUint64(&n.evictUnresolved),
		EvictPrimaryBlocked:   atomic.LoadUint64(&n.evictPrimaryBlocked),
		EvictionsDeferredCold: atomic.LoadUint64(&n.evictionsDeferredCold),
		GrowthDeferredCold:    atomic.LoadUint64(&n.growthDeferredCold),
		FailoverProposals:     atomic.LoadUint64(&n.failoverProposals),
		FailoverCompletions:   atomic.LoadUint64(&n.failoverCompletions),
		RegistryPushes:        atomic.LoadUint64(&n.registryPushes),
		InvariantViolations:   atomic.LoadUint64(&n.invariantViolations),
	}
}
