package node

import (
	"context"
	"strings"
	"sync"
	"time"
)

// Held-write handoff after a partition heals (plan F, SDD §9.2 slot-aura
// failover).
//
// A partitioned minority's mother accepts its users' writes into the mempool
// but cannot grant slots — correctly. The bug this fixes is what happens AFTER
// the heal: those entries used to sit there forever, because only the PRIMARY
// drains a mempool, and MempoolTransfer was reachable only from the shutdown
// path. The observed symptom was a frontier frozen at the pre-partition slot
// while the majority island had already committed past it.
//
// The contract is narrow on purpose:
//
//   - only a NON-primary mother hands off (the primary drains normally);
//   - only when the mother quorum is actually reachable, so a heal that has not
//     happened yet does not ship entries into a partition;
//   - throttled per process, because the transfer is idempotent by message ID
//     but not free;
//   - MempoolTransfer itself refuses entries with a live grant and claims each
//     handoff first, so a raced primary drain cannot turn one write into two
//     slots.
const handoffInterval = 5 * time.Second

// handoffPendingLoop periodically offers orphaned pending entries to the
// process's primary mother.
func (n *Node) handoffPendingLoop(ctx context.Context) {
	t := time.NewTicker(handoffInterval)
	defer t.Stop()
	var mu sync.Mutex
	last := map[string]time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n.handoffPendingAfterHeal(ctx, &mu, last)
		}
	}
}

// handoffPendingAfterHeal is the body of the loop, split out so it is testable
// without a ticker.
func (n *Node) handoffPendingAfterHeal(ctx context.Context, mu *sync.Mutex, last map[string]time.Time) {
	for _, pid := range n.Mempool.ProcessIDs() {
		if n.Mempool.Pending(pid) == 0 {
			continue
		}
		roles := n.AssignRoles(pid, 0)
		if len(roles.Mothers) < 2 {
			// A single-mother process has no other authority to hand to; the
			// coordinator path owns it.
			continue
		}
		if n.isSelfMotherEntry(roles.Mothers[0]) {
			// We are the primary: the normal drain is the handoff.
			continue
		}
		// Throttle per process.
		mu.Lock()
		if t, ok := last[pid]; ok && time.Since(t) < handoffInterval {
			mu.Unlock()
			continue
		}
		last[pid] = time.Now()
		mu.Unlock()

		// Only after the quorum is actually back. Before the heal this would
		// hand entries into a partition, which is exactly what the quorum gate
		// exists to prevent.
		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		ok := n.motherQuorumReached(qctx, roles.Mothers, pid)
		cancel()
		if !ok {
			continue
		}

		target := roles.Mothers[0]
		if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
			if n.ResolveNodeURL == nil {
				continue
			}
			target = n.ResolveNodeURL(target)
		}
		if target == "" {
			continue
		}
		if err := n.MempoolTransfer(ctx, pid, target); err != nil {
			continue // retried on the next tick
		}
	}
}
