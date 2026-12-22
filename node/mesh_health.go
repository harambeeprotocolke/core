// Mesh health: the readiness assertion for a core process set.
//
// A node is only "healthy" if the core state it serves is actually replicated.
// A node that answers /api/v1/status while its hns has one mother out of three
// is up but not durable — an orchestrator that only checks liveness will keep
// it in rotation and lose the mesh on the next failure.
//
// Readiness is expressed against a TARGET, not against the declared minimum
// alone: a one-node dev mesh cannot have three mothers, so requiring three
// would mark every single-node mesh unhealthy forever and the signal would be
// ignored. The target is min(declared minimum, nodes currently reachable), so
// it grows with the mesh and a two-node mesh is honest about being at two.
package node

import (
	"encoding/hex"

	"github.com/harambeeprotocolke/core/crypto/hash"
)

// CoreReplication is one core process's replication report.
type CoreReplication struct {
	ID           string `json:"id"`
	Present      bool   `json:"present"`
	Mothers      int    `json:"mother_count"`
	MotherTarget uint8  `json:"mother_target"`
	MinMothers   uint8  `json:"min_mothers"`
	Required     int    `json:"required_mothers"`
	OK           bool   `json:"replication_ok"`
	ServesLocal  bool   `json:"serves_local"`
	AppliedSlot  uint64 `json:"applied_slot"`
	ModuleReady  bool   `json:"module_ready"`
	ModulePinned string `json:"module_id,omitempty"`
}

// ReachableNodes is the size of the mesh this node can currently see: itself
// plus its DISTINCT peers. It is the ceiling on what replication can be, so
// counting one node twice inflates the readiness target and makes a converged
// mesh look under-replicated.
//
// Peers are not counted by URL: the transport keys them by string, and the
// same node is routinely known under several (its advertised public URL, its
// container address, and sometimes its bare key). A live 4-node mesh reported
// `mesh_nodes: 6-7` for exactly this reason — three duckdns URLs plus two node
// keys belonging to two of those same nodes. PeerIdentityCount resolves URL
// entries to node identities and treats a bare key as its own identity.
func (n *Node) ReachableNodes() int {
	return 1 + n.PeerIdentityCount()
}

// CoreReplication reports per-core-process replication and whether the whole
// core set is ready. ready is true only when every core process is present,
// at its target mother count, and every pinned module is executable here.
func (n *Node) CoreReplication() (ready bool, out []CoreReplication) {
	nodes := n.ReachableNodes()
	ready = true
	out = make([]CoreReplication, 0, len(coreGenesisContract))
	for _, e := range coreGenesisContract {
		r := CoreReplication{ID: e.ID, MinMothers: e.MinMothers}
		// Target: the declared floor, capped by how many nodes exist. Never
		// below 1 — a process with zero mothers is not replicated at all.
		r.Required = int(e.MinMothers)
		if nodes < r.Required {
			r.Required = nodes
		}
		if r.Required < 1 {
			r.Required = 1
		}
		p, ok := n.Engine.GetProcess(e.ID)
		if !ok {
			out = append(out, r)
			ready = false
			continue
		}
		r.Present = true
		r.Mothers = len(p.Mothers)
		r.MotherTarget = p.MotherTarget
		r.ServesLocal = n.ServesLocalReads(e.ID)
		r.AppliedSlot = n.Engine.AppliedSlot(e.ID)
		r.OK = r.Mothers >= r.Required
		// A pinned artifact this node cannot obtain means the process cannot
		// execute here, regardless of mother count.
		r.ModuleReady = true
		if p.ModuleID != (hash.H256{}) {
			r.ModulePinned = hex.EncodeToString(p.ModuleID[:])
			if _, err := n.FetchModule(p.ModuleID); err != nil {
				r.ModuleReady = false
			}
		}
		if !r.OK || !r.ModuleReady {
			ready = false
		}
		out = append(out, r)
	}
	return ready, out
}

// BondsAtRisk reports how many distinct bonded node identities are currently
// mothers of core processes: the actual economic weight standing behind the
// replicated core state. Unbonded mothers are counted as zero — that is the
// point of reporting it.
func (n *Node) BondsAtRisk() int {
	seen := map[string]bool{}
	for _, id := range coreProcessIDs {
		p, ok := n.Engine.GetProcess(id)
		if !ok {
			continue
		}
		for _, m := range p.Mothers {
			if !n.motherCandidateBonded(m) {
				continue
			}
			seen[m] = true
		}
	}
	return len(seen)
}
