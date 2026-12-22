package node

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/types"
)

// registry.go implements the boot registry sync surface (SDD §9.2; see
// docs/genesis-sync-registry-only.md — decisions D1–D4):
//
//	GET /registry — this node's derived process registry: every registered
//	process's CONFIG (module, floors, mothers, primary), never state.
//
// The registry is chain-derived (spawn logs + membership facts), so serving
// it is a chain-fact service like /sync — but it costs O(processes), not
// O(history). A booting node adopts the registry (config-only entries, no
// state), then provisions — checkpoint-first — exactly the processes it is
// a mother of. Every other process stays a registry-only placeholder:
// reads for it forward to a mother (decision D1), its logs are never
// pulled, its body never enters a snapshot, and it contributes nothing to
// ChainRoot. That is the mother rule: a process's state and history
// converge among that process's mothers, never mesh-wide.
//
// Trust (decision D2): the registry is trusted the way the seed itself is
// trusted — seed trust + spawn provenance (a deploy's spawn log is
// self-verifying: signed by the owner, ModuleID content-addressed). A
// registry-root pin handshake is deferred; the root below exists so two
// nodes CAN compare registries without pulling a single log.
type RegistryEntry struct {
	// ID is the process identifier.
	ID string `json:"id"`
	// Name is the human-readable HNS name when known (mother-notify cache).
	Name string `json:"name,omitempty"`
	// Module names the runtime (e.g. "harambee.core.kv.0.0.0").
	Module string `json:"module"`
	// ModuleID is the content address of the artifact the process runs
	// (zero for built-in runtimes) — the M3 peer-pull handle.
	ModuleID hash.H256 `json:"module_id"`
	// Owner is the deploying developer's address.
	Owner hash.H256 `json:"owner"`
	// Children is the verification floor enforced for this process.
	Children uint8 `json:"children"`
	// StorageTerm is the storage floor enforced for this process.
	StorageTerm types.StorageTerm `json:"storage_term"`
	// MotherTarget is the declared durability.
	MotherTarget uint8 `json:"mother_target"`
	// MinMothers is the declared minimum replica count (the autoscaler
	// grows to it and never shrinks below).
	MinMothers uint8 `json:"min_mothers"`
	// FeePolicy is who pays for execution (owner or sender).
	FeePolicy types.FeePolicy `json:"fee_policy"`
	// Mothers is the explicit mother set (motherKey/nodeID/URL forms).
	Mothers []string `json:"mothers,omitempty"`
	// Primary names the designated slot authority. Empty means Mothers[0].
	Primary string `json:"primary,omitempty"`
	// CfgHash is the canonical hash of the fields above. It makes the
	// entry self-verifying: a receiver recomputes it before adoption, so a
	// mangled entry never enters the registry.
	CfgHash hash.H256 `json:"cfg_hash"`
}

// registryEnvelope is the wire format of GET /registry (kept in sync with
// the test fixtures).
type registryEnvelope struct {
	Anchor       [32]byte        `json:"anchor"`
	RegistryRoot hash.H256       `json:"registry_root"`
	Entries      []RegistryEntry `json:"entries"`
}

// processToRegistryEntry derives the wire entry from an engine process
// record. Runtime-only fields (StateRoot, balances, schedule counters) are
// deliberately absent: the registry carries config, not state.
func processToRegistryEntry(p *types.Process) RegistryEntry {
	e := RegistryEntry{
		ID:           p.ID,
		Name:         p.Name,
		Module:       p.ModuleFormat,
		ModuleID:     p.ModuleID,
		Owner:        p.Owner,
		Children:     p.Children,
		StorageTerm:  p.StorageTerm,
		MotherTarget: p.MotherTarget,
		MinMothers:   p.MinMothers,
		FeePolicy:    p.FeePolicy,
		Mothers:      append([]string(nil), p.Mothers...),
		Primary:      p.PrimaryMother,
	}
	e.CfgHash = registryEntryHash(e)
	return e
}

// registryEntryFor is processToRegistryEntry with the primary expressed in the
// SAME spelling as the mother list.
//
// A local record names its primary by IDENTITY (hex(BLAKE3(pubkey)), the form
// spawnProcessInit mints) while its mothers are the dialable URLs the birth
// notify assigned. Shipping that pair verbatim asks the receiver to resolve a
// bare key back to a URL, and a receiver that has not yet learned the
// key→URL mapping cannot: it keeps a primary that is not in Mothers, so
// primaryMotherOnlyURL refuses to source the stream and the process never
// converges. The sender always knows the answer (it is why canonicalMother
// prefers a dialable representation), so it states it. Same-node spelling is
// preserved when no mapping is available, which keeps the entry self-
// consistent with CfgHash as computed here.
func (n *Node) registryEntryFor(p *types.Process) RegistryEntry {
	e := processToRegistryEntry(p)
	if p == nil || p.PrimaryMother == "" || len(p.Mothers) == 0 {
		return e
	}
	if _, primary := n.canonicalMembership(p.Mothers, p.PrimaryMother); primary != "" {
		e.Primary = primary
		e.CfgHash = registryEntryHash(e)
	}
	return e
}

// registryEntryToProcess is the inverse: a config-only process record for
// engine adoption (state and history are NOT part of the wire entry).
func registryEntryToProcess(e RegistryEntry) *types.Process {
	return &types.Process{
		ID:            e.ID,
		Name:          e.Name,
		Owner:         e.Owner,
		ModuleFormat:  e.Module,
		ModuleID:      e.ModuleID,
		Children:      e.Children,
		StorageTerm:   e.StorageTerm,
		MotherTarget:  e.MotherTarget,
		MinMothers:    e.MinMothers,
		FeePolicy:     e.FeePolicy,
		Mothers:       append([]string(nil), e.Mothers...),
		PrimaryMother: e.Primary,
	}
}

// registryEntryHash is the canonical hash of an entry's config: the unit of
// the registry root and the self-verification tag of every served entry.
// It covers exactly the registry fields (CfgHash excluded) with
// unambiguous length-prefixed encoding, so no two different configs can
// collide by concatenation.
func registryEntryHash(e RegistryEntry) hash.H256 {
	b := make([]byte, 0, 320)
	field := func(s string) {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(s)))
		b = append(b, l[:]...)
		b = append(b, s...)
	}
	field(e.ID)
	field(e.Name)
	field(e.Module)
	b = append(b, e.ModuleID[:]...)
	b = append(b, e.Owner[:]...)
	b = append(b, e.Children, byte(e.StorageTerm), e.MotherTarget, e.MinMothers, byte(e.FeePolicy))
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(e.Mothers)))
	b = append(b, n[:]...)
	for _, m := range e.Mothers {
		field(m)
	}
	field(e.Primary)
	return hash.Sum256(b)
}

// RegistryRoot is the root over a registry: the hash of every entry's
// config hash in process-id order. Two nodes holding the same registry
// serve the same root, so a divergence is detectable without pulling a
// single log (decision D2 defers gating on it; it is served for
// diagnostics and future pinning).
func RegistryRoot(entries []RegistryEntry) hash.H256 {
	sorted := append([]RegistryEntry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	b := make([]byte, 0, len(sorted)*32)
	for _, e := range sorted {
		b = append(b, e.CfgHash[:]...)
	}
	return hash.Sum256(b)
}

// handleRegistry serves this node's process registry. Unsigned, unlogged,
// fast (I-DR-1…4): it reads the engine registry, hashes entries, encodes.
func (n *Node) handleRegistry(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	procs := n.Engine.ProcessList()
	entries := make([]RegistryEntry, 0, len(procs))
	for _, p := range procs {
		entries = append(entries, n.registryEntryFor(p))
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(registryEnvelope{
		Anchor:       n.GenesisAnchor(),
		RegistryRoot: RegistryRoot(entries),
		Entries:      entries,
	}) //nolint:errcheck // best-effort response
}

// fetchRegistry pulls a peer's process registry (GET /registry) and checks
// its chain origin: a peer on a different chain is rejected before anything
// is adopted (I-GEN-1). Every entry is re-hashed before adoption — a
// mangled entry never enters the local registry.
func (n *Node) fetchRegistry(ctx context.Context, seed string) (*registryEnvelope, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, seed+"/registry", nil)
	if err != nil {
		return nil, fmt.Errorf("node: registry request: %w", err)
	}
	resp, err := n.dial(req)
	if err != nil {
		return nil, fmt.Errorf("node: fetch registry from %s: %w", seed, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("node: fetch registry from %s: status %d", seed, resp.StatusCode)
	}
	var out registryEnvelope
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("node: registry decode from %s: %w", seed, err)
	}
	if n.HasGenesis() {
		if want := n.GenesisAnchor(); out.Anchor != want {
			return nil, fmt.Errorf("node: seed %s is on a different chain (anchor %x, want %x)",
				seed, out.Anchor[:4], want[:4])
		}
	}
	for i := range out.Entries {
		e := &out.Entries[i]
		if want := registryEntryHash(*e); e.CfgHash != want {
			return nil, fmt.Errorf("node: registry entry %q from %s failed config hash (served %x, derived %x)",
				e.ID, seed, e.CfgHash[:4], want[:4])
		}
	}
	return &out, nil
}

// adoptRegistry installs a fetched registry into the engine as config-only
// placeholders (scp.AdoptRegistry). Adoption is additive and
// non-destructive: anything the node already holds locally wins. Returns
// the number of entries adopted.
func (n *Node) adoptRegistry(reg *registryEnvelope) int {
	if reg == nil {
		return 0
	}
	procs := make([]*types.Process, 0, len(reg.Entries))
	for i := range reg.Entries {
		e := reg.Entries[i]
		// Adopt in canonical form: an adopted process's set is read by the
		// same autoscaler/eviction logic as a local one, so mixed forms
		// would otherwise enter the registry as ghosts.
		e.Mothers, e.Primary = n.canonicalMembership(e.Mothers, e.Primary)
		procs = append(procs, registryEntryToProcess(e))
	}
	return n.Engine.AdoptRegistry(procs)
}

// registryRefreshInterval is how often a running node refreshes its process
// registry view from a peer. Boot covers the initial snapshot and spawn
// gossip covers new processes, but a node that is NOT a mother of a process
// receives no membership notify for it, so that placeholder's forwarding
// targets (mother set, primary) could silently age. The registry is the
// only mesh-wide thing there is; refreshing it keeps non-replicas current
// without ever dragging a foreign log stream onto them.
const registryRefreshInterval = 60 * time.Second

// registryRefreshLoop pulls the latest process registry from a peer every
// registryRefreshInterval (docs/genesis-sync-registry-only.md: the registry
// is the only mesh-wide pull; state and logs never cross here). Adoption is
// additive — a local replica always wins — and membership re-assertion is
// scoped to processes this node does NOT replicate (registry-only
// placeholders): their mother set is a forwarding address, not a write
// authority, so following the latest registry is safe. A replica's own
// durable membership record and mother-notify stream outrank any peer
// snapshot, so a stale peer can never regress a mother's set.
func (n *Node) registryRefreshLoop(ctx context.Context) {
	// Stagger the first run: boot sync owns the initial snapshot.
	t := time.NewTimer(registryRefreshInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.stop:
			return
		case <-t.C:
			n.registryRefreshTick(ctx)
			t.Reset(registryRefreshInterval)
		}
	}
}

// registryRefreshTick runs one refresh. Peers are tried in order and the
// first serving peer wins — a deterministic source: asking a different peer
// every tick could flap a placeholder's mother set between peers' views
// while a membership update is still propagating.
func (n *Node) registryRefreshTick(ctx context.Context) {
	peers := n.Peers()
	if len(peers) == 0 {
		return // solo node: nothing to refresh from
	}
	tried := 0
	for _, peer := range peers {
		fctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		reg, err := n.fetchRegistry(fctx, peer)
		cancel()
		if err != nil {
			tried++
			continue
		}
		adopted := n.adoptRegistry(reg)
		reasserted := 0
		for i := range reg.Entries {
			e := reg.Entries[i]
			// Only non-replicas take membership from the snapshot: a
			// replica's own record outranks any peer's view.
			if len(e.Mothers) == 0 || n.replicaScope(e.ID) {
				continue
			}
			mothers, primary := n.canonicalMembership(e.Mothers, e.Primary)
			if n.Engine.ReassertMembership(e.ID, mothers, primary) {
				reasserted++
			}
		}
		if adopted > 0 || reasserted > 0 {
			log.Printf("node %s: registry refresh from %s — adopted %d new entr(ies), refreshed membership for %d non-replica(s) (root %x)",
				n.ID, peer, adopted, reasserted, reg.RegistryRoot[:4])
		}
		return
	}
	log.Printf("node %s: registry refresh: no peer served a registry (%d tried)", n.ID, tried)
}

// reassertMembershipFromCheckpoints re-asserts each process's last durable
// mother set over the ledger-rebuilt record at boot. RebuildFromLedger
// reconstructs the registry from spawn and message logs, which do not carry
// membership growth, so every rebuilt record is spawn-shaped. Two durable
// sources hold the real record, freshest first: the write-through membership
// record (written by the engine hook at mutation time) and the latest local
// checkpoint account (captured at an apply boundary). See
// SCP.ReassertMembership for the full rationale. Returns the number of
// records changed.
func (n *Node) reassertMembershipFromCheckpoints() int {
	changed, fromRecords := 0, 0
	for _, id := range n.Engine.Processes() {
		// The write-through record is written at mutation time, so it is at
		// least as fresh as the last checkpoint (checkpoints only capture at
		// apply boundaries). It also exists when checkpoints are disabled.
		if rec, ok := n.loadMembership(id); ok {
			// Canonicalize on the way in: a durable record written before
			// the key-form migration (or one carrying URL/self aliases) is
			// rewritten to the stable key form, so every boot migrates the
			// set instead of preserving the mix.
			mothers, primary := n.canonicalMembership(rec.Mothers, rec.Primary)
			if n.Engine.ReassertMembership(id, mothers, primary) {
				changed++
				fromRecords++
			}
			continue
		}
		if n.ckpts == nil {
			continue
		}
		ck, err := n.ckpts.Latest(id)
		if err != nil || ck == nil || ck.Account == nil || len(ck.Account.Mothers) == 0 {
			continue
		}
		mothers, primary := n.canonicalMembership(ck.Account.Mothers, ck.Account.PrimaryMother)
		if n.Engine.ReassertMembership(id, mothers, primary) {
			changed++
		}
	}
	if changed > 0 {
		log.Printf("node %s: boot membership re-assertion: %d process(es) restored (%d write-through record(s); latest local checkpoints as fallback)", n.ID, changed, fromRecords)
	}
	return changed
}

// reassertMembershipFromRegistry replaces the membership fields of every
// local process the seed's registry names with the seed's facts.
// adoptRegistry is additive ("a local replica wins") — right for state and
// history, wrong for membership: after a restart the local record is a
// ledger-rebuild artifact (spawn-shaped), not a replica of the mesh's
// membership truth, and the seed is the boot authority (D2 seed trust).
// genesisSyncRegistry calls this right after adoption and before mother
// provisioning, so both the provisioning decision and the records this node
// serves use the re-asserted set. Entries without a mother list (ring-only
// configs) leave the local record alone. Returns the number of records
// changed.
func (n *Node) reassertMembershipFromRegistry(reg *registryEnvelope) int {
	if reg == nil {
		return 0
	}
	changed := 0
	for _, e := range reg.Entries {
		if len(e.Mothers) == 0 {
			continue
		}
		mothers, primary := n.canonicalMembership(e.Mothers, e.Primary)
		if n.Engine.ReassertMembership(e.ID, mothers, primary) {
			changed++
		}
	}
	if changed > 0 {
		log.Printf("node %s: registry sync re-asserted membership for %d local process(es) from the seed", n.ID, changed)
	}
	return changed
}

// isSelfMotherInEntry reports whether a registry entry names this node as
// one of its mothers (any accepted mother-entry form).
func (n *Node) isSelfMotherInEntry(e RegistryEntry) bool {
	for _, m := range e.Mothers {
		if n.isSelfMotherEntry(m) {
			return true
		}
	}
	return false
}

// handleRegistryGossip receives a signed peer's registry entry for a single
// process and converges the local record onto it. This is the push path that
// backs the user's rule: "every time you spawn a new process it must be saved
// in the registry and then the registry should be updated across all nodes".
// The GET /registry pull is the slow fallback; the push makes convergence
// prompt and deterministic instead of waiting up to registryRefreshInterval.
//
// Conflict rule: when two nodes independently spawn the same process id, each
// produces a different entry hash (different primary/mothers). Rather than
// keep both (which diverges forever), the entry with the LEXICOGRAPHICALLY
// SMALLER CfgHash wins on every node. This is a pure convergence guarantee,
// not a claim that concurrent spawns of one id are a supported workflow —
// a process id should be spawned by exactly one node; the tie-break only
// ensures the mesh does not livelock when that invariant is violated.
//
// AUTHORITY: the push is accepted only from the entry's OWNER (its deployer),
// verified by the request signature — never from its fields. Without this a
// known peer could push a competing entry for a process it never spawned and
// win the primary outright whenever its fabricated hash happened to sort
// lower. Owner is already inside CfgHash, so it cannot be swapped after
// signing either.
func (n *Node) handleRegistryGossip(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	addr, body, err := n.verifyPeerRequest(r)
	if err != nil {
		http.Error(w, "signed peer request required", http.StatusForbidden)
		return
	}
	if err := n.authorizePeerIdentity(addr); err != nil {
		http.Error(w, "peer authorization required", http.StatusForbidden)
		return
	}
	var entry RegistryEntry
	if err := json.Unmarshal(body, &entry); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if entry.ID == "" {
		http.Error(w, "missing process id", http.StatusBadRequest)
		return
	}
	if want := registryEntryHash(entry); entry.CfgHash != want {
		http.Error(w, "registry entry failed config hash", http.StatusBadRequest)
		return
	}
	if entry.Owner != addr {
		http.Error(w, "registry entry is not signed by its owner", http.StatusForbidden)
		return
	}
	// OWNERSHIP IS IMMUTABLE: a process id belongs to the node that deployed
	// it for the life of the id. A peer that signs correctly can still try to
	// claim an existing id it never deployed; if it also supplies a smaller
	// CfgHash the convergence rule would let it win and re-point the primary
	// (and mothers) at itself. Refuse, and never let an id change hands.
	if local, ok := n.Engine.GetProcess(entry.ID); ok && local.Owner != entry.Owner {
		http.Error(w, "process id belongs to another owner", http.StatusForbidden)
		return
	}
	n.ingestRegistryEntry(entry)
	w.WriteHeader(http.StatusNoContent)
}

// ingestRegistryEntry applies one pushed entry to the local engine with the
// deterministic conflict rule above. It returns true when the local record
// changed.
func (n *Node) ingestRegistryEntry(entry RegistryEntry) bool {
	// Canonicalise identity forms the same way the pull path does.
	mothers, primary := n.canonicalMembership(entry.Mothers, entry.Primary)

	// Unknown process: adopt as a config-only placeholder, exactly like the
	// pull path. A local replica never gets overwritten by adoption.
	if _, ok := n.Engine.GetProcess(entry.ID); !ok {
		proc := registryEntryToProcess(entry)
		proc.Mothers = mothers
		proc.PrimaryMother = primary
		n.Engine.AdoptRegistry([]*types.Process{proc})
		// A sender that could not spell its primary as a mother (an older
		// peer, or a key it cannot map) still gives us the identity: rewrite
		// it to the mother spelling once we can match it, so the slot
		// authority is dialable rather than a bare key.
		n.reconcilePrimarySpelling(entry.ID)
		log.Printf("node %s: registry push adopted %s (primary=%s)", n.ID, entry.ID, primary)
		return true
	}

	// Existing process: converge on the smaller CfgHash. Compute the local
	// entry's hash from the live record (the same function the pull path and
	// the served registry use), then converge on the incoming entry if it is
	// strictly smaller.
	localEntry := processToRegistryEntry(mustGetProcess(n, entry.ID))
	// Same rule as the handler, restated here so every caller of ingest gets
	// it: a process id never changes owner.
	if localEntry.Owner != entry.Owner {
		log.Printf("node %s: registry push for %s ignored — id belongs to another owner", n.ID, entry.ID)
		return false
	}
	localHash := localEntry.CfgHash
	if bytes.Compare(entry.CfgHash[:], localHash[:]) >= 0 {
		// Incoming is not strictly smaller: keep the local record. (Equal
		// hashes are already in agreement — nothing to do.)
		return false
	}
	// A CHAIN-DERIVED replica's own record outranks any peer's pushed view,
	// the same rule the pull path applies via replicaScope. Without this, a
	// degraded peer entry — e.g. a deployer whose ring-derived set was
	// materialised as a single mother — drops this node from the mother set
	// it correctly adopted from the deploy notify, and it stops replicating a
	// process it already holds. (Membership removals travel as committed logs,
	// not push entries.)
	//
	// A merely LOCAL install is not a definition: spawnProcessInit only
	// installs the module, so a signed smaller-hash entry from the registry
	// is the authoritative record and this node adopts it. Refusing that was
	// what let three concurrent installs keep three primaries forever.
	if n.replicaScope(entry.ID) && n.Engine.ChainDerived(entry.ID) {
		log.Printf("node %s: registry push for %s ignored — local replica outranks the pushed view", n.ID, entry.ID)
		return false
	}
	// Incoming wins: re-assert membership (mothers + primary). For ring-
	// derived entries (empty mothers) re-assertion is a no-op in the engine,
	// so set the primary directly.
	if len(mothers) > 0 {
		n.Engine.ReassertMembership(entry.ID, mothers, primary)
	} else if primary != "" {
		n.Engine.SetProcessPrimary(entry.ID, primary)
	}
	log.Printf("node %s: registry push converged %s to incoming primary=%s (CfgHash %x < %x)",
		n.ID, entry.ID, primary, entry.CfgHash[:4], localHash[:4])
	return true
}

// publishRegistryEntry pushes a freshly spawned process's registry entry to
// every known peer so the mesh converges without waiting for the 60s pull.
func (n *Node) publishRegistryEntry(proc *types.Process) {
	if proc == nil {
		return
	}
	entry := n.registryEntryFor(proc)
	body, err := json.Marshal(entry)
	if err != nil {
		return
	}
	for _, peer := range n.Peers() {
		go func(peer string) {
			req, err := http.NewRequest(http.MethodPost, peer+"/gossip/registry", bytes.NewReader(body))
			if err != nil {
				return
			}
			req.Header.Set("Content-Type", "application/json")
			n.SignPeerRequest(req, body)
			resp, err := n.dial(req)
			if err != nil {
				return
			}
			_ = resp.Body.Close()
		}(peer)
	}
}

func mustGetProcess(n *Node, id string) *types.Process {
	p, _ := n.Engine.GetProcess(id)
	return p
}
