package network

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// EndpointKind classifies how a node's URL is reached.
const (
	// EndpointDomain is a stable operator-owned hostname (DuckDNS/LE).
	EndpointDomain = "domain"
	// EndpointDirect is the node's own public IP:port, proven reachable by
	// a self-dial through the NAT (STUN + UPnP or manual forward).
	EndpointDirect = "direct"
	// EndpointRelay is the guaranteed leg: an outbound tunnel the node
	// holds open to a reachable relay, served as https://<relay>/gw/<node_id>/.
	EndpointRelay = "relay"
	// EndpointMesh is a LAN/container address reachable only inside the
	// node's own network (docker compose, office LAN).
	EndpointMesh = "mesh"
)

// Endpoint is one way to reach a node. Only endpoints that have been
// verified working are published (SDD §17): a node self-dials its direct
// URL, holds an outbound tunnel for the relay leg, and marks mesh addresses
// as scope-limited.
type Endpoint struct {
	Kind      string `json:"kind"`      // "domain" | "direct" | "relay" | "mesh"
	URL       string `json:"url"`       // full https:// URL
	Reachable bool   `json:"reachable"` // probed working?
	// Provider names the ingress that carries a non-native leg ("cloudflare").
	// It is metadata only: reachability still derives from Kind, and the
	// field exists so an operator can tell a tunnelled hostname from an
	// operator-owned DNS name in /registry/nodes.
	Provider  string `json:"provider,omitempty"`
	RTTMillis int64  `json:"rtt_ms,omitempty"`    // last probe RTT
	ProbedAt  int64  `json:"probed_at,omitempty"` // unix seconds
}

// NodeInfo represents a registered node (like hymatrix registrySchema.Node).
type NodeInfo struct {
	Addr      string     `json:"addr"`                // primary URL — backwards-compatible alias of the best reachable endpoint
	NodeID    string     `json:"node_id"`             // 32-byte hash.Sum256(pubkey) — canonical identity (== the node's MotherKey; NOT the Addr below)
	Name      string     `json:"name"`                // human-readable name
	Desc      string     `json:"desc"`                // description
	Role      string     `json:"role"`                // "node" | "gateway" | "seed"
	Online    bool       `json:"online"`              // heartbeat status
	Endpoints []Endpoint `json:"endpoints,omitempty"` // ranked reachable endpoints (domain → direct → relay → mesh)

	// Relay capability (SDD §17, mesh-wide relays). A node with a VERIFIED
	// public leg can serve ANY tunnelled node at
	// <PublicBase>/gw/<node_id>/. PublicBase is that node's own verified
	// public base URL (no /gw suffix) — never an unverified address, since
	// a relay that isn't itself public would poison every URL built from it.
	Relay      bool   `json:"relay,omitempty"`       // can relay for tunnelled nodes
	PublicBase string `json:"public_base,omitempty"` // verified public base URL

	// Reachability (SDD §17 + app/process serving). When this node has a
	// verified public URL, it can be reached by browsers and external clients
	// directly; when it does not, it is still a valid mother/holder but must
	// never be a redirect target for public traffic — reachable nodes serve
	// non-public holders through the relay mesh instead.
	Reachable     bool   `json:"reachable,omitempty"`      // has a verified public leg for external/browser clients
	ReachableKind string `json:"reachable_kind,omitempty"` // "direct" | "domain" | "relay" | "none"
	ReachableBase string `json:"reachable_base,omitempty"` // verified public base for external clients (no /gw suffix); "" when none

	// StateHash (P1.2): canonical hash of this node's advertised record
	// (process dictionary + endpoints + public URL). The heartbeat carries it
	// so the registry can answer "is my copy stale?" without a full payload.
	StateHash string `json:"state_hash,omitempty"`
	// LastSeen is the registry-internal liveness stamp (unix millis); records
	// silent past the TTL are marked offline by the sweeper and skipped by
	// consumers (never silently trusted for routing).
	LastSeen int64 `json:"last_seen,omitempty"`

	// IP classification (abuse detection): the host IP this node registered
	// from, whether more than one node shares that IP, and whether the IP
	// falls in a known hosting-provider range. Tagging only — never blocks.
	IP          string `json:"ip,omitempty"`
	DuplicateIP bool   `json:"duplicate_ip,omitempty"`
	Datacenter  bool   `json:"datacenter,omitempty"`

	// GPU capability (optional): advertised by nodes with GPU hardware.
	// Processes declaring Compute: "gpu" are scheduled on these nodes.
	GPUCaps *GPUCapabilities `json:"gpu_caps,omitempty"`

	// Processes is the node's process dictionary (P1.1): ONLY the processes
	// this node is the PRIMARY of. It is written through from the membership
	// mutations (DeployProcess/AddMother/RemoveMother/SetPrimaryMother) and
	// is a discovery/verification read-model — NEVER a source of truth (the
	// chain-derived local process entry is). Because only the primary
	// advertises a process, the merged registry holds exactly one entry per
	// process; `epoch` orders updates.
	Processes []ProcessRef `json:"processes,omitempty"`
}

// ProcessRef is one process-dictionary entry (P1.1): the replicated
// membership a primary advertises for a process it holds the slot authority
// for. motherTarget == len(mothers) (derived durability).
type ProcessRef struct {
	ID           string   `json:"id"`
	Name         string   `json:"name,omitempty"`
	Primary      string   `json:"primary"`
	Mothers      []string `json:"mothers"`
	MotherTarget uint8    `json:"mother_target"`
	MinMothers   uint8    `json:"min_mothers,omitempty"`
	Epoch        uint64   `json:"epoch"`
}

// MergeProcessRefs merges the process dictionaries of many nodes into one
// list, keyed by process ID. One entry per process by construction (only the
// primary advertises it); on the rare overlap the higher epoch wins.
func MergeProcessRefs(nodes []NodeInfo) []ProcessRef {
	byID := map[string]ProcessRef{}
	for _, info := range nodes {
		// P1.2: a swept-offline record is discovery-only; never silently
		// trusted for routing/merging.
		if info.LastSeen > 0 && !info.Online {
			continue
		}
		for _, pr := range info.Processes {
			if cur, ok := byID[pr.ID]; !ok || pr.Epoch > cur.Epoch {
				byID[pr.ID] = pr
			}
		}
	}
	out := make([]ProcessRef, 0, len(byID))
	for _, pr := range byID {
		out = append(out, pr)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// StateHash returns the canonical hash of a node's advertised record: its
// primary-only process dictionary plus the extra identity strings (addr,
// public base). The heartbeat handshake compares this hash so a stale
// registry copy is detected without shipping the full payload (P1.2).
func StateHash(procs []ProcessRef, extra ...string) string {
	lines := make([]string, 0, len(procs))
	for _, pr := range procs {
		ms := append([]string(nil), pr.Mothers...)
		sort.Strings(ms)
		lines = append(lines, strings.Join([]string{
			pr.ID, pr.Primary, strings.Join(ms, ","),
			fmt.Sprintf("%d", pr.MotherTarget), fmt.Sprintf("%d", pr.MinMothers), fmt.Sprintf("%d", pr.Epoch),
		}, "|"))
	}
	sort.Strings(lines)
	lines = append(lines, extra...)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

// RegistryHeartbeat is the tiny liveness+version ping (P1.2): no process
// payload. The registry replies {"stale":true} when its stored record's hash
// differs, and the node then pushes the full record.
type RegistryHeartbeat struct {
	NodeID    string `json:"node_id"`
	Addr      string `json:"addr,omitempty"`
	StateHash string `json:"state_hash,omitempty"`
}

// HeartbeatWithSeed posts a heartbeat and reports whether the seed's copy is
// stale (i.e. the node must re-register its full record).
func HeartbeatWithSeed(seedURL string, hb RegistryHeartbeat) (bool, error) {
	data, err := json.Marshal(hb)
	if err != nil {
		return true, fmt.Errorf("marshal: %w", err)
	}
	resp, err := NewNetClient().Post(seedURL+"/registry/heartbeat", "application/json", bytes.NewReader(data))
	if err != nil {
		return true, fmt.Errorf("post to %s: %w", seedURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return true, fmt.Errorf("registry heartbeat returned %d", resp.StatusCode)
	}
	var out struct {
		Stale bool `json:"stale"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return true, fmt.Errorf("decode: %w", err)
	}
	return out.Stale, nil
}

// GPUCapabilities describes a node's GPU hardware.
type GPUCapabilities struct {
	HasGPU     bool   `json:"has_gpu"`
	GPUType    string `json:"gpu_type"`   // "cuda" | "opencl" | "metal"
	GPUMemory  int64  `json:"gpu_memory"` // bytes
	CUDACores  int    `json:"cuda_cores,omitempty"`
	DeviceName string `json:"device_name,omitempty"`
}

// FindNodesWithGPU returns all registered nodes that have GPU capability
// with at least minMemory bytes of GPU memory.
func (r *NodeRegistry) FindNodesWithGPU(minMemory int64) []*NodeInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var result []*NodeInfo
	for _, n := range r.nodes {
		if n.GPUCaps != nil && n.GPUCaps.HasGPU && n.GPUCaps.GPUMemory >= minMemory {
			result = append(result, n)
		}
	}
	return result
}

// NodeRegistry is a lightweight in-process registry for node discovery.
// It mirrors hymatrix's global Registry Process but runs locally on each node.
// Nodes register themselves via POST /registry/register, and anyone can
// query GET /registry/nodes to get the full list.
type NodeRegistry struct {
	mu       sync.RWMutex
	nodes    map[string]*NodeInfo // addr → NodeInfo
	byNodeID map[string]*NodeInfo // 32-byte node ID → NodeInfo (mother routing)
}

// NewNodeRegistry creates a new empty registry.
func NewNodeRegistry() *NodeRegistry {
	return &NodeRegistry{
		nodes:    make(map[string]*NodeInfo),
		byNodeID: make(map[string]*NodeInfo),
	}
}

// recomputeIPClassification tags every registered node with its host IP,
// whether more than one node shares that IP, and whether the IP falls in a
// known hosting-provider range. Tagging only — it never blocks registration.
// Called at the end of every Register so the tags stay current.
func (r *NodeRegistry) recomputeIPClassification() {
	// Reset tags.
	for _, n := range r.nodes {
		n.IP = ""
		n.DuplicateIP = false
		n.Datacenter = false
	}
	// Extract IP per node.
	ips := make(map[string][]string) // ip -> node keys (addrs)
	for key, n := range r.nodes {
		ip := NodeIP(n.Addr)
		if ip == "" {
			// Try endpoints.
			for _, e := range n.Endpoints {
				if ip = NodeIP(e.URL); ip != "" {
					break
				}
			}
		}
		n.IP = ip
		n.Datacenter = ip != "" && IsDatacenterIP(ip)
		if ip != "" {
			ips[ip] = append(ips[ip], key)
		}
	}
	// Mark duplicates.
	for _, keys := range ips {
		if len(keys) > 1 {
			for _, k := range keys {
				if n, ok := r.nodes[k]; ok {
					n.DuplicateIP = true
				}
			}
		}
	}
}

// Register adds or updates a node in the registry.
func (r *NodeRegistry) Register(info NodeInfo) {
	// If the node published ranked endpoints, derive Addr from the best
	// reachable one so single-URL consumers keep working.
	if eps := rankedEndpoints(info.Endpoints); len(eps) > 0 {
		info.Addr = eps[0].URL
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// A node may re-register with a changed primary Addr (IP churn); key by
	// NodeID when present, falling back to Addr for legacy registrations.
	key := info.Addr
	if info.NodeID != "" {
		if ex, ok := r.byNodeID[info.NodeID]; ok {
			existing := ex
			existing.Name = info.Name
			existing.Desc = info.Desc
			existing.Role = info.Role
			existing.Online = true
			if len(info.Endpoints) > 0 {
				existing.Endpoints = info.Endpoints
			}
			if info.Addr != "" {
				existing.Addr = info.Addr
			}
			// Relay capability persists across heartbeats (a node's public
			// base doesn't flap just because one heartbeat omitted it).
			existing.Relay = info.Relay || existing.Relay
			if info.PublicBase != "" {
				existing.PublicBase = info.PublicBase
			}
			// P1.1: the process dictionary is write-through — every
			// re-registration (30s heartbeat or a membership-triggered one)
			// replaces it, so the registry never serves a stale list.
			existing.Processes = info.Processes
			// P1.2: state hash + liveness stamp are write-through too.
			existing.StateHash = info.StateHash
			existing.LastSeen = time.Now().UnixMilli()
			existing.Online = true
			// Reachability: recompute from endpoints. A node with a verified
			// public endpoint (domain/direct/relay) is reachable by external
			// clients; its base is the best reachable public endpoint's URL. A
			// node with only internal (mesh) endpoints is NOT externally
			// reachable and must never be a browser redirect target.
			t := reachableFromEndpoints(info.Endpoints)
			existing.Reachable = t.reachable
			existing.ReachableKind = t.kind
			existing.ReachableBase = t.base
			// Re-key by Addr when it changed.
			if existing.Addr != key && existing.Addr != "" {
				if _, dup := r.nodes[existing.Addr]; !dup {
					r.nodes[existing.Addr] = existing
				}
			}
			r.recomputeIPClassification()
			return
		}
	}
	existing, ok := r.nodes[key]
	if ok {
		existing.Name = info.Name
		existing.Desc = info.Desc
		existing.Role = info.Role
		existing.Online = true
		if info.NodeID != "" {
			existing.NodeID = info.NodeID
		}
		if len(info.Endpoints) > 0 {
			existing.Endpoints = info.Endpoints
		}
		existing.Relay = info.Relay || existing.Relay
		if info.PublicBase != "" {
			existing.PublicBase = info.PublicBase
		}
		existing.Processes = info.Processes // P1.1 write-through
		existing.StateHash = info.StateHash // P1.2 write-through
		existing.LastSeen = time.Now().UnixMilli()
		existing.Online = true
		t := reachableFromEndpoints(info.Endpoints)
		existing.Reachable = t.reachable
		existing.ReachableKind = t.kind
		existing.ReachableBase = t.base
	} else {
		info.Online = true
		info.LastSeen = time.Now().UnixMilli()
		t := reachableFromEndpoints(info.Endpoints)
		info.Reachable = t.reachable
		info.ReachableKind = t.kind
		info.ReachableBase = t.base
		r.nodes[key] = &info
	}
	// Index by node ID for mother routing
	if info.NodeID != "" {
		r.byNodeID[info.NodeID] = r.nodes[key]
	}

	// IP classification (abuse detection): record the host IP and tag
	// duplicates / datacenter IPs. Tagging only — never rejects a node.
	r.recomputeIPClassification()
}

// RegistryTTL is how long a node may stay silent before its record is marked
// offline (3 missed 30s heartbeats). Offline records are still listed for
// discovery but are never silently trusted for routing (P1.2).
const RegistryTTL = 90 * time.Second

// SweepOffline marks records silent longer than ttl as offline. Returns how
// many records were swept. Records without a LastSeen stamp (legacy/test
// inserts) are left alone.
func (r *NodeRegistry) SweepOffline(ttl time.Duration) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UnixMilli()
	swept := 0
	for _, info := range r.nodes {
		if info.LastSeen > 0 && info.Online && now-info.LastSeen > int64(ttl/time.Millisecond) {
			info.Online = false
			swept++
		}
	}
	return swept
}

// TouchHeartbeat renews a record's liveness and reports whether the registry
// copy is stale relative to the heartbeat's state hash. found=false means the
// registry has no record — the node must push its full record.
func (r *NodeRegistry) TouchHeartbeat(nodeID, addr, stateHash string) (stale, found bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var info *NodeInfo
	if nodeID != "" {
		// Identity-first: a provided node_id that is unknown must NOT be
		// satisfied by an addr coincidence (that would renew the wrong record
		// and hide a missing registration).
		info = r.byNodeID[nodeID]
	} else if addr != "" {
		info = r.nodes[addr]
	}
	if info == nil {
		return true, false
	}
	info.LastSeen = time.Now().UnixMilli()
	info.Online = true
	return stateHash != "" && info.StateHash != stateHash, true
}

// rankedEndpoints sorts endpoints best-first (domain → direct → relay → mesh)
// and returns only reachable ones.
func rankedEndpoints(eps []Endpoint) []Endpoint {
	out := make([]Endpoint, 0, len(eps))
	for _, e := range eps {
		if e.Reachable && e.URL != "" {
			out = append(out, e)
		}
	}
	rank := func(k string) int {
		switch k {
		case EndpointDomain:
			return 0
		case EndpointDirect:
			return 1
		case EndpointRelay:
			return 2
		default:
			return 3
		}
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && rank(out[j-1].Kind) > rank(out[j].Kind); j-- {
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}

// Unregister marks a node as offline.
func (r *NodeRegistry) Unregister(addr string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n, ok := r.nodes[addr]; ok {
		n.Online = false
	}
}

// GetNodes returns all registered nodes.
func (r *NodeRegistry) GetNodes() []NodeInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]NodeInfo, 0, len(r.nodes))
	for _, n := range r.nodes {
		out = append(out, *n)
	}
	return out
}

// GetOnlineNodes returns only online nodes.
func (r *NodeRegistry) GetOnlineNodes() []NodeInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]NodeInfo, 0)
	for _, n := range r.nodes {
		if n.Online {
			out = append(out, *n)
		}
	}
	return out
}

// GetNode returns a specific node by address.
func (r *NodeRegistry) GetNode(addr string) (*NodeInfo, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	n, ok := r.nodes[addr]
	if !ok {
		return nil, false
	}
	cp := *n
	return &cp, true
}

// GetByNodeID returns a node by its 32-byte cryptographic ID.
// Used by the gateway to resolve mother node IDs to URLs for
// pull-based asset sync and mother notifications.
func (r *NodeRegistry) GetByNodeID(nodeID string) (*NodeInfo, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	n, ok := r.byNodeID[nodeID]
	if !ok {
		return nil, false
	}
	cp := *n
	return &cp, true
}

// ResolveEndpoints returns the ranked list of WORKING endpoints for a
// node ID, best-first: domain → direct → relay → mesh. Callers try them in
// order and fall back down the list, so a node_id lookup always yields a
// usable URL — the relay leg (an outbound tunnel) works from anywhere.
func (r *NodeRegistry) ResolveEndpoints(nodeID string) []Endpoint {
	r.mu.RLock()
	n, ok := r.byNodeID[nodeID]
	r.mu.RUnlock()
	if !ok {
		return nil
	}
	rank := func(k string) int {
		switch k {
		case EndpointDomain:
			return 0
		case EndpointDirect:
			return 1
		case EndpointRelay:
			return 2
		default:
			return 3 // mesh and anything unknown
		}
	}
	out := make([]Endpoint, 0, len(n.Endpoints))
	for _, e := range n.Endpoints {
		if e.Reachable && e.URL != "" {
			out = append(out, e)
		}
	}
	// Stable sort by kind rank (keeps publish order within a kind).
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && rank(out[j-1].Kind) > rank(out[j].Kind); j-- {
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}

// BestEndpoint returns the single best working endpoint for a node ID,
// or "" when none is known. Used by callers that need one URL (gossip
// fan-out, mother notify); callers that can retry should use
// ResolveEndpoints and fall back.
func (r *NodeRegistry) BestEndpoint(nodeID string) string {
	eps := r.ResolveEndpoints(nodeID)
	if len(eps) == 0 {
		return ""
	}
	return eps[0].URL
}

// BestReachableEndpoint returns the best endpoint for nodeID that is
// externally reachable by browsers and clients — domain, direct public IP,
// or relay. Non-public (mesh/internal-only) endpoints are skipped, so a node
// is never advertised as a browser redirect target unless it actually has one.
// Returns "" when the node has no reachable endpoint.
func (r *NodeRegistry) BestReachableEndpoint(nodeID string) string {
	r.mu.RLock()
	n, ok := r.byNodeID[nodeID]
	r.mu.RUnlock()
	if !ok {
		return ""
	}
	for _, e := range n.Endpoints {
		if e.Reachable && e.URL != "" && reachableKind(e.Kind) {
			return e.URL
		}
	}
	return ""
}

// ResolvableNode returns a node info copy with only externally reachable
// endpoints, so callers that serve public/browser traffic can pick from nodes
// that clients can actually reach.
func (r *NodeRegistry) ResolvableNode(nodeID string) (*NodeInfo, bool) {
	r.mu.RLock()
	n, ok := r.byNodeID[nodeID]
	r.mu.RUnlock()
	if !ok {
		return nil, false
	}
	cp := *n
	cp.Endpoints = nil
	for _, e := range n.Endpoints {
		if e.Reachable && e.URL != "" && reachableKind(e.Kind) {
			cp.Endpoints = append(cp.Endpoints, e)
		}
	}
	cp.Reachable = len(cp.Endpoints) > 0
	cp.ReachableKind = "none"
	cp.ReachableBase = ""
	if len(cp.Endpoints) > 0 {
		cp.ReachableKind = cp.Endpoints[0].Kind
		cp.ReachableBase = cp.Endpoints[0].URL
	}
	return &cp, true
}

// reachableKind reports whether kind is a publicly reachable endpoint kind,
// i.e. one external/browser clients can use directly or via a relay.
func reachableKind(kind string) bool {
	switch kind {
	case EndpointDomain, EndpointDirect, EndpointRelay:
		return true
	default:
		return false
	}
}

// reachableFromEndpoints derives a node's reachability from its ranked
// endpoints: a node is externally reachable when it has at least one
// reachable endpoint whose kind is domain, direct, or relay.
type reachableDerivation struct {
	reachable bool
	kind      string
	base      string
}

func reachableFromEndpoints(eps []Endpoint) reachableDerivation {
	for _, e := range eps {
		if e.Reachable && e.URL != "" && reachableKind(e.Kind) {
			return reachableDerivation{reachable: true, kind: e.Kind, base: e.URL}
		}
	}
	return reachableDerivation{reachable: false, kind: "none", base: ""}
}

// Relays returns the online nodes that can relay for others (SDD §17,
// mesh-wide relays), best-first: domain-backed relays before direct ones.
//
// A relay MUST publish a verified public base URL — that base is the prefix
// an internet client uses to reach any node tunnelled through it, so an
// unverified base would hand out unreachable URLs. Relays that never proved
// a public leg are excluded.
func (r *NodeRegistry) Relays() []NodeInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]NodeInfo, 0)
	for _, n := range r.nodes {
		if n.Online && n.Relay && n.PublicBase != "" {
			out = append(out, *n)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return relayKindRank(out[i]) < relayKindRank(out[j])
	})
	return out
}

// relayKindRank ranks a relay by how its public base is reached: a domain
// (stable, LE-backed) beats a bare public IP (churns with DHCP).
func relayKindRank(n NodeInfo) int {
	for _, e := range n.Endpoints {
		if e.URL == n.PublicBase {
			switch e.Kind {
			case EndpointDomain:
				return 0
			case EndpointDirect:
				return 1
			}
		}
	}
	return 2
}

// ReachableNodes returns online nodes that have at least one externally
// reachable endpoint (domain / direct / relay). These are the nodes that can
// serve browser or external client traffic, or be redirect/fetch targets for
// public traffic. Non-public motherTarget are intentionally excluded.
func (r *NodeRegistry) ReachableNodes() []NodeInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]NodeInfo, 0)
	for _, n := range r.nodes {
		if !n.Online {
			continue
		}
		cp := *n
		cp.Endpoints = nil
		for _, e := range n.Endpoints {
			if e.Reachable && e.URL != "" && reachableKind(e.Kind) {
				cp.Endpoints = append(cp.Endpoints, e)
			}
		}
		if len(cp.Endpoints) == 0 {
			continue
		}
		cp.Reachable = true
		cp.ReachableKind = cp.Endpoints[0].Kind
		cp.ReachableBase = cp.Endpoints[0].URL
		out = append(out, cp)
	}
	return out
}

// Count returns the number of registered nodes.
func (r *NodeRegistry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.nodes)
}

// RegisterWithSeed sends a registration request to the seed node's registry.
func RegisterWithSeed(seedURL string, info NodeInfo) error {
	data, err := json.Marshal(info)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	resp, err := NewNetClient().Post(seedURL+"/registry/register", "application/json", bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("post to %s: %w", seedURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("registry returned %d", resp.StatusCode)
	}
	return nil
}

// QueryRegistry fetches all nodes from the seed's registry.
func QueryRegistry(seedURL string) ([]NodeInfo, error) {
	resp, err := NewNetClient().Get(seedURL + "/registry/nodes")
	if err != nil {
		return nil, fmt.Errorf("get %s: %w", seedURL, err)
	}
	defer resp.Body.Close()
	var nodes []NodeInfo
	if err := json.NewDecoder(resp.Body).Decode(&nodes); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return nodes, nil
}

// QueryRelays fetches the relay list from a seed's registry: every node that
// published a verified public base URL, best-first.
func QueryRelays(seedURL string) ([]NodeInfo, error) {
	resp, err := NewNetClient().Get(seedURL + "/registry/relays")
	if err != nil {
		return nil, fmt.Errorf("get %s: %w", seedURL, err)
	}
	defer resp.Body.Close()
	var nodes []NodeInfo
	if err := json.NewDecoder(resp.Body).Decode(&nodes); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return nodes, nil
}

// MountRegistryAPI registers the /registry/* HTTP handlers using the node's
// RegisterHandler pattern (each endpoint registered separately).
//
// onRegister is an optional hook (pass none to omit): it runs after each
// successful registration. The seed node wires AddPeer here so that joiners
// become gossip peers — without it, joiners register in the registry but the
// seed never dials them back, so post-genesis logs (broadcast = mothers +
// peers) never reach the joiners and their state silently diverges.
func MountRegistryAPI(registerHandler func(string, func(http.ResponseWriter, *http.Request)), reg *NodeRegistry, onRegister ...func(NodeInfo)) {
	hook := func(NodeInfo) {}
	if len(onRegister) > 0 && onRegister[0] != nil {
		hook = onRegister[0]
	}
	registerHandler("/registry/register", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		var info NodeInfo
		if err := json.NewDecoder(r.Body).Decode(&info); err != nil {
			http.Error(w, fmt.Sprintf("bad json: %v", err), http.StatusBadRequest)
			return
		}
		if info.Addr == "" {
			http.Error(w, "addr required", http.StatusBadRequest)
			return
		}
		reg.Register(info)
		hook(info)
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]string{"status": "registered"})
	})

	// /registry/heartbeat (P1.2): tiny liveness+version ping. No process
	// payload; replies {"stale":true} when the stored record's state hash
	// differs from the node's, so the node pushes its full record.
	registerHandler("/registry/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		var hb RegistryHeartbeat
		if err := json.NewDecoder(r.Body).Decode(&hb); err != nil {
			http.Error(w, fmt.Sprintf("bad json: %v", err), http.StatusBadRequest)
			return
		}
		if hb.NodeID == "" && hb.Addr == "" {
			http.Error(w, "node_id or addr required", http.StatusBadRequest)
			return
		}
		stale, found := reg.TouchHeartbeat(hb.NodeID, hb.Addr, hb.StateHash)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"stale": stale || !found})
	})

	// P1.2 janitor: records silent past the TTL are marked offline.
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for range t.C {
			reg.SweepOffline(RegistryTTL)
		}
	}()

	registerHandler("/registry/nodes", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(reg.GetNodes())
	})

	// /registry/nodes/reachable returns nodes with their externally reachable
	// endpoints only (SDD §17): nodes that have a public leg (domain, direct,
	// or relay) and can therefore serve browser/client traffic or be redirect
	// targets. Used by the gateway to pick a reachable holder for app/process
	// serving so browsers are never pointed at non-public motherTarget.
	registerHandler("/registry/nodes/reachable", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(reg.ReachableNodes())
	})

	registerHandler("/registry/nodes/online", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(reg.GetOnlineNodes())
	})

	// /registry/processes (P1.1): the merged process dictionary — every
	// process known to the registry, one entry per process (advertised by its
	// primary only), higher epoch winning on overlap. Discovery/verification
	// read-model; membership authority stays chain-derived.
	registerHandler("/registry/processes", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(MergeProcessRefs(reg.GetNodes()))
	})

	// Relays: nodes that can serve tunnelled (NATed) nodes from the public
	// internet (SDD §17, mesh-wide relays). NATed nodes poll this to find
	// somewhere reachable to tunnel through.
	registerHandler("/registry/relays", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(reg.Relays())
	})

	registerHandler("/registry/unregister", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		var body struct {
			Addr string `json:"addr"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, fmt.Sprintf("bad json: %v", err), http.StatusBadRequest)
			return
		}
		reg.Unregister(body.Addr)
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]string{"status": "unregistered"})
	})
}
