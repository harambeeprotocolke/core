// Hash ring and role assignment (SDD v3.0 §6.3): the SCP engine assigns
// execution roles deterministically from a consistent hash ring. The mother
// (executor) of a process is the node at ring.Node(processID), and the
// children (verifiers) are the next N distinct nodes after the mother.
//
// Assignment is deterministic: the same process routes to the same mother
// under stable membership, which keeps execution ordered per process. Every
// node builds the ring from the same membership set, so all nodes derive the
// same roles for the same process — the prerequisite for parallel,
// independent verification (§6.5).
package ring

import (
	"bytes"
	"fmt"
	"sort"
	"sync"

	"github.com/harambeeprotocolke/core/crypto/hash"
)

// ringNode is a single point on the consistent hash ring: the BLAKE3 hash of
// a virtual node and the physical node it belongs to.
type ringNode struct {
	hash hash.H256
	node string
}

// HashRing is the consistent hash ring used for role assignment (SDD v3.0
// §6.3). Virtual nodes (default 100 per physical node) ensure even
// distribution of keys across nodes; Add/Remove rebalance only the keys that
// moved (consistent hashing).
type HashRing struct {
	ring         []ringNode // sorted by hash, ascending
	motherTarget int        // virtual nodes per physical node
	mothers      int        // designated mother-set size (0 = protocol default)
	mu           sync.RWMutex
	// nodeIDMap provides O(1) lookup: nodeID → URL (physical address).
	// Populated by AddNodeID; enables direct routing without ring traversal.
	nodeIDMap map[string]string // nodeID → URL
	// reverseMap provides O(1) reverse lookup: URL → nodeID.
	reverseMap map[string]string // URL → nodeID
	// capabilities maps node URL → GPU capability info for capability-based routing.
	capabilities map[string]nodeCapability
}

// NewHashRing creates a hash ring with the given number of virtual nodes per
// physical node; motherTarget <= 0 selects the spec default of 100.
func NewHashRing(motherTarget int) *HashRing {
	if motherTarget <= 0 {
		motherTarget = 100
	}
	return &HashRing{
		motherTarget: motherTarget,
		nodeIDMap:    make(map[string]string),
		reverseMap:   make(map[string]string),
		capabilities: make(map[string]nodeCapability),
	}
}

// Add inserts a physical node's virtual nodes into the ring (sorted).
func (r *HashRing) Add(node string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := 0; i < r.motherTarget; i++ {
		h := hash.Sum256([]byte(fmt.Sprintf("%s#%d", node, i)))
		r.ring = insertSorted(r.ring, ringNode{h, node})
	}
}

// Remove drops every virtual node belonging to a physical node.
func (r *HashRing) Remove(node string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.ring[:0]
	for _, p := range r.ring {
		if p.node != node {
			out = append(out, p)
		}
	}
	r.ring = out
}

// Node returns the physical node responsible for key: the first ring point at
// or after hash(key), wrapping around (consistent hashing). An empty ring
// returns "".
func (r *HashRing) Node(key string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.nodeLocked(key)
}

// NodeWithCapability returns the physical node responsible for key that also
// satisfies the given capability filter. If no node satisfies the filter,
// it falls back to the default Node() behavior.
func (r *HashRing) NodeWithCapability(key string, hasGPU bool, minGPUMemory int64) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	// Try to find a node with the required capability.
	if hasGPU {
		n := r.nodeWithCapabilityLocked(key, hasGPU, minGPUMemory)
		if n != "" {
			return n
		}
	}
	// Fallback to default behavior.
	return r.nodeLocked(key)
}

// nodeWithCapabilityLocked returns a node with the required GPU capability,
// or "" if none exists. Caller must hold r.mu.
func (r *HashRing) nodeWithCapabilityLocked(key string, hasGPU bool, minGPUMemory int64) string {
	if len(r.ring) == 0 {
		return ""
	}
	h := hash.Sum256([]byte(key))
	idx := sort.Search(len(r.ring), func(i int) bool {
		return bytes.Compare(r.ring[i].hash[:], h[:]) >= 0
	})
	if idx >= len(r.ring) {
		idx = 0
	}
	// Scan forward to find a node with the required capability.
	for i := 0; i < len(r.ring); i++ {
		pos := (idx + i) % len(r.ring)
		nodeURL := r.ring[pos].node
		if caps, ok := r.getCapability(nodeURL); ok {
			if caps.HasGPU && caps.GPUMemory >= minGPUMemory {
				return nodeURL
			}
		}
	}
	return ""
}

// getCapability returns the GPU capability for a node URL.
func (r *HashRing) getCapability(nodeURL string) (nodeCapability, bool) {
	c, ok := r.capabilities[nodeURL]
	return c, ok
}

// SetNodeCapabilities sets the GPU capabilities for a node.
func (r *HashRing) SetNodeCapabilities(nodeURL string, hasGPU bool, gpuMemory int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.capabilities == nil {
		r.capabilities = make(map[string]nodeCapability)
	}
	r.capabilities[nodeURL] = nodeCapability{HasGPU: hasGPU, GPUMemory: gpuMemory}
}

type nodeCapability struct {
	HasGPU    bool
	GPUMemory int64
}

// nodeLocked returns the physical node for key. Caller must hold r.mu (read lock).
func (r *HashRing) nodeLocked(key string) string {
	if len(r.ring) == 0 {
		return ""
	}
	h := hash.Sum256([]byte(key))
	i := sort.Search(len(r.ring), func(i int) bool { return !less(r.ring[i].hash, h) })
	if i == len(r.ring) {
		i = 0 // wrap around
	}
	return r.ring[i].node
}

// NextDistinct returns the next n distinct physical nodes after start on the
// ring, in ring order — the read-ring fallbacks for a key's primary node
// (SDD v3.0 §12.3). Returns fewer than n only when fewer distinct members
// exist; nil when start is not a member or the ring is empty.
func (r *HashRing) NextDistinct(start string, n int) []string {
	return r.nextDistinct(start, n)
}

// nextDistinct returns the next n distinct physical nodes after start on the
// ring, in ring order. Returns fewer than n only when fewer distinct members
// exist; nil when start is not a member or the ring is empty.
func (r *HashRing) nextDistinct(start string, n int) []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.ring) == 0 || n <= 0 {
		return nil
	}
	// First ring point owned by start.
	idx := -1
	for i, p := range r.ring {
		if p.node == start {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil
	}
	out := []string{}
	seen := map[string]struct{}{start: {}}
	// Walk the ring at most once around; each distinct member is added at
	// most once, so the bound is exact.
	for i := 1; i <= len(r.ring) && len(out) < n; i++ {
		cand := r.ring[(idx+i)%len(r.ring)].node
		if _, ok := seen[cand]; ok {
			continue
		}
		seen[cand] = struct{}{}
		out = append(out, cand)
	}
	return out
}

// Roles is the deterministic execution assignment for a process (SDD v3.0
// §6.3): the designated executor (mother) and the N verifier children.
//
// Mothers is the process's full designated MOTHER SET in failover order:
// the primary mother first, then its ring successors (SDD §9.2 slot-aura
// failover — a sleeping primary must never block execution; the first
// ALIVE member grants slots, exactly like the heal loop's primary-failover
// for storage holders). Mother is the primary (Mothers[0]) and is kept for
// callers that want only the designated primary.
type Roles struct {
	Mother   string
	Mothers  []string
	Children []string
}

// DefaultMotherSetSize is the protocol default number of designated mothers
// per process (SDD §9.2): the primary plus its successors on the ring. Fixed
// default, overridable per ring (and later per-process floors) via
// SetMotherSetSize. Mirrors the storage mothers' resilience philosophy —
// a process's ordering authority is replicated like its blobs.
const DefaultMotherSetSize = 3

// motherSetSize is the configured mother-set size (0 uses the default).
// Guarded by the ring mutex like the ring itself.
func (r *HashRing) motherSetSize() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.mothers > 0 {
		return r.mothers
	}
	return DefaultMotherSetSize
}

// SetMotherSetSize overrides the number of designated mothers per process
// (0 restores the protocol default). Every node must use the same size or
// they derive different failover orders for the same process.
func (r *HashRing) SetMotherSetSize(n int) {
	r.mu.Lock()
	r.mothers = n
	r.mu.Unlock()
}

// AssignRoles deterministically assigns the execution roles for a process
// (SDD v3.0 §6.3): the mother set is ring.Node(processID) plus the next
// distinct ring successors, and the children are the next n distinct nodes
// after the PRIMARY mother. Same ring + process ⇒ same roles on every node.
func (r *HashRing) AssignRoles(processID string, children int) Roles {
	mother := r.Node(processID)
	if mother == "" {
		return Roles{}
	}
	m := r.motherSetSize()
	set := append([]string{mother}, r.nextDistinct(mother, m-1)...)
	return Roles{Mother: mother, Mothers: set, Children: r.nextDistinct(mother, children)}
}

// AssignRolesWithSize is like AssignRoles but uses a specific mother set
// size instead of the ring default. Used when a process declares its own
// MotherTarget count, which controls how many nodes can execute it.
func (r *HashRing) AssignRolesWithSize(processID string, children int, motherSize int) Roles {
	mother := r.Node(processID)
	if mother == "" {
		return Roles{}
	}
	if motherSize < 1 {
		motherSize = 1
	}
	set := append([]string{mother}, r.nextDistinct(mother, motherSize-1)...)
	return Roles{Mother: mother, Mothers: set, Children: r.nextDistinct(mother, children)}
}

// Members lists the physical nodes in the ring, sorted (deterministic
// iteration and convergence checks).
func (r *HashRing) Members() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	seen := map[string]struct{}{}
	out := []string{}
	for _, p := range r.ring {
		if _, ok := seen[p.node]; !ok {
			seen[p.node] = struct{}{}
			out = append(out, p.node)
		}
	}
	sort.Strings(out)
	return out
}

// Size returns the number of physical nodes in the ring.
func (r *HashRing) Size() int { return len(r.Members()) }

// AddNodeID registers a nodeID→URL mapping for O(1) routing.
// A node can be looked up by its 32-byte ID without walking the ring.
func (r *HashRing) AddNodeID(nodeID, url string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nodeIDMap[nodeID] = url
	r.reverseMap[url] = nodeID
}

// RemoveNodeID removes a nodeID mapping.
func (r *HashRing) RemoveNodeID(nodeID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if url, ok := r.nodeIDMap[nodeID]; ok {
		delete(r.reverseMap, url)
		delete(r.nodeIDMap, nodeID)
	}
}

// NodeIDToURL returns the URL for a given nodeID in O(1).
// Returns empty string if not found.
func (r *HashRing) NodeIDToURL(nodeID string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.nodeIDMap[nodeID]
}

// URLToNodeID returns the nodeID for a given URL in O(1).
// Returns empty string if not found.
func (r *HashRing) URLToNodeID(url string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.reverseMap[url]
}

// NodeID returns the nodeID responsible for a process in O(1) using
// the pre-computed mother set, or falls back to the ring hash if no
// mapping exists.
func (r *HashRing) NodeID(processID string) string {
	// O(1) reverse lookup: find which nodeID maps to the ring-assigned URL
	url := r.Node(processID)
	if url == "" {
		return ""
	}
	r.mu.RLock()
	id := r.reverseMap[url]
	r.mu.RUnlock()
	return id
}

// less reports whether a sorts before b (byte-wise on the 32-byte hash).
func less(a, b hash.H256) bool { return string(a[:]) < string(b[:]) }

// insertSorted inserts a node into a hash-ascending slice, preserving order.
func insertSorted(ring []ringNode, n ringNode) []ringNode {
	i := sort.Search(len(ring), func(i int) bool { return !less(ring[i].hash, n.hash) })
	ring = append(ring, ringNode{})
	copy(ring[i+1:], ring[i:])
	ring[i] = n
	return ring
}
