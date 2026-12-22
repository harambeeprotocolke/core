// Package network — Gossip-Based Decentralized Peer Registry
//
// This module replaces the seed-centralized registry with a gossip-based
// peer discovery system. Every node IS the registry:
//
//   - Each node gossips its own identity on startup
//   - New nodes join by connecting to ANY known node
//   - Every node maintains a full peer list from gossip
//   - No single point of failure
//
// The registry is eventually consistent: after gossip propagates, all nodes
// have the same peer list. This is sufficient because:
//   - Node discovery is not latency-sensitive (happens once at startup)
//   - Gossip convergence is fast (a few seconds for a small mesh)
//   - The hash ring is derived from the registry, so all nodes compute
//     the same role assignments once they converge

package network

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"
)

// PeerInfo is the information each node broadcasts about itself.
type PeerInfo struct {
	// ID is the node's name (e.g., "n1", "n2").
	ID string `json:"id"`
	// Addr is the node's HTTP address (e.g., "172.20.0.11:8080").
	Addr string `json:"addr"`
	// Role is the node's declared role (full, lite, gateway).
	Role string `json:"role"`
	// LastSeen is when this info was last received.
	LastSeen time.Time `json:"-"`
	// Online tracks whether the node is reachable.
	Online bool `json:"online"`
}

// PeerRegistry is a gossip-based decentralized peer registry.
// Every node maintains this locally, and it's kept in sync via gossip.
type PeerRegistry struct {
	mu    sync.RWMutex
	self  PeerInfo            // this node's own info
	peers map[string]PeerInfo // addr → PeerInfo

	// transport is used for gossiping peer info.
	transport Transport

	// gossipInterval is how often this node broadcasts its own info.
	gossipInterval time.Duration

	// staleAfter marks a peer as offline if not seen for this duration.
	staleAfter time.Duration

	stop chan struct{}
}

// NewPeerRegistry creates a gossip-based peer registry.
func NewPeerRegistry(self PeerInfo, transport Transport) *PeerRegistry {
	return &PeerRegistry{
		self:           self,
		peers:          make(map[string]PeerInfo),
		transport:      transport,
		gossipInterval: 10 * time.Second,
		staleAfter:     60 * time.Second,
		stop:           make(chan struct{}),
	}
}

// Start begins the background gossip loop that broadcasts this node's
// identity and prunes stale peers.
func (pr *PeerRegistry) Start(ctx context.Context) {
	go pr.gossipLoop(ctx)
	go pr.stalePruneLoop(ctx)
}

// Stop stops the background loops.
func (pr *PeerRegistry) Stop() {
	close(pr.stop)
}

// Register adds or updates a peer from a gossip message.
func (pr *PeerRegistry) Register(info PeerInfo) {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	info.LastSeen = time.Now()
	info.Online = true
	pr.peers[info.Addr] = info
	log.Printf("registry: peer %s at %s (role=%s) registered", info.ID, info.Addr, info.Role)
}

// Deregister marks a peer as offline.
func (pr *PeerRegistry) Deregister(addr string) {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	if p, ok := pr.peers[addr]; ok {
		p.Online = false
		pr.peers[addr] = p
		log.Printf("registry: peer at %s marked offline", addr)
	}
}

// Peers returns all known peers (online and offline).
func (pr *PeerRegistry) Peers() []PeerInfo {
	pr.mu.RLock()
	defer pr.mu.RUnlock()
	out := make([]PeerInfo, 0, len(pr.peers))
	for _, p := range pr.peers {
		out = append(out, p)
	}
	return out
}

// OnlinePeers returns only online peers.
func (pr *PeerRegistry) OnlinePeers() []PeerInfo {
	pr.mu.RLock()
	defer pr.mu.RUnlock()
	var out []PeerInfo
	for _, p := range pr.peers {
		if p.Online {
			out = append(out, p)
		}
	}
	return out
}

// Addrs returns all online peer addresses.
func (pr *PeerRegistry) Addrs() []string {
	pr.mu.RLock()
	defer pr.mu.RUnlock()
	var out []string
	for _, p := range pr.peers {
		if p.Online {
			out = append(out, p.Addr)
		}
	}
	return out
}

// PeerAddrs returns addresses of online peers (excluding self).
func (pr *PeerRegistry) PeerAddrs() []string {
	pr.mu.RLock()
	defer pr.mu.RUnlock()
	var out []string
	for _, p := range pr.peers {
		if p.Online && p.Addr != pr.self.Addr {
			out = append(out, p.Addr)
		}
	}
	return out
}

// Self returns this node's own info.
func (pr *PeerRegistry) Self() PeerInfo {
	return pr.self
}

// gossipLoop periodically broadcasts this node's identity to all peers.
func (pr *PeerRegistry) gossipLoop(ctx context.Context) {
	ticker := time.NewTicker(pr.gossipInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-pr.stop:
			return
		case <-ticker.C:
			pr.broadcastSelf()
		}
	}
}

func (pr *PeerRegistry) broadcastSelf() {
	raw, err := json.Marshal(pr.self)
	if err != nil {
		return
	}
	// Broadcast on the peer topic — all nodes receive this.
	if err := pr.transport.Publish(context.Background(), TopicPeer, raw); err != nil {
		log.Printf("registry: gossip self: %v", err)
	}
}

// stalePruneLoop marks peers as offline if not seen for staleAfter.
func (pr *PeerRegistry) stalePruneLoop(ctx context.Context) {
	ticker := time.NewTicker(pr.staleAfter / 2)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-pr.stop:
			return
		case <-ticker.C:
			pr.pruneStale()
		}
	}
}

func (pr *PeerRegistry) pruneStale() {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	now := time.Now()
	for addr, p := range pr.peers {
		if p.Online && now.Sub(p.LastSeen) > pr.staleAfter {
			p.Online = false
			pr.peers[addr] = p
			log.Printf("registry: peer %s at %s marked stale (offline)", p.ID, addr)
		}
	}
}

// HandlePeerGossip processes an incoming peer gossip message.
func (pr *PeerRegistry) HandlePeerGossip(payload []byte) {
	var info PeerInfo
	if err := json.Unmarshal(payload, &info); err != nil {
		log.Printf("registry: bad peer gossip: %v", err)
		return
	}
	if info.Addr == pr.self.Addr {
		return // ignore self
	}
	pr.Register(info)
}

// TopicPeer is the gossip topic for peer identity broadcasting.
const TopicPeer Topic = "peer"

// GossipPeerInfo is the message format for peer gossip.
type GossipPeerInfo struct {
	Peers []PeerInfo `json:"peers"`
}

// BroadcastPeers sends the full peer list to a specific peer (for initial sync).
func (pr *PeerRegistry) BroadcastPeers(ctx context.Context, addr string) error {
	pr.mu.RLock()
	peers := make([]PeerInfo, 0, len(pr.peers)+1)
	peers = append(peers, pr.self)
	for _, p := range pr.peers {
		peers = append(peers, p)
	}
	pr.mu.RUnlock()

	raw, err := json.Marshal(GossipPeerInfo{Peers: peers})
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	// Send via Publish — the transport delivers to specific peers.
	return pr.transport.Publish(ctx, TopicPeer, raw)
}

// MergePeers merges a received peer list into the local registry.
func (pr *PeerRegistry) MergePeers(peers []PeerInfo) {
	for _, p := range peers {
		if p.Addr == pr.self.Addr {
			continue
		}
		pr.Register(p)
	}
}

// HashRingAddrs returns the addresses of all online peers in hash-ring
// compatible format for role assignment.
func (pr *PeerRegistry) HashRingAddrs() []string {
	pr.mu.RLock()
	defer pr.mu.RUnlock()
	var out []string
	for _, p := range pr.peers {
		if p.Online {
			out = append(out, p.Addr)
		}
	}
	return out
}
