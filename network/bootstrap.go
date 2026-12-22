package network

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"
)

// BootstrapServer is a lightweight peer discovery service. Nodes register
// their public IP:port on startup, and other nodes query for active peers.
//
// The server is stateless — it keeps an in-memory map of recently-seen
// nodes and prunes stale entries every 60 seconds. A single instance
// serves the whole network; anyone can run one.
//
// Usage (server side):
//
//	bs := NewBootstrapServer()
//	go bs.Listen(":7070")
//
// Usage (client side):
//
//	peers, err := QueryBootstrap("bootstrap.harambee.net:7070")
type BootstrapServer struct {
	mu    sync.RWMutex
	peers map[string]peerEntry // key = addr (e.g. "1.2.3.4:8080")
}

type peerEntry struct {
	ID        string    `json:"id"`
	Addr      string    `json:"addr"`
	LastSeen  time.Time `json:"-"`
	LastSeenN int64     `json:"last_seen"`
}

// NewBootstrapServer creates a new bootstrap server.
func NewBootstrapServer() *BootstrapServer {
	bs := &BootstrapServer{
		peers: map[string]peerEntry{},
	}
	go bs.pruneLoop()
	return bs
}

// Listen starts the bootstrap server on the given address.
func (bs *BootstrapServer) Listen(addr string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/register", bs.handleRegister)
	mux.HandleFunc("/peers", bs.handlePeers)
	mux.HandleFunc("/health", bs.handleHealth)
	return http.ListenAndServe(addr, mux)
}

// handleRegister receives a node registration (POST with JSON body).
func (bs *BootstrapServer) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID   string `json:"id"`
		Addr string `json:"addr"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	if req.Addr == "" {
		http.Error(w, "addr required", http.StatusBadRequest)
		return
	}

	bs.mu.Lock()
	bs.peers[req.Addr] = peerEntry{
		ID:       req.ID,
		Addr:     req.Addr,
		LastSeen: time.Now(),
	}
	bs.mu.Unlock()

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

// handlePeers returns all active peers (last seen within 120 seconds).
func (bs *BootstrapServer) handlePeers(w http.ResponseWriter, r *http.Request) {
	bs.mu.RLock()
	var peers []peerEntry
	cutoff := time.Now().Add(-120 * time.Second)
	for _, p := range bs.peers {
		if p.LastSeen.After(cutoff) {
			peers = append(peers, p)
		}
	}
	bs.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"peers": peers})
}

// handleHealth returns server status.
func (bs *BootstrapServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	bs.mu.RLock()
	count := len(bs.peers)
	bs.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"status": "ok", "peers": count})
}

// pruneLoop removes stale peers every 60 seconds.
func (bs *BootstrapServer) pruneLoop() {
	t := time.NewTicker(60 * time.Second)
	defer t.Stop()
	for range t.C {
		bs.mu.Lock()
		cutoff := time.Now().Add(-120 * time.Second)
		for addr, p := range bs.peers {
			if p.LastSeen.Before(cutoff) {
				delete(bs.peers, addr)
			}
		}
		bs.mu.Unlock()
	}
}

// QueryBootstrap fetches the peer list from a bootstrap server.
// Returns a list of addresses (e.g. ["1.2.3.4:8080", "5.6.7.8:8080"]).
func QueryBootstrap(bootstrapURL string) ([]string, error) {
	resp, err := NewNetClient().Get(bootstrapURL + "/peers")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var out struct {
		Peers []struct {
			ID   string `json:"id"`
			Addr string `json:"addr"`
		} `json:"peers"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}

	var addrs []string
	for _, p := range out.Peers {
		addrs = append(addrs, p.Addr)
	}
	return addrs, nil
}

// RegisterWithBootstrap sends a registration to a bootstrap server.
func RegisterWithBootstrap(bootstrapURL, nodeID, addr string) error {
	body, _ := json.Marshal(map[string]string{"id": nodeID, "addr": addr})
	resp, err := NewNetClient().Post(bootstrapURL+"/register", "application/json",
		strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}
