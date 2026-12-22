package network

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/harambeeprotocolke/core/netcfg"
)

// HTTPTransport is the HTTP-first P2P backend (DR-7). Each node exposes a
// /gossip endpoint; Publish POSTs envelopes to all known peers. Discovery is
// deterministic: peers are registered via AddPeer from configured bootstrap
// URLs (and the /gossip sender learns about the sender).
type HTTPTransport struct {
	addr          string
	advertiseAddr string // preserved through TLS upgrade

	mu    sync.Mutex
	peers map[string]struct{}
	// peerOrder keeps peer URLs stable for deterministic fan-out.
	peerOrder []string

	handler Handler

	mux    *http.ServeMux
	server *http.Server
	client *http.Client
	ln     net.Listener // kept for TLS upgrade
}

// NewHTTPTransport binds a gossip server on the given address (":0" picks a
// free port; use Address() to learn the actual bound address).
func NewHTTPTransport(addr string) (*HTTPTransport, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("network: listen %s: %w", addr, err)
	}
	t := &HTTPTransport{
		addr:      "http://" + ln.Addr().String(),
		peers:     map[string]struct{}{},
		peerOrder: []string{},
		client:    newGossipClient(),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/gossip", t.handleGossip)
	t.mux = mux
	t.ln = ln
	t.server = &http.Server{Handler: mux}
	go func() {
		_ = t.server.Serve(ln) //nolint:errcheck // server lifetime tied to Close
	}()
	return t, nil
}

// withCORS wraps a READ route with permissive CORS so browser apps served
// from ONE node (e.g. the explorer at /apps/explorer/ on n1) can query the
// OTHER nodes' read APIs directly (stats, status, registry). Without it the
// browser blocks those cross-origin responses and UIs that fan out per-node
// silently degrade to showing only the serving node.
//
// It is applied per ROUTE, never to the whole mux (progress.md §18.40):
// a mutating route must not be reachable from a page the operator happens to
// have open. Routes registered through HandleFunc get no CORS headers at all,
// so a browser cannot read their responses and — because the preflight for
// anything beyond a simple request fails — cannot send a credentialed-shaped
// request either.
func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Plain (non-preflight) requests get the header too, so simple GETs
		// and POSTs readable cross-origin.
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ListenerAddr returns the raw listener address (e.g. "127.0.0.1:54321").
func (t *HTTPTransport) ListenerAddr() string {
	return t.ln.Addr().String()
}

// UpgradeTLS stops the plain HTTP server and restarts it with TLS using the
// provided certificate and key files. The address changes from http:// to
// https:// so gossip peers use the encrypted transport.
func (t *HTTPTransport) UpgradeTLS(certFile, keyFile string) error {
	// Shut down the plain HTTP server and its listener.
	if err := t.server.Close(); err != nil {
		return fmt.Errorf("network: close plain server: %w", err)
	}
	// Close the old listener to release the port.
	addr := t.ln.Addr().String()
	_ = t.ln.Close()
	// Load the certificate.
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("network: load TLS cert: %w", err)
	}
	// Update address scheme to HTTPS. Preserve the advertise address if set
	// (Docker/NAT: bind 0.0.0.0:8080 but advertise 172.21.0.11:8080).
	if t.advertiseAddr != "" {
		t.addr = "https://" + t.advertiseAddr
	} else {
		t.addr = "https://" + addr
	}
	// Re-listen on the same port with TLS.
	newLn, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("network: re-listen for TLS: %w", err)
	}
	t.ln = newLn
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
		ClientAuth:   tls.NoClientCert,
	}
	tlsLn := tls.NewListener(newLn, tlsCfg)
	t.server = &http.Server{Handler: t.mux}
	go func() {
		_ = t.server.Serve(tlsLn) //nolint:errcheck
	}()
	return nil
}

// TLSConfigFunc is a callback that returns a tls.Config for the server.
// Used for Let's Encrypt (autocert) where the cert is provisioned on-demand.
type TLSConfigFunc func() *tls.Config

// UpgradeTLSConfig upgrades the transport to HTTPS using a custom tls.Config.
// Used for Let's Encrypt (autocert) where the cert is provisioned on-demand.
func (t *HTTPTransport) UpgradeTLSConfig(configFn TLSConfigFunc) error {
	if err := t.server.Close(); err != nil {
		return fmt.Errorf("network: close plain server: %w", err)
	}
	// Close the old listener to release the port.
	addr := t.ln.Addr().String()
	_ = t.ln.Close()
	if t.advertiseAddr != "" {
		t.addr = "https://" + t.advertiseAddr
	} else {
		t.addr = "https://" + addr
	}
	newLn, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("network: re-listen for TLS: %w", err)
	}
	t.ln = newLn
	tlsLn := tls.NewListener(newLn, configFn())
	t.server = &http.Server{Handler: t.mux}
	go func() {
		_ = t.server.Serve(tlsLn)
	}()
	return nil
}

// Address returns the bound reachable address.
func (t *HTTPTransport) Address() string { return t.addr }

// SetAdvertiseAddr overrides the address the node advertises to peers.
// Use this when the bind address differs from the reachable address
// (Docker, NAT, cloud): e.g. bind 0.0.0.0:8080 but advertise
// harambee-n1:8080.
func (t *HTTPTransport) SetAdvertiseAddr(addr string) {
	t.advertiseAddr = addr
	t.addr = addr
}

// AddPeer registers a peer URL for direct delivery.
func (t *HTTPTransport) AddPeer(addr string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.peers[addr]; ok {
		return
	}
	t.peers[addr] = struct{}{}
	t.peerOrder = append(t.peerOrder, addr)
}

// RemovePeer unregisters a peer URL: gossip delivery and peer enumeration
// stop targeting it. Idempotent (removing an unknown peer is a no-op).
// A partition test — or an operator severing a link — calls this to cut
// wires without stopping the node; re-AddPeer restores the link. Discovery
// may re-add a peer when the severed side gossips to us (handleGossip's
// deterministic-discovery rule), so a hard partition needs BOTH sides to
// remove each other.
func (t *HTTPTransport) RemovePeer(addr string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.peers[addr]; !ok {
		return
	}
	delete(t.peers, addr)
	for i, p := range t.peerOrder {
		if p == addr {
			t.peerOrder = append(t.peerOrder[:i], t.peerOrder[i+1:]...)
			break
		}
	}
}

// Peers returns the known peer URLs.
func (t *HTTPTransport) Peers() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]string, len(t.peerOrder))
	copy(out, t.peerOrder)
	return out
}

// HandleFunc registers a MUTATING endpoint. No CORS headers are emitted for
// it, so browsers cannot call it cross-origin (progress.md §18.40).
func (t *HTTPTransport) HandleFunc(pattern string, h func(w http.ResponseWriter, r *http.Request)) {
	t.mux.HandleFunc(pattern, h)
}

// HandleFuncRead registers a read endpoint and makes it answer permissive
// CORS: cross-origin browser reads of public protocol data are the one class
// CORS exists for. Register only handlers that never mutate node state — the
// header is what tells a browser it may read this node's answer.
func (t *HTTPTransport) HandleFuncRead(pattern string, h func(w http.ResponseWriter, r *http.Request)) {
	t.mux.Handle(pattern, withCORS(http.HandlerFunc(h)))
}

// ServePlain binds an ADDITIONAL plain-HTTP listener that serves the SAME mux
// as the main transport, and returns the bound address plus a stop function.
//
// It exists for a local TLS-terminating edge that must not disturb the node's
// own listener: cloudflared runs as a child of this process and forwards the
// public hostname to a loopback cleartext origin, while the node keeps serving
// HTTPS to LAN peers and gossip on its original port. Binding loopback keeps
// the cleartext surface local — it is never the node's advertised address.
//
// The listener is independent of the main one, so a later TLS upgrade of the
// transport (UpgradeTLS / UpgradeTLSConfig) does not touch it.
func (t *HTTPTransport) ServePlain(addr string) (string, func(), error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", nil, fmt.Errorf("network: plain listen %s: %w", addr, err)
	}
	srv := &http.Server{Handler: t.mux}
	go func() {
		_ = srv.Serve(ln) //nolint:errcheck // lifetime owned by the stop func
	}()
	stop := func() {
		_ = srv.Close()
		_ = ln.Close()
	}
	return ln.Addr().String(), stop, nil
}

// SetHandler installs the message handler.
func (t *HTTPTransport) SetHandler(h Handler) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.handler = h
}

// Publish sends a payload to all known peers on a topic (hop 0).
func (t *HTTPTransport) Publish(ctx context.Context, topic Topic, payload []byte) error {
	return t.publishToPeers(ctx, topic, payload, 0)
}

// Republish forwards a payload onward with an explicit hop count, used by the
// node layer to re-gossip received messages with bounded fan-out.
func (t *HTTPTransport) Republish(ctx context.Context, topic Topic, payload []byte, hop int) error {
	return t.publishToPeers(ctx, topic, payload, hop)
}

// PublishToProcess sends a payload only to the specified peers (typically the
// mothers of a specific process). This is the process-scoped gossip path that
// avoids the O(N²) amplification of broadcasting to all peers.
func (t *HTTPTransport) PublishToProcess(ctx context.Context, topic Topic, payload []byte, peers []string) error {
	if len(peers) == 0 {
		return nil
	}

	env := Envelope{From: t.addr, Topic: topic, Payload: payload, Hop: 0}
	body, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("network: marshal envelope: %w", err)
	}
	for _, peer := range peers {
		if err := t.post(ctx, peer, body); err != nil {
			// Gossip is best-effort; a dead peer must not block the mesh.
			continue
		}
	}
	return nil
}

// RepublishToProcess forwards a payload onward with an explicit hop count, but
// only to the specified peers (typically the mothers of a specific process).
func (t *HTTPTransport) RepublishToProcess(ctx context.Context, topic Topic, payload []byte, hop int, peers []string) error {
	if len(peers) == 0 || hop >= HopLimit {
		return nil
	}

	env := Envelope{From: t.addr, Topic: topic, Payload: payload, Hop: hop}
	body, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("network: marshal envelope: %w", err)
	}
	for _, peer := range peers {
		if err := t.post(ctx, peer, body); err != nil {
			continue
		}
	}
	return nil
}

func (t *HTTPTransport) publishToPeers(ctx context.Context, topic Topic, payload []byte, hop int) error {
	t.mu.Lock()
	peers := make([]string, len(t.peerOrder))
	copy(peers, t.peerOrder)
	t.mu.Unlock()

	env := Envelope{From: t.addr, Topic: topic, Payload: payload, Hop: hop}
	body, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("network: marshal envelope: %w", err)
	}
	for _, peer := range peers {
		if err := t.post(ctx, peer, body); err != nil {
			// Gossip is best-effort; a dead peer must not block the mesh.
			continue
		}
	}
	return nil
}

// maxGossipEnvelope bounds one /gossip request body. An envelope carries a
// single log or protocol record, never a snapshot; the ceiling exists so an
// unauthenticated POST cannot make the node allocate without limit.
const maxGossipEnvelope = 8 << 20

// unverifiedOrigin is the sender label handed to the node handler when a
// gossip envelope's claimed origin could not be authenticated. It is a
// constant so the label can never be mistaken for an address.
const unverifiedOrigin = "<unverified>"

// handleGossip receives an envelope, enforces the hop limit, and delivers it
// to the node handler. Forwarding is the node layer's decision (via
// Republish), so a rejected log is never propagated further.
func (t *HTTPTransport) handleGossip(w http.ResponseWriter, r *http.Request) {
	var env Envelope
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxGossipEnvelope)).Decode(&env); err != nil {
		http.Error(w, "bad envelope", http.StatusBadRequest)
		return
	}
	if env.Hop >= HopLimit {
		w.WriteHeader(http.StatusOK) // dropped, not an error
		return
	}
	// Deterministic discovery: anyone we hear from becomes a peer, so the
	// mesh self-heals without static config (the /gossip sender learns about
	// the sender). The claimed origin is NOT identity, though: it only becomes
	// a peer when the claim is consistent with who actually connected (see
	// originIsAuthentic). Otherwise one POST could plant an arbitrary URL in
	// the peer list, and every later fan-out — including log- and
	// membership-carrying gossip — would be dialed to a host of the sender's
	// choosing (blind SSRF plus traffic redirection), which is strictly more
	// than the delivery it just attempted.
	from := unverifiedOrigin
	if env.From != "" && t.originIsAuthentic(env.From, r) {
		from = env.From
		t.AddPeer(env.From)
	}
	t.mu.Lock()
	h := t.handler
	t.mu.Unlock()
	if h != nil {
		h(r.Context(), from, env.Topic, env.Payload, env.Hop)
	}
	w.WriteHeader(http.StatusOK)
}

// originIsAuthentic reports whether a gossip envelope's claimed origin may be
// learned as a peer.
//
// The claim is accepted when it is a well-formed http(s) URL that either (a)
// is already a peer we dial ourselves — nothing new is learned — or (b) names
// the same IP the request actually came from. A name-form claim is refused:
// deciding it would mean resolving a host the sender chose, which is the SSRF
// this check exists to prevent. Name-form peers are still discovered through
// the /peers handshake, bootstrap configuration and mother-notifies, so
// refusing them here costs discovery only for callers that cannot prove the
// address they advertise.
func (t *HTTPTransport) originIsAuthentic(claim string, r *http.Request) bool {
	u, err := url.Parse(claim)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return false
	}
	if t.hasPeer(claim) {
		return true
	}
	remote := r.RemoteAddr
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	claimed := net.ParseIP(u.Hostname())
	actual := net.ParseIP(remote)
	return claimed != nil && actual != nil && claimed.Equal(actual)
}

// hasPeer reports whether addr is already a registered peer.
func (t *HTTPTransport) hasPeer(addr string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, ok := t.peers[addr]
	return ok
}

// SetBlocker installs the owning node's outbound firewall on the transport's
// gossip client: re-gossip dials (Republish / PublishToProcess) must honor
// the same severed-link list as every node-layer dial, or a partition leaks
// logs across the cut through the transport's own client (observed: island
// B's designated mother applied island A's commits MID-partition because B's
// mothers-only re-gossip dialed across the seam unfiltered). Pass nil to
// restore the unfiltered client.
func (t *HTTPTransport) SetBlocker(b *NetBlocker) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if b == nil {
		t.client = newGossipClient()
		return
	}
	t.client = b.Client()
}

// gossipClient returns the transport's dial client under the peers lock (the
// client can be swapped at runtime by SetBlocker).
func (t *HTTPTransport) gossipClient() *http.Client {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.client
}

func (t *HTTPTransport) post(ctx context.Context, peer string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, peer+"/gossip", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.gossipClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("network: peer %s returned %d", peer, resp.StatusCode)
	}
	return nil
}

// Close shuts the HTTP server down.
//
// A drain timeout is not a close failure: Shutdown leaves the server open when
// its context expires, so a long-lived gossip stream could otherwise make a
// node's shutdown return context.DeadlineExceeded — and callers (node.Close,
// the chaos victim) surface it as a fatal error although the node was meant to
// go away. Force-close after the graceful window and report only a real close
// failure.
func (t *HTTPTransport) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := t.server.Shutdown(ctx); err != nil {
		return t.server.Close()
	}
	return nil
}

// newGossipClient returns an HTTP client that skips TLS verification.
// Required for node-to-node gossip when using Let's Encrypt certs
// (self-signed during ACME provisioning, or cross-node cert differences).
func newGossipClient() *http.Client {
	return NewNetClient()
}

// NewNetClient returns the shared mesh HTTP client (see netcfg).
// Used by all node-to-node HTTP calls (gossip, registry, bootstrap).
func NewNetClient() *http.Client {
	return netcfg.NewNetClient()
}

// NetBlocker is ONE NODE's outbound firewall: hosts added here refuse every
// dial made through clients minted from this blocker — the"severed link" a
// real partition produces for direct mother dials (slot fetches, counter
// probes, notify) that bypass peer lists. Block lists are per-node (a cut
// between A and B blocks the link on BOTH machines; A can still reach its
// island partners). Production use: an operator firewall switch; chaos use:
// the partition test's cut.
type NetBlocker struct {
	mu      sync.RWMutex
	blocked map[string]struct{}
}

// NewNetBlocker returns an empty blocker (everything dialable).
func NewNetBlocker() *NetBlocker { return &NetBlocker{blocked: map[string]struct{}{}} }

// Block severs outbound dials to the given base URL (scheme-agnostic
// host:port matching).
func (b *NetBlocker) Block(base string) {
	hp := hostPortOf(base)
	b.mu.Lock()
	b.blocked[hp] = struct{}{}
	b.mu.Unlock()
}

// Unblock restores a severed link.
func (b *NetBlocker) Unblock(base string) {
	hp := hostPortOf(base)
	b.mu.Lock()
	delete(b.blocked, hp)
	b.mu.Unlock()
}

// Client mints a mesh client that honors this blocker's list.
func (b *NetBlocker) Client() *http.Client {
	c := NewNetClient()
	c.Transport = &blockTransport{blocker: b, inner: c.Transport}
	return c
}

// hostPortOf reduces a URL to its host:port for block matching.
func hostPortOf(raw string) string {
	u := raw
	for _, p := range []string{"https://", "http://"} {
		u = strings.TrimPrefix(u, p)
	}
	if i := strings.Index(u, "/"); i >= 0 {
		u = u[:i]
	}
	return u
}

// blockTransport refuses dials to blocked host:ports (a partitioned link
// fails FAST, like an unreachable network, not after the 5s timeout).
type blockTransport struct {
	blocker *NetBlocker
	inner   http.RoundTripper
}

func (b *blockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	b.blocker.mu.RLock()
	_, blocked := b.blocker.blocked[req.URL.Host]
	b.blocker.mu.RUnlock()
	if blocked {
		return nil, fmt.Errorf("network: link to %s severed (partition)", req.URL.Host)
	}
	return b.inner.RoundTrip(req)
}
