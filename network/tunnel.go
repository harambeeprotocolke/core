package network

// The tunnel is the guaranteed leg of node reachability (SDD §17):
//
//	A node that cannot accept inbound connections (CGNAT, enterprise
//	firewall, Docker without host forwarding) holds a persistent OUTBOUND
//	long-poll connection to a reachable relay (typically the seed/gateway).
//	The relay serves the node's content at:
//
//	    https://<relay>/gw/<node_id>/<path>
//
//	and forwards each request through the tunnel: the relay enqueues it,
//	the node's poll loop picks it up, executes it against its local HTTP
//	server, and POSTs the response back. Because only OUTBOUND connections
//	are used, the relay leg works from any network — this is what makes
//	"every node_id is reachable from anywhere" true.
//
//	Security note: like the rest of the mesh today, tunnels are
//	unauthenticated (anyone knowing a node_id may route through the relay).
//	Future work: tunnel open tokens issued by the relay.
//

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// TunnelRequest is one relayed request, enqueued by the relay and picked up
// by the tunneled node's poll loop. Body is []byte (JSON base64).
type TunnelRequest struct {
	ID     string `json:"id"`
	Method string `json:"method"`
	Path   string `json:"path"` // stripped of the /gw/<node_id> prefix
	CType  string `json:"ctype,omitempty"`
	Body   []byte `json:"body,omitempty"`
}

// TunnelResponse is the tunneled node's answer, POSTed back to the relay.
type TunnelResponse struct {
	ID     string `json:"id"`
	Status int    `json:"status"`
	CType  string `json:"ctype"`
	Body   []byte `json:"body,omitempty"`
}

const (
	tunnelMaxBody    = 256 << 20        // 256 MiB per relayed request
	tunnelRelayWait  = 30 * time.Second // how long the caller waits for the tunneled answer
	tunnelStreamWait = 10 * time.Second // long-poll cadence (woken instantly on enqueue)

	// MaxTunnelRelays is how many relays a single node holds tunnels to at
	// once (SDD §17). More than one gives client-side failover: the node
	// publishes one endpoint per relay and callers fall back down the list.
	MaxTunnelRelays = 3

	// tunnelMaxFailures is how many consecutive stream failures make the
	// client abandon a relay and let the supervisor re-pick. Without this a
	// dead relay would be retried forever and the node would never rotate.
	tunnelMaxFailures = 5

	// tunnelAliveWindow is how recently a node must have polled the relay
	// for the relay to accept requests on its behalf. Anything older is a
	// node that tunnels elsewhere, so we answer 503 immediately instead of
	// holding the caller for the full tunnelRelayWait.
	tunnelAliveWindow = tunnelStreamWait + 20*time.Second
)

// tunnelPollTimeout is how long the client holds each long-poll open. A
// package variable (not a const) so tests can shorten it — production uses
// 20s to keep idle tunnels cheap. It does NOT affect request latency: the
// relay wakes the poller instantly when it enqueues work.
var tunnelPollTimeout = 20 * time.Second

// ── Relay incentive (SDD §17 economics) ─────────────────────────────────
//
// A relay spends its bandwidth carrying browser traffic for NATed peers.
// When enabled (EnableRelayMeter, called by public-leg nodes), every
// relayed request is metered; tunnelled nodes poll GET /gw/meter each
// epoch and settle the accrued fee with an hb `transfer` (chain-auditable),
// reporting the txid via POST /gw/paid. A defaulter beyond its grace
// window gets 503 from /gw/… — relaying is a service, not charity.

var (
	relayMeterMu sync.Mutex
	relayMtr     *relayMeter
)

// EnableRelayMeter turns on usage metering for THIS relay with the
// operator's hb wallet as the payee. Called when a node with a verified
// public leg starts serving as a relay.
func EnableRelayMeter(wallet string) {
	relayMeterMu.Lock()
	defer relayMeterMu.Unlock()
	relayMtr = newRelayMeter(wallet)
}

// RelayMeterEnabled reports whether metering is active.
func RelayMeterEnabled() bool {
	relayMeterMu.Lock()
	defer relayMeterMu.Unlock()
	return relayMtr != nil
}

// RelayTarget is one relay a node can tunnel through. URL is the relay's
// VERIFIED public base (same value it published in the registry), which is
// also the prefix of the tunnelled node's own public URL.
type RelayTarget struct {
	URL        string `json:"url"`         // tunnel endpoint, e.g. https://relay.example.org
	PublicBase string `json:"public_base"` // verified public base (no /gw suffix)
}

// GatewayURL is how an internet client reaches nodeID through this relay:
// https://<relay-public-base>/gw/<node_id>/. The relay leg is publicly
// reachable purely because the relay itself was verified public.
func (t RelayTarget) GatewayURL(nodeID string) string {
	return strings.TrimSuffix(strings.TrimSuffix(t.URL, "/"), "/gw/"+nodeID) + "/gw/" + nodeID
}

// tunnelRelay keeps per-node FIFO request queues and pending-response maps.
type tunnelRelay struct {
	mu       sync.Mutex
	queues   map[string][]*TunnelRequest                // nodeID → queued requests
	pending  map[string]map[string]chan *TunnelResponse // nodeID → reqID → done
	lastSeen map[string]time.Time                       // nodeID → last poll
	wake     map[string]chan struct{}                   // nodeID → poller wakeup (close+replace on enqueue)
}

func newTunnelRelay() *tunnelRelay {
	return &tunnelRelay{
		queues:   map[string][]*TunnelRequest{},
		pending:  map[string]map[string]chan *TunnelResponse{},
		lastSeen: map[string]time.Time{},
		wake:     map[string]chan struct{}{},
	}
}

// MountTunnelRelayAPI mounts the relay-side /gw/* handlers on a reachable
// node (seed or gateway). Patterns are registered on the same ServeMux as
// the access API; Go's most-specific-wins routing keeps /gw/stream/ and
// /gw/respond/ distinct from the /gw/{node}/{rest...} tunnel path.
func MountTunnelRelayAPI(registerHandler func(string, func(http.ResponseWriter, *http.Request))) {
	tr := newTunnelRelay()

	// Long-poll: the tunneled node asks "anything for me?" and gets the
	// next queued request (or {} after the timeout). A pending request
	// wakes the poller instantly via the wake channel — no 10s latency.
	registerHandler("/gw/stream/{node}", func(w http.ResponseWriter, r *http.Request) {
		nodeID := r.PathValue("node")
		wait := tunnelStreamWait
		if t := r.URL.Query().Get("timeout"); t != "" {
			var v int
			if _, err := fmt.Sscanf(t, "%d", &v); err == nil && v > 0 && v <= 60 {
				wait = time.Duration(v) * time.Second
			}
		}
		deadline := time.Now().Add(wait)
		for {
			tr.mu.Lock()
			if q := tr.queues[nodeID]; len(q) > 0 {
				req := q[0]
				if len(q) == 1 {
					delete(tr.queues, nodeID)
				} else {
					tr.queues[nodeID] = q[1:]
				}
				tr.lastSeen[nodeID] = time.Now()
				tr.mu.Unlock()
				writeJSON(w, req)
				return
			}
			tr.lastSeen[nodeID] = time.Now()
			ch := tr.wake[nodeID]
			if ch == nil {
				ch = make(chan struct{})
				tr.wake[nodeID] = ch
			}
			tr.mu.Unlock()
			select {
			case <-ch:
				continue // a request was enqueued — recheck
			case <-time.After(time.Until(deadline)):
				writeJSON(w, struct{}{})
				return
			}
		}
	})

	// The tunneled node posts back the response for a request ID.
	registerHandler("/gw/respond/{node}", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		nodeID := r.PathValue("node")
		var resp TunnelResponse
		if err := json.NewDecoder(io.LimitReader(r.Body, tunnelMaxBody)).Decode(&resp); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		tr.mu.Lock()
		var ch chan *TunnelResponse
		if pm, ok := tr.pending[nodeID]; ok {
			ch = pm[resp.ID]
			delete(pm, resp.ID)
			if len(pm) == 0 {
				delete(tr.pending, nodeID)
			}
		}
		tr.mu.Unlock()
		if ch != nil {
			ch <- &resp
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok")) //nolint:errcheck
	})

	// The relay incentive endpoints: the payment oracle and the
	// settlement receipt. Dormant until EnableRelayMeter is called.
	relayMeterMu.Lock()
	mtr := relayMtr
	relayMeterMu.Unlock()
	if mtr != nil {
		registerHandler("/gw/meter", HandleRelayMeter(mtr))
		registerHandler("/gw/paid", HandleRelayPaid(mtr))
	}

	// Catch-all: an internet client requests https://<relay>/gw/<node_id>/…
	// → enqueue through the tunnel and wait for the answer.
	registerHandler("/gw/{node}/{rest...}", func(w http.ResponseWriter, r *http.Request) {
		nodeID := r.PathValue("node")
		rest := r.PathValue("rest")
		if nodeID == "" {
			http.Error(w, "node_id required", http.StatusBadRequest)
			return
		}
		// Relay incentive, step 4 (freeloader cutoff): a node beyond its
		// settlement grace window is 503'd until it pays — relaying is a
		// service, not charity. Only when metering is enabled.
		relayMeterMu.Lock()
		mtr := relayMtr
		relayMeterMu.Unlock()
		if mtr != nil {
			if _, cut := mtr.SettledDue(nodeID); cut {
				http.Error(w, "relay: settlement overdue — pay via GET /gw/meter + hb transfer", http.StatusServiceUnavailable)
				return
			}
		}
		// Only serve nodes that actually tunnel through US. Any node can
		// relay (mesh-wide relays), so a request for a node that tunnels
		// elsewhere must fail fast (503) instead of hanging for 30s while
		// the caller could be trying the next endpoint in its ranked list.
		if !tr.Alive(nodeID, tunnelAliveWindow) {
			http.Error(w, "relay: node "+nodeID+" is not tunnelled here", http.StatusServiceUnavailable)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, tunnelMaxBody))
		if err != nil {
			http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
			return
		}
		// Relay incentive, step 1: meter the request (count + bytes).
		if mtr != nil {
			mtr.Meter(nodeID, int64(len(body)))
		}
		reqID := newReqID()
		trReq := &TunnelRequest{
			ID:     reqID,
			Method: r.Method,
			Path:   "/" + rest,
			CType:  r.Header.Get("Content-Type"),
			Body:   body,
		}
		ch := make(chan *TunnelResponse, 1)
		tr.mu.Lock()
		if tr.pending[nodeID] == nil {
			tr.pending[nodeID] = map[string]chan *TunnelResponse{}
		}
		tr.pending[nodeID][reqID] = ch
		tr.queues[nodeID] = append(tr.queues[nodeID], trReq)
		// Wake any long-polling stream so the request is delivered NOW.
		if w := tr.wake[nodeID]; w != nil {
			close(w)
			tr.wake[nodeID] = nil
		}
		tr.mu.Unlock()

		select {
		case resp := <-ch:
			if resp.CType != "" {
				w.Header().Set("Content-Type", resp.CType)
			}
			w.WriteHeader(resp.Status)
			_, _ = w.Write(resp.Body) //nolint:errcheck
		case <-time.After(tunnelRelayWait):
			tr.mu.Lock()
			if pm, ok := tr.pending[nodeID]; ok {
				delete(pm, reqID)
			}
			tr.mu.Unlock()
			http.Error(w, "tunnel: no response from node "+nodeID[:min(8, len(nodeID))], http.StatusGatewayTimeout)
		case <-r.Context().Done():
			tr.mu.Lock()
			if pm, ok := tr.pending[nodeID]; ok {
				delete(pm, reqID)
			}
			tr.mu.Unlock()
		}
	})
}

// TunnelRelayAlive reports whether nodeID has polled the relay recently.
// Exposed for tests and operator tooling.
func (tr *tunnelRelay) Alive(nodeID string, within time.Duration) bool {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	ls, ok := tr.lastSeen[nodeID]
	return ok && time.Since(ls) < within
}

// RunTunnelClient is the client side: the node polls the relay for queued
// requests, executes each against its local HTTPS server, and posts the
// response back. It reconnects forever until stop is closed.
// localBase must be the node's own HTTPS base (e.g. https://127.0.0.1:8080).
func RunTunnelClient(relayURL, nodeID, localBase string, stop <-chan struct{}) {
	if relayURL == "" || nodeID == "" || localBase == "" {
		return
	}
	hc := &http.Client{
		Timeout: tunnelRelayWait + 10*time.Second,
		Transport: &http.Transport{
			MaxIdleConnsPerHost: 4,
			TLSClientConfig:     MeshTLSConfig(), // dev: self-signed; prod: verify
		},
	}
	pollSecs := int(tunnelPollTimeout / time.Second)
	if pollSecs < 1 {
		pollSecs = 1 // the relay rejects timeout=0 and falls back to its own
	}
	streamURL := fmt.Sprintf("%s/gw/stream/%s?timeout=%d", strings.TrimSuffix(relayURL, "/"), nodeID, pollSecs)
	respondURL := strings.TrimSuffix(relayURL, "/") + "/gw/respond/" + nodeID

	fails := 0
	for {
		select {
		case <-stop:
			return
		default:
		}
		resp, err := hc.Get(streamURL)
		if err != nil {
			// Relay unreachable. Give up after a few tries so the
			// supervisor can rotate to another public relay instead of
			// retrying a dead one forever.
			fails++
			if fails >= tunnelMaxFailures {
				return
			}
			time.Sleep(2 * time.Second)
			continue
		}
		var req TunnelRequest
		decodeErr := json.NewDecoder(io.LimitReader(resp.Body, tunnelMaxBody)).Decode(&req)
		resp.Body.Close()
		if decodeErr != nil {
			time.Sleep(500 * time.Millisecond)
			continue
		}
		fails = 0
		if req.ID == "" {
			continue // empty long-poll
		}
		status, ctype, body := execTunneled(hc, localBase, &req)
		rb, _ := json.Marshal(TunnelResponse{ID: req.ID, Status: status, CType: ctype, Body: body})
		presp, err := hc.Post(respondURL, "application/json", bytes.NewReader(rb))
		if err != nil {
			continue
		}
		presp.Body.Close()
	}
}

// TunnelSupervisor keeps one outbound tunnel open to each currently-chosen
// relay and re-evaluates the set every few seconds (SDD §17, mesh-wide
// relays).
//
// This is what lets a node behind CGNAT or a strict firewall be reachable
// from the internet WITHOUT an operator-owned domain: it tunnels out to
// whichever nodes published a verified public leg, and advertises their
// bases as its own public URLs. Because the set is re-read continuously, a
// relay that joins later (or replaces a dead one) becomes usable with no
// restart.
type TunnelSupervisor struct {
	mu      sync.Mutex
	handles map[string]*tunnelHandle
}

type tunnelHandle struct {
	target RelayTarget
	cancel chan struct{}
}

// NewTunnelSupervisor creates an idle supervisor.
func NewTunnelSupervisor() *TunnelSupervisor {
	return &TunnelSupervisor{handles: map[string]*tunnelHandle{}}
}

// Run maintains tunnels until stop is closed. relaysFn is re-evaluated
// every 5 seconds and returns the relays to hold tunnels to, best-first.
func (s *TunnelSupervisor) Run(relaysFn func() []RelayTarget, nodeID, localBase string, stop <-chan struct{}) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	s.sync(relaysFn(), nodeID, localBase)
	for {
		select {
		case <-stop:
			s.closeAll()
			return
		case <-t.C:
			s.sync(relaysFn(), nodeID, localBase)
		}
	}
}

// sync opens tunnels to newly-desired relays and drops the rest.
func (s *TunnelSupervisor) sync(want []RelayTarget, nodeID, localBase string) {
	if len(want) > MaxTunnelRelays {
		want = want[:MaxTunnelRelays]
	}
	desired := make(map[string]RelayTarget, len(want))
	for _, w := range want {
		if w.URL == "" {
			continue
		}
		desired[w.URL] = w
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for url, h := range s.handles {
		if _, ok := desired[url]; !ok {
			close(h.cancel)
			delete(s.handles, url)
		}
	}
	for url, w := range desired {
		if _, ok := s.handles[url]; ok {
			continue
		}
		cancel := make(chan struct{})
		s.handles[url] = &tunnelHandle{target: w, cancel: cancel}
		go func(w RelayTarget, cancel chan struct{}) {
			for {
				select {
				case <-cancel:
					return
				default:
				}
				RunTunnelClient(w.URL, nodeID, localBase, cancel)
				// RunTunnelClient returned: the relay failed or was
				// dropped. Back off briefly and retry — the relay may
				// come back, and until then the ranked endpoint list
				// sends clients to a different relay.
				time.Sleep(time.Second)
			}
		}(w, cancel)
	}
}

// closeAll drops every tunnel.
func (s *TunnelSupervisor) closeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for url, h := range s.handles {
		close(h.cancel)
		delete(s.handles, url)
	}
}

// Active returns the relays this node currently holds a tunnel to, so the
// caller can publish one reachable endpoint per relay.
func (s *TunnelSupervisor) Active() []RelayTarget {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]RelayTarget, 0, len(s.handles))
	for _, h := range s.handles {
		out = append(out, h.target)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URL < out[j].URL })
	return out
}

// SettlementPayer is the tunnelled-node side of the relay incentive
// (step 3 of the loop). Polls each active relay's /gw/meter every epoch;
// when the relay is owed something, pays it with an hb `transfer` through
// SubmitTransfer (the caller wires this to the node's own wallet), then
// POSTs the receipt to /gw/paid. The hb state is the audit trail — anyone
// can verify a relay's income and every node's payments via /api/v1/state/hb.
type SettlementPayer struct {
	sup *TunnelSupervisor
	// SubmitTransfer sends "transfer <to> <amount>" to the hb token process
	// and returns the txid. Wired by the node layer (wallet lives there).
	SubmitTransfer func(to string, amount uint64) (txid string, err error)
	// SelfID identifies this node in meter rows.
	SelfID string

	stop    chan struct{}
	wallets struct {
		mu sync.Mutex
		m  map[string]string // relay URL → payout wallet (learned per epoch)
	}
}

// NewSettlementPayer wires a payer onto an existing tunnel supervisor.
func NewSettlementPayer(sup *TunnelSupervisor, selfID string, submit func(to string, amount uint64) (string, error)) *SettlementPayer {
	p := &SettlementPayer{sup: sup, SelfID: selfID, SubmitTransfer: submit, stop: make(chan struct{})}
	p.wallets.m = map[string]string{}
	return p
}

// Run settles every RelaySettlementEpoch until stopped.
func (p *SettlementPayer) Run() {
	t := time.NewTicker(RelaySettlementEpoch)
	defer t.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-t.C:
			p.settleAll()
		}
	}
}

// Stop halts the payer.
func (p *SettlementPayer) Stop() { close(p.stop) }

// settleAll pays every active relay's accrued fee once.
func (p *SettlementPayer) settleAll() {
	for _, rt := range p.sup.Active() {
		due, wallet := p.queryDue(rt)
		if due == 0 || wallet == "" {
			continue
		}
		txid, err := p.SubmitTransfer(wallet, due)
		if err != nil {
			log.Printf("relay-settle: pay %s %d: %v", wallet, due, err)
			continue
		}
		// Receipt: starts the next grace window on the relay side.
		client := &http.Client{Timeout: 10 * time.Second}
		resp, err := client.Post(rt.URL+"/gw/paid?node="+url.QueryEscape(p.SelfID), "application/json", nil)
		if err == nil {
			resp.Body.Close()
		}
		cut := len(txid)
		if cut > 8 {
			cut = 8
		}
		log.Printf("relay-settle: paid %s %d planck (tx %s…)", wallet, due, txid[:cut])
	}
}

// queryDue fetches the meter from one relay and returns this node's due
// plus the relay's payout wallet (empty when unusable).
func (p *SettlementPayer) queryDue(rt RelayTarget) (uint64, string) {
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(rt.URL + "/gw/meter")
	if err != nil {
		return 0, ""
	}
	defer resp.Body.Close()
	var out struct {
		Wallet string       `json:"wallet"`
		Usage  []RelayUsage `json:"usage"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return 0, ""
	}
	if out.Wallet != "" {
		p.wallets.mu.Lock()
		p.wallets.m[rt.URL] = out.Wallet
		p.wallets.mu.Unlock()
	}
	for _, u := range out.Usage {
		if u.NodeID == p.SelfID {
			return u.FeeDue, out.Wallet
		}
	}
	return 0, out.Wallet
}

// execTunneled runs one relayed request against the node's own server.
func execTunneled(hc *http.Client, localBase string, req *TunnelRequest) (int, string, []byte) {
	u := strings.TrimSuffix(localBase, "/") + req.Path
	var body io.Reader
	if len(req.Body) > 0 {
		body = bytes.NewReader(req.Body)
	}
	r, err := http.NewRequest(req.Method, u, body)
	if err != nil {
		return 500, "text/plain", []byte("tunnel: bad local request")
	}
	if req.CType != "" {
		r.Header.Set("Content-Type", req.CType)
	}
	resp, err := hc.Do(r)
	if err != nil {
		return 502, "text/plain", []byte("tunnel: local execution failed: " + err.Error())
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, tunnelMaxBody))
	return resp.StatusCode, resp.Header.Get("Content-Type"), b
}

func newReqID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// writeJSON writes a JSON response (shared with registry handlers).
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v) //nolint:errcheck
}
