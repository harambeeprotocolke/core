package access

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/econ"
	"github.com/harambeeprotocolke/core/network"
	"github.com/harambeeprotocolke/core/scp"
	"github.com/harambeeprotocolke/core/state/smt"
	"github.com/harambeeprotocolke/core/types"
)

// Backend is the node surface the API needs: admission (submit), committed
// state reads, process info, the chain root, and blob retrieval by content
// address. *node.Node satisfies it.
type Backend interface {
	SubmitMessage(msg types.Message, fee uint64) (bool, error)
	State(processID string) (map[string][]byte, bool)
	GetProcess(id string) (*types.Process, bool)
	ChainRoot() hash.H256
	// StateProof returns the Merkle proof that a key's value belongs to the
	// process's state root — the proof-carrying read path (SDD v3.0 §12.3):
	// a client verifies {value, proof, root} without trusting the server.
	StateProof(processID, key string) ([]byte, smt.Proof, hash.H256, error)
	// Height returns the committed height (number of published logs) — the
	// freshness coordinate of proof-carrying reads.
	Height() int64
	// RetrieveBlob fetches an archived blob (a stored execution log) by its
	// data root, for the content-addressable read path (SDD §6).
	RetrieveBlob(root hash.H256) (*types.ExecutionLog, error)
	// SendSigned executes a fully-built signed message with a caller-supplied
	// signer — the USSD gateway's synchronous path (SDD §12.1). The signer's
	// address becomes the log's executor.
	SendSigned(ctx context.Context, msg types.Message, signer scp.Signer) (*types.ExecutionLog, error)
	// ReadProcess runs a read-only handler against the process's committed
	// state — the Tier-2 computed read of the URL pipeline (SDD §17.4). The
	// returned {root, proofs} derive from the same snapshot the handler ran
	// against, so a client re-runs the public module over the proven inputs
	// and reproduces the result (I-DR-3).
	ReadProcess(processID, fn string, args []string) ([]byte, []string, hash.H256, map[string]smt.Proof, error)
	// FetchAsset retrieves a serverless app's static file by its content
	// address (SDD §20 I-APP-1): the bytes served for an asset route.
	FetchAsset(id hash.H256) ([]byte, error)
}

// API is the Harambee HTTP access layer (SDD §10.1): REST + signed-message
// endpoints for tx submission, read queries, OAuth wallet derivation, and
// session tokens.
type API struct {
	backend  Backend
	sessions *SessionStore
	// secrets maps an OAuth provider to its client secret (server-side
	// config); a provider with no secret cannot issue sessions.
	secrets map[string][]byte
	// verifiers maps an OAuth provider to its authorization-code verifier.
	// A provider with no verifier mints NOTHING: the alternative is deriving
	// a wallet from a subject the caller named, which is an impersonation
	// hole (see handleOAuthToken).
	verifiers map[string]CodeVerifier
	// GatewayDomain is the gateway's own resolvable domain (the DNS bridge
	// of SDD §21.6): with it set, ANY registered `.hb` name serves at
	// `<name>.<GatewayDomain>` — the name rides as the subdomain of a
	// real-DNS domain, so it works in any browser without per-name DNS
	// records (the ArNS / arweave.net model). Empty disables the bridge.
	GatewayDomain string
	// selfAddr is this node's advertise address for mother-check routing.
	selfAddr string
	// selfNodeID is this node's 32-byte cryptographic ID (SHA256(pubkey)).
	// Used for mother-check routing in HNS records.
	selfNodeID string
	// slotFn reports a process's latest captured checkpoint slot (the read
	// path's attestation boundary). Nil means the node has no checkpoint
	// surface, and reads carry no slot.
	slotFn func(processID string) uint64
	// reads meters served reads (I1-I4); limits is the edge admission bucket
	// ladder (D2); billing turns metered cost into an actual owner debit
	// (W3.4, default off until the rollout ladder reaches rung 2).
	reads   *readMeter
	limits  *readLimiter
	passes  *passLedger
	billing bool
	// epochFold is the settlement hook (see SetEpochFold).
	epochFold func(epoch uint64, bills []ReadBill) bool
	// selfIDs are ADDITIONAL identity forms that count as "self" when
	// matching process.Mothers entries: the gossip nodeID (SHA256(pubkey +
	// URL + timestamp)) and any legacy form. A node can be referenced by
	// either ID depending on who wrote the record (deployToNode uses the
	// status nodeID; standalone hubs use the wallet key).
	selfIDs []string
	// resolveNodeURL maps a 32-byte node ID to its reachable URL.
	// Set from the node registry for pull-based asset sync and
	// mother notifications.
	resolveNodeURL func(nodeID string) string
	// resolveReachableURL maps a node ID to its best EXTERNALLY reachable
	// URL (domain / direct / relay), skipping non-public nodes. Used when a
	// reachable node must redirect/fetch for a holder that may or may not be
	// externally reachable.
	resolveReachableURL func(nodeID string) string
	// selfReachableBase is this node's verified publicly-reachable base URL
	// (no /gw suffix), or "" when it has none. When non-empty, this node can
	// be reached by browsers and external clients directly and can be a
	// redirect target for public traffic; when empty, it is still a valid
	// mother/holder but must not be pointed at by public redirects.
	selfReachableBase string
	// lookupName checks the local HNS cache (populated by mother-notify).
	// Returns {processID, mothers, stateHash} if the name is cached.
	lookupName func(name string) (processID string, mothers []string, stateHash string, ok bool)
	// lookupProcess checks the mesh registry's process dictionary (P1.1/9.13)
	// when the local HNS cache misses: non-holder nodes learn the name and
	// proxy to a holder server-side (mesh URLs are node-dialable, not
	// browser-reachable, so a 302 would strand the client).
	lookupProcess func(name string) (holders []string, processID string, ok bool)
	// holderLookup resolves a KNOWN process ID to its holder set via the
	// registry dictionary — used when the chain's HNS record names the target
	// (authoritative; a redeploy leaves the superseded process advertising the
	// same historical name).
	holderLookup func(processID string) (holders []string, ok bool)
}

// NewAPI creates the API over a backend and session store.
func NewAPI(b Backend, sessions *SessionStore) *API {
	a := &API{
		backend:   b,
		sessions:  sessions,
		secrets:   map[string][]byte{},
		verifiers: map[string]CodeVerifier{},
	}
	// A backend that can name its processes' checkpoint slots stamps them on
	// reads (attest-by-reference). Optional: a backend without it serves
	// reads with no slot, exactly as before.
	if s, ok := b.(interface{ ReadSlot(string) uint64 }); ok {
		a.slotFn = s.ReadSlot
	}
	a.reads = newReadMeter(econ.DefaultReadPrice())
	a.limits = newReadLimiter(readLimiterRate, readLimiterBurst)
	a.passes = newPassLedger()
	// Rollout rung 1 is measure-only: meter every read, bill nothing. Rung 2
	// (owner-funded debits) is opt-in through the environment so a node never
	// starts moving money because it was upgraded.
	a.billing = readPricingEnabled()
	return a
}

// SetSelfAddr sets this node's advertise address for mother-check routing.
func (a *API) SetSelfAddr(addr string) { a.selfAddr = addr }

// SetSelfNodeID sets this node's 32-byte cryptographic ID for mother-check routing.
func (a *API) SetSelfNodeID(id string) { a.selfNodeID = id }

// AddSelfID registers an additional identity form that counts as "self"
// for mother-matching (e.g. the gossip nodeID alongside the wallet key).
func (a *API) AddSelfID(id string) {
	if id == "" {
		return
	}
	for _, existing := range a.selfIDs {
		if existing == id {
			return
		}
	}
	a.selfIDs = append(a.selfIDs, id)
}

// isSelfID reports whether id matches ANY of this node's identity forms
// (selfNodeID, extra registered IDs, or its advertise address).
func (a *API) isSelfID(id string) bool {
	if id == "" {
		return false
	}
	if id == a.selfNodeID || id == a.selfAddr {
		return true
	}
	for _, alt := range a.selfIDs {
		if id == alt {
			return true
		}
	}
	return false
}

// SetSelfReachable sets this node's verified publicly-reachable base URL
// (no /gw suffix), or "" when it has none. A node with a reachable base can
// be a browser redirect target; a node without one must not be pointed at by
// public traffic even if it is a valid mother/holder.
func (a *API) SetSelfReachable(base string) { a.selfReachableBase = base }

// SetNodeURLResolver sets the callback that maps 32-byte node IDs to URLs.
func (a *API) SetNodeURLResolver(fn func(string) string) { a.resolveNodeURL = fn }

// SetReachableURLResolver sets the callback that maps a node ID to its best
// EXTERNALLY reachable URL (domain / direct / relay), skipping non-public
// nodes. Used when a reachable node must redirect or fetch on behalf of a
// holder that may or may not be externally reachable.
func (a *API) SetReachableURLResolver(fn func(string) string) { a.resolveReachableURL = fn }

// SetSelfReachableBase sets the node's own verified public-facing base URL.
// Provided so the hns package can call it without importing api (avoids the
// field/method name collision for resolveReachableURL).
func (a *API) SetSelfReachableBase(base string) { a.selfReachableBase = base }

// SetNameLookup sets the callback for local HNS cache lookup.
func (a *API) SetNameLookup(fn func(string) (string, []string, string, bool)) { a.lookupName = fn }

// SetProcessLookup wires the registry-dictionary name fallback (P1.1/9.13).
func (a *API) SetProcessLookup(fn func(string) ([]string, string, bool)) { a.lookupProcess = fn }

// SetHolderLookup wires the registry-dictionary process-ID → holders lookup
// (9.13): the chain's HNS record names the authoritative process, and this
// resolves its holders (including superseded-name cases).
func (a *API) SetHolderLookup(fn func(string) ([]string, bool)) { a.holderLookup = fn }

// IsReachable reports whether this node has a verified public-facing URL
// for browsers/external clients. When true, this node can serve public
// traffic and be a redirect target; when false it is still a valid
// mother/holder but must never be pointed at by public redirects.
func (a *API) IsReachable() bool { return a.selfReachableBase != "" }

// AddProvider registers an OAuth provider's client secret (SDD §9.5).
func (a *API) AddProvider(provider string, secret []byte) {
	a.secrets[provider] = secret
}

// AddProviderVerifier registers the authorization-code verifier for a
// provider. Without one, /api/v1/oauth/token refuses to mint for that
// provider (503) — a secret alone is not authority to claim an identity.
func (a *API) AddProviderVerifier(provider string, v CodeVerifier) {
	if v == nil {
		return
	}
	a.verifiers[provider] = v
}

// Register mounts the API endpoints through a pattern-registration callback
// (the node exposes RegisterHandler for its gossip server's mux; an
// http.ServeMux's HandleFunc satisfies the signature directly).
func (a *API) Register(register func(pattern string, h func(w http.ResponseWriter, r *http.Request))) {
	register("/api/v1/tx", a.handleTx)
	register("/api/v1/state", a.handleState)
	register("/api/v1/key", a.handleKey)
	register("/api/v1/process", a.handleProcess)
	register("/api/v1/blob", a.handleBlob)
	// Read metering introspection (W3.3.5): a caller can see its own usage
	// without asking the node's operator.
	register("/api/v1/reads/usage", a.handleReadUsage)
	// Operator-facing aggregate for the rollout ladder (4.5): no caller
	// identities, just the totals an alert would watch.
	register("/api/v1/reads/stats", a.handleReadStats)
	register("/api/v1/reads/passes", a.handleReadPasses)
	register("/api/v1/oauth/token", a.handleOAuthToken)
	register("/api/v1/session", a.handleSession)
	register("/api/v1/ssr/render", a.handleSSRRender)
	// Serverless apps (SDD §20 / #28): `/apps/<name>/<path>` resolves the
	// app's manifest routes — processes via the URL pipeline, assets from
	// the Data Layer.
	register("/apps/{app}", a.handleApp)
	register("/apps/{app}/{rest...}", a.handleApp)
	// The Name System (SDD §21 / #29): `GET /hb/<domain>/<path>` resolves
	// the name in the HNS registry and serves its target.
	register("/hb/{name}", a.handleHNS)
	register("/hb/{name}/{rest...}", a.handleHNS)
	// The root route: serve the deployed `landing` app at "/" so every
	// node's bare URL shows a real page — never a bare 404 (see root.go).
	register("/", a.handleRoot)
}

// RegisterBackbone mounts the read-only surface a Lite node / phone node
// uses as its backbone (SDD §12.3): proven state reads, committed state,
// processes, blobs, and app assets — over plain HTTP. The gateway serves
// these alongside the GatewayHandler so a phone node can fetch everything it
// needs (state records, manifests, assets, proofs) from one URL.
func (a *API) RegisterBackbone(register func(pattern string, h func(w http.ResponseWriter, r *http.Request))) {
	register("/api/v1/key", a.handleKey)
	register("/api/v1/state", a.handleState)
	register("/api/v1/process", a.handleProcess)
	register("/api/v1/blob", a.handleBlob)
	register("/api/v1/asset", a.handleAsset)
	register("/api/v1/ssr/render", a.handleSSRRender)
}

// handleAsset serves a serverless app's static file by its content address
// (SDD §20, I-APP-1): the id is the asset's hash, so the served bytes are
// content-addressed and verifiable. The phone node's gateway fetches app
// assets from its backbone this way, so it can serve the FULL app — not
// just reads.
func (a *API) handleAsset(w http.ResponseWriter, r *http.Request) {
	idHex := r.URL.Query().Get("id")
	if idHex == "" {
		http.Error(w, "missing id", http.StatusBadRequest)
		return
	}
	idBytes, err := hex.DecodeString(idHex)
	if err != nil || len(idBytes) != 32 {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	var id hash.H256
	copy(id[:], idBytes)
	raw, err := a.backend.FetchAsset(id)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw) //nolint:errcheck // best-effort response
}

// TxRequest is the write-path payload: a fully-built signed message plus its
// fee. RequestID is an optional client idempotency key.
type TxRequest struct {
	Msg       types.Message `json:"msg"`
	Fee       uint64        `json:"fee"`
	RequestID string        `json:"request_id,omitempty"`
}

// TxResponse reports admission of a submitted transaction.
type TxResponse struct {
	Accepted bool      `json:"accepted"`
	MsgID    hash.H256 `json:"msgId"`
	MsgIDHex string    `json:"msg_id,omitempty"`
	Error    string    `json:"error,omitempty"`
}

// requestedSubmitter is the optional backend capability that binds a client
// idempotency key to the admitted message. Backends that do not implement it
// still work (the message id itself is the dedupe key).
type requestedSubmitter interface {
	SubmitMessageRequested(msg types.Message, fee uint64, requestID string) (bool, error)
}

// primaryInfo is the structural form of node.NotPrimaryError: the access
// layer must route the caller to the primary without importing the node
// package (which would invert the dependency).
type primaryInfo interface {
	PrimaryInfo() (processID, primary, primaryID, primaryURL, selfID, selfURL string)
}

// handleTx submits a signed message through mempool admission (the write
// path). A wrong transaction — bad id, sender, signature, or under-banded
// fee — is rejected with 400 and never enqueued.
func (a *API) handleTx(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req TxRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	a.submitTx(w, req)
}

// submitTx is the shared write admission: routes a signed message through
// mempool admission (used by both /api/v1/tx and the URL-native POST path,
// SDD §17.5). A wrong transaction — bad id, sender, signature, or
// under-banded fee — is rejected and never enqueued.
func (a *API) submitTx(w http.ResponseWriter, req TxRequest) {
	var ok bool
	var err error
	if req.RequestID != "" {
		if rs, supported := a.backend.(requestedSubmitter); supported {
			ok, err = rs.SubmitMessageRequested(req.Msg, req.Fee, req.RequestID)
		} else {
			ok, err = a.backend.SubmitMessage(req.Msg, req.Fee)
		}
	} else {
		ok, err = a.backend.SubmitMessage(req.Msg, req.Fee)
	}
	resp := TxResponse{MsgID: req.Msg.ID, MsgIDHex: fmt.Sprintf("%x", req.Msg.ID[:])}
	if err != nil {
		// Single-writer ingress: only the process's primary mother signs and
		// admits. Tell the caller where the primary actually is.
		var pi primaryInfo
		if errors.As(err, &pi) {
			processID, primary, primaryID, primaryURL, selfID, selfURL := pi.PrimaryInfo()
			writeJSON(w, http.StatusMisdirectedRequest, map[string]any{
				"error":       "not_primary",
				"message":     err.Error(),
				"process":     processID,
				"primary":     primary,
				"primary_id":  primaryID,
				"primary_url": primaryURL,
				"self":        selfID,
				"self_url":    selfURL,
			})
			return
		}
		resp.Error = err.Error()
		writeJSON(w, http.StatusBadRequest, resp)
		return
	}
	if !ok {
		resp.Error = "duplicate: already pending or committed"
		writeJSON(w, http.StatusConflict, resp)
		return
	}
	resp.Accepted = true
	writeJSON(w, http.StatusAccepted, resp)
}

// handleState serves reads from committed state (the read-server slice, SDD
// §10.2): a read never touches the mempool or the executor.
func (a *API) handleState(w http.ResponseWriter, r *http.Request) {
	processID := r.URL.Query().Get("process")
	st, ok := a.backend.State(processID)
	if !ok {
		http.Error(w, "unknown process", http.StatusNotFound)
		return
	}
	out := map[string]string{}
	for k, v := range st {
		out[k] = string(v)
	}
	writeJSON(w, http.StatusOK, struct {
		Process string            `json:"process"`
		State   map[string]string `json:"state"`
		Root    hash.H256         `json:"root"`
	}{processID, out, a.backend.ChainRoot()})
}

// handleProcess returns a process's declared floors and balance.
func (a *API) handleProcess(w http.ResponseWriter, r *http.Request) {
	p, ok := a.backend.GetProcess(r.URL.Query().Get("process"))
	if !ok {
		http.Error(w, "unknown process", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// BlobResponse is a content-addressable retrieval of an archived blob.
type BlobResponse struct {
	DataRoot hash.H256           `json:"dataRoot"`
	Log      *types.ExecutionLog `json:"log"`
}

// handleBlob serves archived data by content address (SDD §6): the stored
// execution log for a data root. A blob this node does not hold (unknown
// root, or pruned as a non-holder) is 404.
func (a *API) handleBlob(w http.ResponseWriter, r *http.Request) {
	hexRoot := r.URL.Query().Get("root")
	if hexRoot == "" {
		http.Error(w, "missing root", http.StatusBadRequest)
		return
	}
	raw, err := hex.DecodeString(hexRoot)
	if err != nil || len(raw) != 32 {
		http.Error(w, "bad root", http.StatusBadRequest)
		return
	}
	var root hash.H256
	copy(root[:], raw)
	log, err := a.backend.RetrieveBlob(root)
	if err != nil {
		http.Error(w, "blob not stored here", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, BlobResponse{DataRoot: root, Log: log})
}

// KeyResponse is a proof-carrying read (SDD v3.0 §12.3, §20.1): the value,
// the Merkle proof that it belongs to the state root, the root, and the
// committed height the read was served at. A client verifies the proof
// against a trusted root and checks the height is recent — the server cannot
// lie, and a stale read is rejected client-side (anti-rollback).
type KeyResponse struct {
	Key    string    `json:"key"`
	Value  []byte    `json:"value"`
	Proof  smt.Proof `json:"proof"`
	Root   hash.H256 `json:"root"`
	Height int64     `json:"height"`
	NodeID string    `json:"nodeId,omitempty"` // O(1) routing hint for next read
	// Slot is the process's latest captured checkpoint slot at serve time,
	// when the node has a slot source. A reader uses it as the checkpoint
	// boundary this value belongs to; it authorizes nothing by itself (the
	// checkpoint signatures do).
	Slot uint64 `json:"slot,omitempty"`
}

// SetSlotSource installs the process→checkpoint-slot reporter stamped on
// reads. It runs on every read, so the implementation must be cached (see
// node.readSlot) — never a store probe per request.
func (a *API) SetSlotSource(fn func(processID string) uint64) { a.slotFn = fn }

// handleKey serves a single state value with its Merkle proof (the
// proof-carrying read path). Reads never touch the consensus layer.
//
// Optimization: if the client sends a nodeID hint AND this node is not
// the mother for that process, we can forward directly to the correct
// mother in O(1) — skipping the hash ring traversal entirely.
func (a *API) handleKey(w http.ResponseWriter, r *http.Request) {
	processID := r.URL.Query().Get("process")
	key := r.URL.Query().Get("key")
	nodeIDHint := r.URL.Query().Get("nodeID") // O(1) routing hint
	if processID == "" || key == "" {
		http.Error(w, "missing process or key", http.StatusBadRequest)
		return
	}
	// O(1) routing: if caller knows the mother's nodeID and we're not it,
	// forward directly to the mother — no ring traversal needed.
	if nodeIDHint != "" && nodeIDHint != a.selfNodeID && a.resolveNodeURL != nil {
		motherURL := a.resolveNodeURL(nodeIDHint)
		if motherURL != "" {
			// Proxy the request to the correct mother. Mesh dial: use the
			// centralized mesh client (env-aware TLS; dev = self-signed).
			proxyURL := motherURL + "/api/v1/key?process=" + processID + "&key=" + key
			client := network.NewNetClient()
			client.Timeout = 10 * time.Second
			proxyResp, err := client.Get(proxyURL)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			defer proxyResp.Body.Close()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(proxyResp.StatusCode)
			_, _ = io.Copy(w, proxyResp.Body)
			return
		}
	}
	// Edge admission (D2): charged BEFORE the work, so a rejected read costs
	// nothing. A miss is the class this endpoint sells.
	caller, tier := ReadCaller(r)
	// A valid pass BYPASSES the anonymous bucket (decision D2): the quota the
	// issuer signed is the cap. An invalid or exhausted pass falls through to
	// the bucket, so a bad pass is never worse than no pass.
	passAdmitted := false
	if p := a.readPass(r, processID); p != nil {
		passAdmitted = a.passes.consume(p)
	}
	if !passAdmitted && a.limits != nil && !a.limits.allow(caller, tier, readCost(econ.ReadStateMiss)) {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "read rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	// Owner budget (W3.4): a process at its reserve floor refuses READS but
	// keeps transacting — reads must never starve commit fees. Billing is off
	// at rollout rung 1, so this only runs when an operator opted in.
	if a.billing {
		if rb, ok := a.backend.(readBudgetier); ok {
			if bal, found := rb.ReadBudget(processID); !found || bal < econ.ReadReserveFloor+a.reads.Price().Fee(econ.ReadStateMiss, 0) {
				http.Error(w, "read budget exhausted: top up the process", http.StatusPaymentRequired)
				return
			}
		}
	}

	// Default: local lookup (this node IS the mother or no hint provided).
	value, proof, root, err := a.backend.StateProof(processID, key)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	// Include the responding node's ID so the client can use it as a
	// routing hint on subsequent reads — O(1) path next time.
	var slot uint64
	if a.slotFn != nil {
		slot = a.slotFn(processID)
	}
	// Meter what was actually served, keyed by its receipt so a retry is not
	// billed twice (I4). This node served it, so this node meters it (I1).
	if a.reads != nil {
		price := a.reads.Price()
		fee := price.Fee(econ.ReadStateMiss, len(value))
		// Meter FIRST: an identical response is the same read (a retry or a
		// replay), so it must not be billed again — which also means the debit
		// must follow the meter, never precede it.
		fresh := a.reads.Meter(caller, processID, econ.ReadStateMiss,
			ReadReceipt(value, proof, root, slot), fee)
		// A pass is prepaid by its issuer: the owner is not charged again for
		// a read the pass already covered.
		if fresh && a.billing && !passAdmitted {
			if rb, ok := a.backend.(readBudgetier); ok {
				if _, derr := rb.DeductRead(processID, fee); derr != nil {
					http.Error(w, "read budget exhausted: top up the process", http.StatusPaymentRequired)
					return
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, KeyResponse{
		Key: key, Value: value, Proof: proof, Root: root,
		Height: a.backend.Height(), NodeID: a.selfNodeID, Slot: slot,
	})
}

// OAuthRequest carries the authorization code to redeem. The subject is NOT
// a request field: it comes back from the provider, never from the caller.
type OAuthRequest struct {
	Provider string `json:"provider"`
	Code     string `json:"code"`
}

// OAuthResponse carries the derived wallet address and its session token.
type OAuthResponse struct {
	Address   hash.H256 `json:"address"`
	Token     string    `json:"token"`
	Provider  string    `json:"provider"`
	Subject   string    `json:"subject"`
	ExpiresAt string    `json:"expiresAt"`
}

// handleOAuthToken redeems an authorization code, derives the wallet of the
// subject the PROVIDER vouches for, and issues an 8-hour session bound to it
// (SDD §9.5).
//
// The body used to carry {provider, subject} and the handler derived a wallet
// from it directly — so anyone could name any identity and mint a session for
// that person's wallet, with no proof at all. Derivation is deterministic, so
// guessing a subject (or reading a provider's public user id) was enough to
// take over the account. The subject now comes only from the verifier's
// exchange, and a provider with no verifier mints nothing.
func (a *API) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req OAuthRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	secret, ok := a.secrets[req.Provider]
	if !ok {
		http.Error(w, "unknown provider", http.StatusBadRequest)
		return
	}
	if req.Code == "" {
		http.Error(w, "authorization code required", http.StatusBadRequest)
		return
	}
	verifier := a.verifiers[req.Provider]
	if verifier == nil {
		// Fail closed: without a verifier there is no way to establish who
		// the code belongs to, and trusting the caller is the hole itself.
		http.Error(w, "oauth code verification is not configured for this provider", http.StatusServiceUnavailable)
		return
	}
	subject, err := verifier.Verify(r.Context(), req.Code)
	if err != nil {
		http.Error(w, "oauth code did not verify", http.StatusUnauthorized)
		return
	}
	kp, err := OAuthWallet(req.Provider, subject, secret)
	if err != nil {
		http.Error(w, "wallet derivation failed", http.StatusInternalServerError)
		return
	}
	sess, err := a.sessions.Issue(kp.Address(), req.Provider, subject)
	if err != nil {
		http.Error(w, "session issue failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, OAuthResponse{
		Address:   sess.Address,
		Token:     sess.Token,
		Provider:  sess.Provider,
		Subject:   subject,
		ExpiresAt: sess.ExpiresAt.Format("2006-01-02T15:04:05Z07:00"),
	})
}

// SessionResponse reports whether a bearer token resolves to a wallet.
type SessionResponse struct {
	Valid   bool      `json:"valid"`
	Address hash.H256 `json:"address"`
}

// handleSession validates a bearer token against the session store.
func (a *API) handleSession(w http.ResponseWriter, r *http.Request) {
	sess, ok := a.sessions.Validate(r.URL.Query().Get("token"))
	if !ok {
		writeJSON(w, http.StatusOK, SessionResponse{})
		return
	}
	writeJSON(w, http.StatusOK, SessionResponse{Valid: true, Address: sess.Address})
}

// handleSSRRender proxies SSR render requests to the backbone's SSR process.
// POST /api/v1/ssr/render {process, path, props} → rendered HTML.
// This is the phone node's entry point for serving SSR apps: it forwards
// the request to the backbone which runs goja and returns the HTML.
func (a *API) handleSSRRender(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Process string `json:"process"` // SSR process ID
		Path    string `json:"path"`    // component path
		Props   string `json:"props"`   // JSON props
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if req.Process == "" || req.Path == "" {
		http.Error(w, "process and path required", http.StatusBadRequest)
		return
	}
	// Build render args for the SSR Read handler.
	args := []string{req.Path}
	if req.Props != "" {
		args = append(args, req.Props)
	}
	output, _, _, _, err := a.backend.ReadProcess(req.Process, "render", args)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(output)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
