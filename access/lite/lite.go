// Package lite implements the Harambee Lite node and Read Mesh (SDD v3.0
// §12.3): a read-serving client that returns proven reads {value, proof,
// root, height} from a cache or a backbone full node. Reads are proven, not
// signed — no ECDSA signature is produced per read, so reads are fast and
// scale with the number of Lite nodes, not the consensus layer.
package lite

import (
	"bytes"
	"container/list"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/datalayer/checkpoint"
	"github.com/harambeeprotocolke/core/netcfg"
	"github.com/harambeeprotocolke/core/ring"
	"github.com/harambeeprotocolke/core/state/smt"
	"github.com/harambeeprotocolke/core/types"
)

// CacheEntry is one cached proven read in a Lite node's cache (SDD v3.0
// §12.3): the value, its Merkle proof, the root it proves against, the height
// it was read at, and when it was inserted (the TTL safety net). A read is
// served from cache only while provably fresh.
type CacheEntry struct {
	Value      []byte
	Proof      smt.Proof
	Root       hash.H256
	Height     int64
	InsertedAt int64 // Unix seconds
}

// ReadRequest is a read from a Lite node (SDD §12.3). Harambee state is
// per-process, so a read names both the process and the state key.
type ReadRequest struct {
	// Caller is the identity label of the reader (a wallet address, a gateway
	// token's address, or a remote address). It only ever selects an admission
	// bucket; it never authorises content.
	Caller string
	// Class is what the read touches; it selects the attestation policy.
	// Empty is treated as ClassKey.
	Class ReadClass
	// Process is the process whose state to read.
	Process string
	// Key is the state key to read.
	Key string
	// MinHeight is the freshness requirement; 0 = accept cached.
	MinHeight int64
	// GenesisRoot is the spawn-record state root the CALLER derived for the
	// process. It attests reads taken before the first checkpoint (slot 0).
	// Zero means the caller has not derived it, so slot-0 reads stay
	// unattested.
	GenesisRoot hash.H256
	// BypassCache forces a backbone fetch (freshness-required reads).
	BypassCache bool
	// Computed marks a computed read (/call/<fn>): its result depends on
	// keys the execution did not write, so exact-key invalidation cannot
	// cover it. A computed read is never served from cache and never cached
	// — it is a forced backbone fetch by construction (SDD §12.3).
	Computed bool
	// NodeID is the 32-byte nodeID of the mother that holds this process.
	// When set, the backbone can route directly to the mother in O(1)
	// without walking the hash ring — the phone gateway populates this
	// from its local HNS cache (populated by mother-notify).
	NodeID string
}

// ReadResponse is a proven read: the value, the Merkle proof that it belongs
// to the state root, the root, and the height it was read at.
//
// Attestation is by REFERENCE, not by value: Slot names the holder-signed
// checkpoint boundary this read belongs to. No signature bytes ride on a read —
// the reader fetches the checkpoint itself (Attester) and verifies it once per
// (process, root).
type ReadResponse struct {
	Value  []byte
	Proof  smt.Proof
	Root   hash.H256
	Height int64
	Source string // "cache" | "backbone"
	NodeID string // O(1) routing hint from backbone response

	// Slot is the per-process checkpoint slot this value was served at, when
	// a verified checkpoint covers Root. 0 means "not established".
	Slot uint64
	// Attested reports that Root was matched to a holder-signed checkpoint
	// this node verified. VerifyReadAttested re-checks it from scratch; never
	// trust this flag across a trust boundary.
	Attested bool
	// Degraded marks a read served without attestation while the node is in
	// HB_READ_ATTEST=warn (incident mode). It is never set when attestation
	// was merely not required.
	Degraded bool
}

// ReadServer is the backbone surface a Lite node fetches misses from: a full
// node or a datacenter Lite node. *node.Node satisfies it.
type ReadServer interface {
	Read(req ReadRequest) (*ReadResponse, error)
}

// ReadClass is what a read touches. It exists because attestation is worth
// requiring for value-bearing reads and impossible for computed ones: a /call
// result is not in any checkpoint, so demanding a checkpoint for it would
// refuse it forever (plan 2.11).
type ReadClass string

const (
	ClassKey   ReadClass = "key"   // one state key
	ClassState ReadClass = "state" // a state excerpt
	ClassAsset ReadClass = "asset" // content-addressed file
	ClassBlob  ReadClass = "blob"  // opaque blob
	ClassCall  ReadClass = "call"  // computed /call/<fn> — never attestable
	ClassMeta  ReadClass = "meta"  // liveness, peers, challenge
)

// defaultClassPolicy is the historical behaviour: no class is required to
// carry a checkpoint. Turning enforcement on is a rollout decision, not a
// default — a phone whose backbone has no checkpoint surface would otherwise
// refuse every read.
func defaultClassPolicy() map[ReadClass]bool {
	return map[ReadClass]bool{
		ClassKey: false, ClassState: false, ClassAsset: false, ClassBlob: false,
		ClassCall: false, ClassMeta: false,
	}
}

// ValueClassPolicy is the strict policy for a rollout rung where every
// committed fact must be attested. Computed (/call) and meta reads stay exempt:
// their content is not in any checkpoint, so requiring one would refuse them
// forever rather than make them trustworthy.
func ValueClassPolicy() map[ReadClass]bool {
	return map[ReadClass]bool{
		ClassKey: true, ClassState: true, ClassAsset: true, ClassBlob: true,
		ClassCall: false, ClassMeta: false,
	}
}

// ReadObserver is told about every read this node actually serves — cache
// hits included. A hit is free (it is an in-memory lookup) but it is NOT
// unmetered: it consumes admission capacity and it must appear in usage, or a
// phone could serve unlimited cached reads with no accounting at all (plan
// 3.3.4). A datacenter Lite node wires this to its meter and limiter; a phone
// leaves it nil and keeps the zero-cost path.
type ReadObserver interface {
	// Admit is asked BEFORE the serve; false refuses the read (429 at the
	// caller). A nil observer admits everything. caller is the request's
	// identity label (empty for a programmatic read).
	Admit(caller, process, key string, hit bool) bool
	// Served is called after a successful serve, with the class and the slot.
	Served(caller, process, key string, hit bool, slot uint64, nbytes int)
}

// Attester supplies the holder-signed checkpoint for a process — the proof
// half of a read, fetched separately from the read itself. The transport is
// untrusted: the checkpoint body is verified by the caller.
type Attester interface {
	Checkpoint(processID string) (*types.ProcessCheckpoint, error)
}

// AttestModeNames the refusal policy from HB_READ_ATTEST. "warn" is the
// incident escape hatch: refusals become serves marked Degraded, and every one
// is counted, so the mode cannot be left on silently.
func AttestMode() string {
	return strings.ToLower(strings.TrimSpace(os.Getenv("HB_READ_ATTEST")))
}

// Read stats, exported through Stats so a caller can alert on them.
var (
	statAttested   atomic.Int64
	statUnattested atomic.Int64
	statMemoHits   atomic.Int64
)

// Stats reports (attested, unattested, memo-hits) reads since process start.
func Stats() (attested, unattested, memoHits int64) {
	return statAttested.Load(), statUnattested.Load(), statMemoHits.Load()
}

// ErrUnattested means a read could not be tied to a holder-signed checkpoint
// this node has verified. It is not a proof of dishonesty: the common causes
// are a checkpoint newer than the read (capture raced the read) or a reader
// that has never verified this process. Callers that require attestation
// treat it as a refusal; others serve unattested and say so.
var ErrUnattested = errors.New("lite: read is not attested")

// ErrRateLimited: the node's read observer refused admission before any work
// was done. It is not a proof failure — the caller should back off and retry.
var ErrRateLimited = errors.New("lite: read rate limited")

// HTTPAttester fetches a process's checkpoint from a full node's read-only
// /set endpoint (node.handleSet). The response is a convergence set filtered to
// the requested process; its checkpoints carry their own holder signatures, so
// nothing about the transport has to be trusted.
type HTTPAttester struct{ base string }

// NewHTTPAttester creates a checkpoint source for a full node's base address.
func NewHTTPAttester(base string) *HTTPAttester { return &HTTPAttester{base: base} }

// Checkpoint fetches and returns the process's latest checkpoint body without
// verifying it (verification belongs to the reader, which memoizes it).
func (a *HTTPAttester) Checkpoint(processID string) (*types.ProcessCheckpoint, error) {
	u := a.base + "/set?process=" + url.QueryEscape(processID)
	client := netcfg.NewNetClient()
	client.Timeout = 10 * time.Second
	resp, err := client.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &HTTPError{StatusCode: resp.StatusCode, Message: fmt.Sprintf("lite: checkpoint for %s: status %d", processID, resp.StatusCode)}
	}
	// node.handleSet answers {"set": <ConvergenceSet>, "anchor": [...]}. Accept
	// the bare set too, so the client works against either shape.
	var out struct {
		Set         *types.ConvergenceSet               `json:"set"`
		Checkpoints map[string]*types.ProcessCheckpoint `json:"checkpoints"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	var ck *types.ProcessCheckpoint
	if out.Set != nil {
		ck = out.Set.Checkpoints[processID]
	} else {
		ck = out.Checkpoints[processID]
	}
	if ck == nil {
		return nil, fmt.Errorf("%w: no checkpoint for %s", ErrUnattested, processID)
	}
	return ck, nil
}

// HTTPReadServer is a ReadServer backed by a full node's HTTP access layer
// (the /api/v1/key proof-carrying read endpoint): a Lite node on a phone or a
// datacenter reads through plain HTTP, verified client-side. The URL is the
// full node's base address; the endpoint path follows the API convention.
// HTTPError carries the original HTTP status code from the backbone so
// callers (like the phone gateway) can forward the right status instead of
// always returning 502.
type HTTPError struct {
	StatusCode int
	Message    string
	// route is populated for a 421 not_mother refusal: the mother list the
	// client uses to retarget directly (never via a proxy hop).
	route *readRefusal
}

func (e *HTTPError) Error() string { return e.Message }

// readRefusal is the machine-readable 421 not_mother body (mother IDs + URLs).
type readRefusal struct {
	Error      string `json:"error"`
	Message    string `json:"message"`
	Process    string `json:"process"`
	NodeID     string `json:"node_id"`
	Primary    string `json:"primary"`
	PrimaryID  string `json:"primary_id"`
	PrimaryURL string `json:"primary_url"`
	Mothers    []struct {
		NodeID  string `json:"node_id"`
		URL     string `json:"url"`
		Primary bool   `json:"primary"`
	} `json:"mothers"`
	SelfID  string `json:"self"`
	SelfURL string `json:"self_url"`
}

type HTTPReadServer struct {
	base string
	mu   sync.RWMutex
	// motherURLs caches nodeID → dialable mother URL learned from a 421
	// refusal, so subsequent reads go directly to the mother (O(1)).
	motherURLs map[string]string
}

// NewHTTPReadServer creates an HTTP backbone client for a full node's base
// address (e.g. "http://127.0.0.1:8080").
func NewHTTPReadServer(base string) *HTTPReadServer {
	return &HTTPReadServer{base: strings.TrimRight(base, "/"), motherURLs: map[string]string{}}
}

// Read fetches a proof-carrying read from the full node's key endpoint.
// When a nodeID is known, uses the nodeID-in-path pattern for O(1) routing:
//
//	GET /<nodeID>/<processID>/state/<key>
//
// Falls back to the query-parameter API when no nodeID is available:
//
//	GET /api/v1/key?process=<id>&key=<key>
//
// Reads are mother-only. A 421 not_mother response names the process's mother
// IDs and URLs; the client retries each mother directly (primary first),
// adapting on failure — no server-side forwarding is involved.
//
// A hinted read that fails at the transport or with 404/5xx retries ONCE via
// the query API and clears the cached hint: a stale hint (node rebooted, its
// gossip nodeID changed) or a backbone that predates the nodeID-in-path
// route must degrade to the universal form, never wedge the client.
func (h *HTTPReadServer) Read(req ReadRequest) (*ReadResponse, error) {
	resp, err := h.readHinted(req)
	if err == nil {
		return resp, nil
	}
	if resp, handled := h.rerouteFromRefusal(req, err); handled {
		if resp != nil {
			return resp, nil
		}
		return nil, err
	}
	if req.NodeID == "" {
		return nil, err // no hint involved — nothing to fall back from
	}
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) || (httpErr.StatusCode != http.StatusNotFound && httpErr.StatusCode < 500) {
		if errors.As(err, &httpErr) {
			return nil, err // a clean 4xx (e.g. unknown key) is authoritative
		}
		// Transport-level error: still worth one query-form retry.
	}
	req.NodeID = "" // drop the poisoned hint, retry the universal form
	resp, retryErr := h.readHinted(req)
	if retryErr == nil {
		return resp, nil
	}
	if resp, handled := h.rerouteFromRefusal(req, retryErr); handled {
		if resp != nil {
			return resp, nil
		}
		return nil, retryErr
	}
	return nil, retryErr
}

// rerouteFromRefusal follows a 421 not_mother route directly to the named
// mothers. handled reports whether err was a routing refusal; resp is non-nil
// only when a mother answered successfully.
func (h *HTTPReadServer) rerouteFromRefusal(req ReadRequest, err error) (*ReadResponse, bool) {
	var he *HTTPError
	if !errors.As(err, &he) || he.StatusCode != http.StatusMisdirectedRequest || he.route == nil {
		return nil, false
	}
	resp, rerr := h.readFromMothers(req, he.route)
	if rerr == nil {
		return resp, true
	}
	return nil, true
}

// readFromMothers tries the mothers named in a 421 response in the order
// primary first, then the remaining replicas. It dials each mother's own URL
// directly; a transport failure or 5xx moves on to the next mother.
func (h *HTTPReadServer) readFromMothers(req ReadRequest, route *readRefusal) (*ReadResponse, error) {
	if route == nil {
		return nil, errors.New("lite: empty mother route")
	}
	type target struct{ id, url string }
	var targets []target
	seen := map[string]bool{}
	add := func(id, rawURL string) {
		u := strings.TrimRight(strings.TrimSpace(rawURL), "/")
		if u == "" {
			return
		}
		if u == h.base {
			return // already tried the refusing node
		}
		key := u
		if seen[key] {
			return
		}
		seen[key] = true
		targets = append(targets, target{id: id, url: u})
	}
	if route.PrimaryURL != "" {
		add(route.PrimaryID, route.PrimaryURL)
	}
	for _, m := range route.Mothers {
		add(m.NodeID, m.URL)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("lite: 421 not_mother for %s carried no dialable mother URL", req.Process)
	}
	var lastErr error
	for _, t := range targets {
		resp, err := h.fetchAt(t.url, req)
		if err == nil {
			if t.id != "" {
				h.rememberMotherURL(t.id, t.url)
			}
			return resp, nil
		}
		lastErr = err
		// A clean 4xx (e.g. unknown key) is authoritative; 421/transport/5xx
		// mean this mother cannot serve and the next one should be tried.
		var he *HTTPError
		if errors.As(err, &he) && he.StatusCode < 500 && he.StatusCode != http.StatusMisdirectedRequest {
			return nil, err
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("lite: no mother reachable for %s", req.Process)
	}
	return nil, lastErr
}

func (h *HTTPReadServer) rememberMotherURL(nodeID, rawURL string) {
	if nodeID == "" || rawURL == "" {
		return
	}
	u := strings.TrimRight(rawURL, "/")
	h.mu.Lock()
	if h.motherURLs == nil {
		h.motherURLs = map[string]string{}
	}
	h.motherURLs[nodeID] = u
	h.mu.Unlock()
}

func (h *HTTPReadServer) motherURL(nodeID string) string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.motherURLs[nodeID]
}

// readHinted issues ONE backbone request in whichever form req.NodeID picks.
func (h *HTTPReadServer) readHinted(req ReadRequest) (*ReadResponse, error) {
	if req.NodeID != "" {
		// A previously-learned direct mother URL avoids re-asking a
		// non-mother for routing on every read.
		if u := h.motherURL(req.NodeID); u != "" {
			resp, err := h.fetchAt(u, req)
			if err == nil {
				return resp, nil
			}
			var he *HTTPError
			if errors.As(err, &he) && he.StatusCode == http.StatusMisdirectedRequest && he.route != nil {
				return nil, err
			}
			// Fall through to the backbone path; a stale cached URL must not
			// wedge the client.
		}
		// NodeID-in-path: ask the backbone to route to the hinted mother.
		return h.fetchURL(h.base+"/"+req.NodeID+"/"+req.Process+"/state/"+req.Key, req)
	}
	// Fallback: query-parameter API.
	return h.fetchAt(h.base, req)
}

// fetchAt reads a single value from a node base URL using the universal
// query-parameter API (a mother serves it locally).
func (h *HTTPReadServer) fetchAt(base string, req ReadRequest) (*ReadResponse, error) {
	return h.fetchURL(strings.TrimRight(base, "/")+"/api/v1/key?process="+url.QueryEscape(req.Process)+"&key="+url.QueryEscape(req.Key), req)
}

// fetchURL performs one GET and decodes the value or a 421 mother route.
func (h *HTTPReadServer) fetchURL(rawURL string, req ReadRequest) (*ReadResponse, error) {
	// Mesh dial: centralized client (dev self-signed / prod verify).
	client := netcfg.NewNetClient()
	client.Timeout = 10 * time.Second
	resp, err := client.Get(rawURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		he := &HTTPError{StatusCode: resp.StatusCode, Message: fmt.Sprintf("lite: backbone read %s: status %d", req.Key, resp.StatusCode)}
		if resp.StatusCode == http.StatusMisdirectedRequest {
			var route readRefusal
			if json.Unmarshal(body, &route) == nil && route.Error == "not_mother" {
				he.route = &route
				if route.Message != "" {
					he.Message = route.Message
				}
			}
		}
		return nil, he
	}
	var out struct {
		Key    string    `json:"key"`
		Value  []byte    `json:"value"`
		Proof  smt.Proof `json:"proof"`
		Root   hash.H256 `json:"root"`
		Height int64     `json:"height"`
		NodeID string    `json:"nodeId"` // O(1) routing hint
		Slot   uint64    `json:"slot"`   // checkpoint boundary the value belongs to
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	// The stamped slot is the reader's starting point: if the checkpoint it
	// already verified covers that slot, attestation needs no fetch at all.
	return &ReadResponse{Value: out.Value, Proof: out.Proof, Root: out.Root, Height: out.Height, Slot: out.Slot, Source: "backbone", NodeID: out.NodeID}, nil
}

// Cache is the Lite node's LRU cache with a TTL safety net (SDD §12.3):
// entries fill only on a read-miss (lazy, no prefetch) and evict by LRU.
type Cache struct {
	entries map[string]*CacheEntry
	// elems tracks the LRU list element per key so Get can promote the
	// entry without a linear scan (list.List indexes by element, not key).
	elems   map[string]*list.Element
	lru     *list.List
	maxSize int
	ttl     time.Duration
	mu      sync.Mutex
}

// NewCache creates a cache with the given size cap (bytes are approximate;
// the spec's adaptive 10–100 MB is tuned by the operator) and TTL.
func NewCache(maxSize int, ttl time.Duration) *Cache {
	return &Cache{
		entries: map[string]*CacheEntry{},
		elems:   map[string]*list.Element{},
		lru:     list.New(),
		maxSize: maxSize,
		ttl:     ttl,
	}
}

// Put stores an entry, evicting LRU entries past the cap.
func (c *Cache) Put(key string, e *CacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.size() >= c.maxSize && c.maxSize > 0 {
		c.evictLRU()
	}
	if old, ok := c.elems[key]; ok {
		c.lru.Remove(old) // refresh on overwrite: promote to MRU
	}
	c.entries[key] = e
	c.elems[key] = c.lru.PushFront(key)
}

// Get returns a cached entry (moving it to the front of the LRU).
func (c *Cache) Get(key string) (*CacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if ok {
		c.lru.MoveToFront(c.elems[key])
	}
	return e, ok
}

// evictLRU removes the least-recently-used entry. Caller holds c.mu.
func (c *Cache) evictLRU() {
	back := c.lru.Back()
	if back == nil {
		return
	}
	key := back.Value.(string)
	delete(c.entries, key)
	delete(c.elems, key)
	c.lru.Remove(back)
}

// size is the current entry count (the cap is entry-count-based for the
// vertical slice; a byte-accurate budget is an operator tuning). Caller
// holds c.mu.
func (c *Cache) size() int { return len(c.entries) }

// MinHeight returns the lowest committed height currently cached. The
// invalidation stream and gap list can drop everything below it: no entry
// still in the cache can be invalidated or made uncertain by older history.
func (c *Cache) MinHeight() (int64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var min int64
	seen := false
	for _, e := range c.entries {
		if e == nil {
			continue
		}
		if !seen || e.Height < min {
			min, seen = e.Height, true
		}
	}
	return min, seen
}

// Bytes returns the total payload bytes currently cached (dashboard: how
// much chain data this device is holding).
func (c *Cache) Bytes() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	total := 0
	for _, e := range c.entries {
		if e != nil {
			total += len(e.Value)
		}
	}
	return total
}

// maxTrackedGaps bounds the gap list. Past the cap the oldest ranges are
// dropped and folded into uncertainFrom: a dropped range makes every read at
// or below that height uncertain rather than silently fresh. The bound is a
// memory guard, and its failure direction is "refuse", never "serve stale".
const maxTrackedGaps = 1024

// CommitmentTracker tracks the latest state commitment (root + height) and
// any height gaps the Lite node has not yet seen, so freshness is provable:
// a read served from a height behind a known gap is uncertain and must not be
// served as fresh (SDD §12.3).
type CommitmentTracker struct {
	mu     sync.Mutex
	root   hash.H256
	height int64
	gaps   []heightRange
	// uncertainFrom is the highest height whose gap history was dropped to
	// stay under maxTrackedGaps. Any read at or below it is uncertain.
	uncertainFrom int64
}

type heightRange struct{ lo, hi int64 }

// Set records a newly observed commitment (a trusted root plus its height).
func (ct *CommitmentTracker) Set(root hash.H256, height int64) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	ct.observeLocked(height)
	ct.root = root
}

// SetObservedHeight records the height this node has seen WITHOUT touching the
// trusted root. Liveness is untrusted — a server reports the height — while the
// root is the client's own authority, so the two must not share a setter: a
// lying server could otherwise move the anchor the client verifies against.
// Gap tracking and the freshness gate's `behind` check both read this height.
func (ct *CommitmentTracker) SetObservedHeight(height int64) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	ct.observeLocked(height)
}

// ObservedHeight returns the highest height this tracker has seen.
func (ct *CommitmentTracker) ObservedHeight() int64 {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	return ct.height
}

// observeLocked advances the observed height, recording any skipped range.
// Caller holds ct.mu.
func (ct *CommitmentTracker) observeLocked(height int64) {
	if ct.height > 0 && height > ct.height+1 {
		ct.gaps = append(ct.gaps, heightRange{ct.height + 1, height - 1})
		if len(ct.gaps) > maxTrackedGaps {
			dropped := ct.gaps[0]
			ct.gaps = ct.gaps[1:]
			if dropped.hi > ct.uncertainFrom {
				ct.uncertainFrom = dropped.hi
			}
		}
	}
	if height > ct.height {
		ct.height = height
	}
}

// PruneBelow drops gap history that can no longer make a cached read
// uncertain: a range ending below min cannot overlap any entry at or above
// min. A range spanning min keeps its upper part. Called from the Lite node's
// sweep with min = the oldest cached height, which bounds the gap list.
func (ct *CommitmentTracker) PruneBelow(min int64) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	kept := ct.gaps[:0]
	for _, g := range ct.gaps {
		if g.hi < min {
			continue
		}
		if g.lo < min {
			g.lo = min
		}
		kept = append(kept, g)
	}
	ct.gaps = kept
	// Gap history below the oldest cached height is irrelevant to every
	// entry the cache can still serve.
	if ct.uncertainFrom > 0 && ct.uncertainFrom < min {
		ct.uncertainFrom = 0
	}
}

// ContinuousSince reports whether every height between min and the latest
// observed height is known — no gap overlaps the range. A cached read at
// height h is only fresh if the stream is continuous from h (SDD §12.3:
// stream gap → uncertain).
func (ct *CommitmentTracker) ContinuousSince(min int64) bool {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if ct.uncertainFrom > 0 && min <= ct.uncertainFrom {
		return false // gap history was dropped here → uncertain, never fresh
	}
	for _, g := range ct.gaps {
		if g.lo <= ct.height && g.hi >= min {
			return false
		}
	}
	return true
}

// InvalidationStream subscribes to committed logs and remembers which keys
// were written at which height, so a cached value written before a newer
// write is evicted (push invalidation, SDD §12.3).
//
// Keys are process-scoped (processID:key), matching the cache key: two
// processes with a same-named key must not invalidate each other (that would
// be safe but would throw away hits).
type InvalidationStream struct {
	mu      sync.Mutex
	touched map[string]int64 // processID:key → last height written
}

// NewInvalidationStream creates an empty invalidation stream.
func NewInvalidationStream() *InvalidationStream {
	return &InvalidationStream{touched: map[string]int64{}}
}

// OnLog records the write keys of a committed log at its height. Keys are
// scoped to the log's process so the stream lines up with the cache key.
func (s *InvalidationStream) OnLog(log *types.ExecutionLog, height int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range log.WriteKeys {
		s.touched[cacheKey(log.ProcessID, k)] = height
	}
}

// TouchedSince reports whether a key was written after the given height.
func (s *InvalidationStream) TouchedSince(key string, height int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.touched[key]
	return ok && h > height
}

// PruneBelow forgets writes at or below height. Safe with min = the oldest
// cached height: an entry at height h >= min can only be invalidated by a
// write strictly after h, so a write at or below min can never invalidate
// anything still cached. Without this the map grows for the process lifetime.
func (s *InvalidationStream) PruneBelow(height int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, h := range s.touched {
		if h <= height {
			delete(s.touched, k)
		}
	}
}

// verifiedRoots is the reader's attestation memo: which (process, root) pairs
// it has verified, at what slot, and the highest slot it has accepted per
// process. Verification is per ROOT, not per read — a checkpoint changes its
// root only when state changes, and a 2-of-3 verification measures ~215-660µs
// (benchmark-read.md §9), so doing it per read would cost more than the read.
//
// The high-water slot is advanced only from checkpoints this reader verified
// itself: anti-rollback must never be derived from the server's own claim, or
// a stale node could replay an old root indefinitely.
type verifiedRoots struct {
	mu    sync.Mutex
	roots map[string]uint64 // process|root → slot
	order []string          // insertion order, oldest first (LRU by root)
	max   int
	high  map[string]uint64 // process → highest verified slot
}

func newVerifiedRoots(max int) *verifiedRoots {
	if max <= 0 {
		max = 256
	}
	return &verifiedRoots{roots: map[string]uint64{}, high: map[string]uint64{}, max: max}
}

// rootKey is (process, root, key): a verified entry proves the VALUE of that
// one key under that root, so a hit for another key must not reuse it. Only
// the signed State map binds a key to a value; StateRoot itself is not signed
// (types.ProcessCheckpoint.BodyBytes omits it), so it can never be the thing
// the memo trusts.
func rootKey(process string, root hash.H256, key string) string {
	return process + "|" + string(root[:]) + "|" + key
}

// lookup returns the slot a verified (process, root, key) was seen at.
func (v *verifiedRoots) lookup(process string, root hash.H256, key string) (uint64, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	slot, ok := v.roots[rootKey(process, root, key)]
	return slot, ok
}

// put records a verified entry, evicting the oldest past the cap.
func (v *verifiedRoots) put(process string, root hash.H256, key string, slot uint64) {
	v.mu.Lock()
	defer v.mu.Unlock()
	k := rootKey(process, root, key)
	if _, ok := v.roots[k]; !ok {
		v.order = append(v.order, k)
	}
	v.roots[k] = slot
	for len(v.order) > v.max {
		oldest := v.order[0]
		v.order = v.order[1:]
		delete(v.roots, oldest)
	}
}

// advance raises the process's high-water slot. It never lowers it.
func (v *verifiedRoots) advance(process string, slot uint64) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if slot > v.high[process] {
		v.high[process] = slot
	}
}

// highWater reports the highest slot this reader has verified for a process.
func (v *verifiedRoots) highWater(process string) uint64 {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.high[process]
}

// LiteNode is the unified read-serving client (SDD §12.3): it serves proven
// reads from its cache when provably fresh, and fetches misses from the
// backbone (a full node). Reads are proven, not signed.
type LiteNode struct {
	cache    *Cache
	root     *CommitmentTracker
	invalid  *InvalidationStream
	heart    *NodeIDCache // O(1) nodeID routing cache
	backbone ReadServer
	// attester supplies holder-signed checkpoints. Nil means this node serves
	// unattested reads (legacy / offline); attestation is impossible without
	// a checkpoint source.
	attester Attester
	// requireAttested refuses a read that cannot be tied to a verified
	// checkpoint, instead of serving it unattested. This is the finance-grade
	// policy: a read nobody can verify is a refused read.
	requireAttested bool
	// degraded is set when HB_READ_ATTEST=warn downgraded a require policy.
	degraded bool
	// verified memoizes checkpoint verification per (process, root) and holds
	// the per-process anti-rollback high-water slot.
	verified *verifiedRoots
	// observer, when set, admits and accounts every serve including hits.
	observer ReadObserver
	// classPolicy says which read classes must carry a verified checkpoint.
	classPolicy map[ReadClass]bool
	// heightFn returns the backbone's current committed height (the number
	// of published logs), used for the freshness gate. Nil falls back to 0.
	heightFn func() int64
	// maxStaleSlots is how far behind the observed height a cached entry may
	// be before it is refused. The point is a *stalled* stream: if gossip
	// stops, `height` stops advancing and ContinuousSince sees no gap, so
	// without this gate a frozen node serves its whole cache as fresh
	// forever. Defaults to stalenessDelta (the client's own anti-rollback
	// window), so a server-side pass and a client-side pass agree.
	maxStaleSlots int64
	// lastPrune is the last unix second the bookkeeping sweep ran. The sweep
	// is rate-limited because it scans the cache; freshness correctness never
	// depends on it (it only bounds memory).
	lastPrune int64
}

// NodeIDCache is a thread-safe map from process+key → nodeID.
// When the backbone returns a response with a nodeID, the phone gateway
// caches it so the NEXT read sends &nodeID= in the URL — O(1) routing.
// Entries are evicted by TTL to avoid stale routing after topology changes.
type NodeIDCache struct {
	mu      sync.RWMutex
	entries map[string]nodeIDEntry // process:key → {nodeID, insertedAt}
	ttl     time.Duration
}

type nodeIDEntry struct {
	nodeID     string
	insertedAt int64
}

// NewNodeIDCache creates a nodeID routing cache with the given TTL.
func NewNodeIDCache(ttl time.Duration) *NodeIDCache {
	return &NodeIDCache{entries: make(map[string]nodeIDEntry), ttl: ttl}
}

// Set records the nodeID for a process+key combination.
func (c *NodeIDCache) Set(process, key, nodeID string) {
	if nodeID == "" {
		return
	}
	ck := process + ":" + key
	c.mu.Lock()
	c.entries[ck] = nodeIDEntry{nodeID: nodeID, insertedAt: time.Now().Unix()}
	c.mu.Unlock()
}

// Get returns the cached nodeID for a process+key, or empty if expired/missing.
func (c *NodeIDCache) Get(process, key string) string {
	ck := process + ":" + key
	c.mu.RLock()
	e, ok := c.entries[ck]
	c.mu.RUnlock()
	if !ok {
		return ""
	}
	if time.Now().Unix()-e.insertedAt > int64(c.ttl.Seconds()) {
		return "" // expired
	}
	return e.nodeID
}

// NewLiteNode creates a Lite node over a backbone ReadServer.
func NewLiteNode(backbone ReadServer, cache *Cache) *LiteNode {
	return &LiteNode{
		cache:         cache,
		root:          &CommitmentTracker{},
		invalid:       NewInvalidationStream(),
		heart:         NewNodeIDCache(5 * time.Minute),
		backbone:      backbone,
		maxStaleSlots: defaultMaxStaleSlots,
		verified:      newVerifiedRoots(4096),
		classPolicy:   defaultClassPolicy(),
	}
}

// SetAttester installs the checkpoint source for attested reads. With
// require=true, a read that cannot be tied to a verified checkpoint is
// refused with ErrUnattested instead of served. With require=false the read is
// served with Attested=false, so a caller can see the difference.
func (n *LiteNode) SetAttester(a Attester, require bool) {
	n.attester = a
	if require && AttestMode() == "warn" {
		// Incident hatch: keep serving, but mark every unverified read so a
		// client can tell the difference and a metric can scream.
		n.degraded = true
		require = false
	}
	n.SetRequireAttested(require)
	// SetRequireAttested also reset the per-class policy; re-mark degradation
	// because the warn hatch turned "require" into "serve, but label it".
	n.degraded = n.degraded || (a != nil && AttestMode() == "warn")
}

// SetRequireAttested is the master switch: on, every class that CAN carry a
// checkpoint must; off, none must. Per-class control is SetClassPolicy.
func (n *LiteNode) SetRequireAttested(require bool) {
	n.requireAttested = require
	if require {
		n.classPolicy = ValueClassPolicy()
		return
	}
	n.classPolicy = defaultClassPolicy()
}

// SetReadObserver installs admission + accounting for served reads. Pass nil to
// disable (the phone's zero-cost path).
func (n *LiteNode) SetReadObserver(o ReadObserver) { n.observer = o }

// SetClassPolicy replaces the per-class attestation policy (plan 2.11). A nil
// map restores the defaults.
func (n *LiteNode) SetClassPolicy(p map[ReadClass]bool) {
	if p == nil {
		n.classPolicy = defaultClassPolicy()
		n.requireAttested = false
		return
	}
	n.classPolicy = p
	// The legacy flag follows the strictest class: if any value-bearing class
	// is required, the node is "requiring attestation" in the old sense.
	n.requireAttested = p[ClassKey] || p[ClassState] || p[ClassAsset] || p[ClassBlob]
}

// requireFor reports whether class must carry a verified checkpoint. An
// unknown class is treated as a state key: fail closed, because a new handler
// that forgets to declare its class should not silently become exempt.
func (n *LiteNode) requireFor(class ReadClass) bool {
	// A nil policy means "not configured", which is the historical permissive
	// behaviour. Fail-closed applies once an operator has installed a policy.
	if n.classPolicy == nil {
		return false
	}
	if class == "" {
		class = ClassKey
	}
	if required, ok := n.classPolicy[class]; ok {
		return required
	}
	// Unknown class under an explicit policy: fail closed, so a new handler
	// that forgets to declare its class cannot become silently exempt.
	return true
}

// admit asks the observer before the work. A nil observer admits everything.
func (n *LiteNode) admit(caller, process, key string, hit bool) bool {
	return n.observer == nil || n.observer.Admit(caller, process, key, hit)
}

// served reports a completed serve, including cache hits (3.3.4).
func (n *LiteNode) served(caller, process, key string, hit bool, slot uint64, nbytes int) {
	if n.observer != nil {
		n.observer.Served(caller, process, key, hit, slot, nbytes)
	}
}

// SetHeightFn installs the height source (the node's committed log count).
// Without it a stalled Lite node cannot tell it has stalled — the freshness
// gate's `behind` check is the only defence against a frozen cache.
func (n *LiteNode) SetHeightFn(fn func() int64) { n.heightFn = fn }

// SetMaxStaleSlots overrides how far behind the observed height a cached
// entry may be. Zero or negative restores the default (stalenessDelta).
func (n *LiteNode) SetMaxStaleSlots(slots int64) {
	if slots <= 0 {
		slots = defaultMaxStaleSlots
	}
	n.maxStaleSlots = slots
}

// cacheKey builds the LRU cache key from process and key.
// NodeID is intentionally excluded — different mothers converge to the
// same value for the same process+key, so they share a cache entry.
// This also keeps the cache key aligned with the invalidation stream
// which tracks writes by process:key.
func cacheKey(process, key string) string {
	return process + ":" + key
}

// Read serves a proven read (SDD §12.3): a bypass forces a backbone fetch; a
// fresh cache entry is served; anything stale, uncertain, or missing is
// re-fetched from the backbone and lazily cached.
func (n *LiteNode) Read(req ReadRequest) (*ReadResponse, error) {
	n.maybePrune()
	if req.BypassCache || req.Computed {
		// Freshness-required reads never hit cache; computed reads cannot be
		// invalidated by exact key, so they are served (and cached) never.
		return n.fetchAndAttest(req)
	}
	// Auto-fill nodeID from routing cache if not provided.
	if req.NodeID == "" {
		req.NodeID = n.heart.Get(req.Process, req.Key)
	}
	ck := cacheKey(req.Process, req.Key)
	if e, ok := n.cache.Get(ck); ok && n.fresh(req.Process, req.Key, e, req.MinHeight) {
		if !n.admit(req.Caller, req.Process, req.Key, true) {
			return nil, ErrRateLimited
		}
		resp := &ReadResponse{Value: e.Value, Proof: e.Proof, Root: e.Root, Height: e.Height, Source: "cache"}
		if n.attester == nil {
			n.served(req.Caller, req.Process, req.Key, true, 0, len(resp.Value))
			return resp, nil
		}
		// A cached root is attestable only if this reader verified it before
		// and it is still inside the anti-rollback window.
		if slot, ok := n.verified.lookup(req.Process, e.Root, req.Key); ok && n.acceptSlot(req.Process, slot) {
			statMemoHits.Add(1)
			resp.Slot, resp.Attested = slot, true
			n.verified.advance(req.Process, slot)
			n.served(req.Caller, req.Process, req.Key, true, slot, len(resp.Value))
			return resp, nil
		}
		if !n.requireFor(req.Class) {
			n.served(req.Caller, req.Process, req.Key, true, resp.Slot, len(resp.Value))
			return resp, nil
		}
		// The cached root is unprovable here (never verified, or now behind
		// the high-water mark): fetch a current read instead of serving one
		// nobody can check.
	}
	return n.fetchAndAttest(req) // miss / stale / uncertain / unprovable → re-fetch
}

// acceptSlot applies the anti-rollback window to a slot this reader verified
// itself: a read more than maxStaleSlots behind the highest verified slot for
// its process is rejected, even if its proof and root are valid. Without this
// a stale server could replay an old root forever — the proof would keep
// verifying against the old root and the value would be silently historical.
func (n *LiteNode) acceptSlot(process string, slot uint64) bool {
	hw := n.verified.highWater(process)
	if hw == 0 || slot >= hw {
		return true
	}
	return hw-slot <= uint64(n.maxStaleSlots)
}

// fetchAndAttest fetches from the backbone and stamps the read with its
// checkpoint slot when a holder-signed checkpoint covers its root.
func (n *LiteNode) fetchAndAttest(req ReadRequest) (*ReadResponse, error) {
	if !n.admit(req.Caller, req.Process, req.Key, false) {
		return nil, ErrRateLimited
	}
	resp, err := n.fetchBackbone(req)
	if err != nil {
		return nil, err
	}
	n.served(req.Caller, req.Process, req.Key, false, resp.Slot, len(resp.Value))
	if n.attester == nil {
		return resp, nil
	}
	err = n.attest(req, resp)
	if err != nil && n.requireFor(req.Class) {
		// Liveness coupling: a single refresh may fix a checkpoint that was
		// captured a moment after this read's state. One retry, then refuse.
		if fresh, ferr := n.fetchBackbone(req); ferr == nil {
			if aerr := n.attest(req, fresh); aerr == nil {
				return fresh, nil
			}
		}
		statUnattested.Add(1)
		return nil, err
	}
	if err != nil {
		// Served, but marked unattested: the caller can see it and decide.
		resp.Attested = false
		resp.Degraded = n.degraded
		statUnattested.Add(1)
	}
	return resp, nil
}

// attest ties a read to a holder-signed checkpoint. The checkpoint is fetched
// only when this (process, root, key) has not been verified before — the memo
// is what keeps ECDSA off the read path.
func (n *LiteNode) attest(req ReadRequest, resp *ReadResponse) error {
	process, key := req.Process, req.Key
	if slot, ok := n.verified.lookup(process, resp.Root, key); ok {
		statMemoHits.Add(1)
		if !n.acceptSlot(process, slot) {
			return fmt.Errorf("%w: root %x at slot %d is behind the verified high-water %d",
				ErrUnattested, resp.Root, slot, n.verified.highWater(process))
		}
		resp.Slot, resp.Attested = slot, true
		n.verified.advance(process, slot)
		return nil
	}
	ck, err := n.attester.Checkpoint(process)
	if err != nil || ck == nil {
		// Genesis: a process with no capture yet. Accepted ONLY against a
		// root the caller derived from the create record — a node's word is
		// not evidence of genesis.
		if gerr := n.attestGenesis(req, resp); gerr == nil {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUnattested, err)
		}
		return fmt.Errorf("%w: no checkpoint for %s", ErrUnattested, process)
	}
	if ck.ProcessID != process {
		return fmt.Errorf("%w: checkpoint names %q, asked for %q", ErrUnattested, ck.ProcessID, process)
	}
	// Signature-only: a reader has no process state, so a root rebuild would
	// prove nothing (and costs O(state)). The declared root is authenticated by
	// the holder set; the Merkle proof binds the value to it.
	if err := checkpoint.VerifyHolderSignatures(ck); err != nil {
		return fmt.Errorf("%w: %v", ErrUnattested, err)
	}
	// The signature covers the STATE MAP, not StateRoot (BodyBytes omits it).
	// Comparing the served value against the signed value is therefore both
	// the cheapest and the only sound read check: no O(state) root rebuild,
	// and no reliance on a field the holders did not sign.
	if !bytes.Equal(ck.State[key], resp.Value) {
		return fmt.Errorf("%w: value for key %q is not the value the checkpoint signed (slot %d)",
			ErrUnattested, key, ck.Slot)
	}
	// A validly signed but OLD checkpoint is still a rollback: the signature
	// proves the value existed, not that it is current. The window comes from
	// this reader's own high-water, never from the server's claim.
	if !n.acceptSlot(process, ck.Slot) {
		return fmt.Errorf("%w: checkpoint slot %d is behind the verified high-water %d",
			ErrUnattested, ck.Slot, n.verified.highWater(process))
	}
	n.verified.put(process, resp.Root, key, ck.Slot)
	n.verified.advance(process, ck.Slot)
	resp.Slot, resp.Attested = ck.Slot, true
	statAttested.Add(1)
	return nil
}

// attestGenesis accepts a read taken before the process's first checkpoint,
// but only when the caller already knows the genesis root it derived from the
// process's create record. A zero GenesisRoot attests nothing.
func (n *LiteNode) attestGenesis(req ReadRequest, resp *ReadResponse) error {
	if resp.Slot != 0 {
		return ErrUnattested
	}
	if req.GenesisRoot == (hash.H256{}) || resp.Root != req.GenesisRoot {
		return ErrUnattested
	}
	resp.Attested = true
	statAttested.Add(1)
	return nil
}

// Freshness refusal reasons. Empty means fresh; anything else is why the
// entry was refused, for logs and diagnostics (a 200 vs re-fetch decision is
// otherwise invisible from the outside).
const (
	freshOK          = ""
	freshTTL         = "ttl"
	freshMinHeight   = "min-height"
	freshInvalidated = "invalidated"
	freshGap         = "gap"
	freshBehind      = "behind"
	freshBinding     = "binding"
)

// fresh implements the freshness guarantee: serve only what is provably
// current (SDD §12.3).
func (n *LiteNode) fresh(process, key string, e *CacheEntry, minHeight int64) bool {
	return n.freshReason(process, key, e, minHeight) == freshOK
}

// freshReason reports why a cached entry may not be served, or freshOK. A
// value is fresh when it is within the TTL safety net, at or after the
// client's MinHeight, not invalidated by a later write, on a continuous
// stream that is still advancing, and its proof verifies against the root.
func (n *LiteNode) freshReason(process, key string, e *CacheEntry, minHeight int64) string {
	if time.Now().Unix()-e.InsertedAt > int64(n.cache.ttl.Seconds()) {
		return freshTTL // TTL safety net
	}
	if e.Height < minHeight {
		return freshMinHeight // client freshness requirement
	}
	if n.invalid.TouchedSince(cacheKey(process, key), e.Height) {
		return freshInvalidated // push invalidation
	}
	if !n.root.ContinuousSince(e.Height) {
		return freshGap // stream gap → uncertain
	}
	// Liveness: a stream with no gaps can still be *stalled*. If the node's
	// observed height has moved past the entry, the entry is behind. Two
	// untrusted sources feed this: the height stamped on backbone responses
	// (SetObservedHeight, always available) and an installed heightFn (a
	// local node's committed height). Neither authorizes anything — the root
	// a value is verified against is the client's own.
	if n.maxStaleSlots > 0 {
		observed := n.root.ObservedHeight()
		if n.heightFn != nil {
			if h := n.heightFn(); h > observed {
				observed = h
			}
		}
		if observed > e.Height && observed-e.Height > n.maxStaleSlots {
			return freshBehind
		}
	}
	// The proof binds the value it proves; a cache entry whose value drifted
	// from the proof must not be served as fresh.
	if !bytes.Equal(e.Proof.Value, e.Value) || !smt.Verify(&e.Proof, e.Root) {
		return freshBinding
	}
	return freshOK
}

// maybePrune bounds the bookkeeping maps without touching the read path's
// cost: at most one sweep per second, and only dropping history older than
// the oldest cached entry (which can no longer affect any served read).
func (n *LiteNode) maybePrune() {
	now := time.Now().Unix()
	if now == n.lastPrune {
		return
	}
	n.lastPrune = now
	min, ok := n.cache.MinHeight()
	if !ok {
		return
	}
	n.invalid.PruneBelow(min)
	n.root.PruneBelow(min)
}

// fetchBackbone reads from the backbone and lazily caches on miss (never
// prefetches).
func (n *LiteNode) fetchBackbone(req ReadRequest) (*ReadResponse, error) {
	resp, err := n.backbone.Read(req)
	if err != nil {
		return nil, err
	}
	// Cache the nodeID from the response for O(1) routing on next read.
	if resp.NodeID != "" {
		n.heart.Set(req.Process, req.Key, resp.NodeID)
	}
	// Liveness feed: every conversation with the backbone advances this
	// node's observed height, so an older cache entry is demoted on the next
	// hit. Without this the freshness gate has no input at all on an edge
	// node (nothing else calls SetCommitment/SetHeightFn there).
	n.root.SetObservedHeight(resp.Height)
	// Computed results depend on keys the execution did not write, so they
	// must never enter the exact-key cache (they would never be invalidated).
	if !req.Computed {
		n.cache.Put(cacheKey(req.Process, req.Key), &CacheEntry{
			Value:      resp.Value,
			Proof:      resp.Proof,
			Root:       resp.Root,
			Height:     resp.Height,
			InsertedAt: time.Now().Unix(),
		})
	}
	return resp, nil
}

// OnLog feeds a committed log into the Lite node's invalidation stream: the
// mesh gossips logs to Lite nodes (subscribe-only) so caches are invalidated
// without a round-trip. The commitment (root + height) is tracked separately
// via SetCommitment — the backbone's chain root and committed height are the
// trusted origin for the freshness gate.
func (n *LiteNode) OnLog(log *types.ExecutionLog, height int64) {
	n.invalid.OnLog(log, height)
}

// SetCommitment records the backbone's latest state commitment (chain root +
// committed height). The Lite node uses it to prove freshness: a cached read
// is only fresh when its height is on a continuous, gap-free stream up to the
// latest commitment (SDD §12.3).
func (n *LiteNode) SetCommitment(root hash.H256, height int64) {
	n.root.Set(root, height)
}

// ReadRing deterministically routes hash(key) → Lite node (primary +
// fallbacks), so the same key always finds the same node and repeated reads
// hit its cache (SDD §12.3). The ring reuses the scp consistent-hash ring
// over the mesh membership.
type ReadRing struct {
	ring *ring.HashRing
}

// NewReadRing builds a read ring over the given node addresses.
func NewReadRing(members []string) *ReadRing {
	r := ring.NewHashRing(0)
	for _, m := range members {
		r.Add(m)
	}
	return &ReadRing{ring: r}
}

// Route maps a key to its primary Lite node plus fallbacks.
func (rr *ReadRing) Route(key string) (primary string, fallbacks []string) {
	if rr == nil || rr.ring == nil {
		return "", nil
	}
	primary = rr.ring.Node(key)
	fallbacks = rr.ring.NextDistinct(primary, 2)
	return primary, fallbacks
}

// stalenessDelta is the anti-rollback window: a read is rejected as stale if
// its height is more than this many blocks behind the current committed
// height (SDD §12.3).
const stalenessDelta = 5

// defaultMaxStaleSlots is the server-side twin of stalenessDelta: a cache
// entry further behind the observed height than this is re-fetched, so the
// Lite node and the verifying client agree on what "current" means.
const defaultMaxStaleSlots = stalenessDelta

// FreshnessReason reports why a cached entry for process/key would be
// refused ("ttl", "min-height", "invalidated", "gap", "behind",
// "binding"), or "" when it would be served. Diagnostic only: it performs the
// same checks as the read path and changes nothing.
func (n *LiteNode) FreshnessReason(process, key string) string {
	e, ok := n.cache.Get(cacheKey(process, key))
	if !ok {
		return "missing"
	}
	return n.freshReason(process, key, e, 0)
}

// VerifyReadAttested is the client-side verification of an ATTESTED read, and
// the reason reads no longer rest on faith. It checks four things and returns
// types.ErrTxStale for a stale/tampered read and ErrUnattested when the read is
// not tied to a checkpoint at all:
//
//  1. the checkpoint's holder signatures (threshold, designated holders,
//     self-contained pubkeys) — the checkpoint is the only thing trusted;
//  2. the read is at the checkpoint's declared root;
//  3. the slot is not behind the reader's own high-water mark (anti-rollback);
//  4. the Merkle proof binds the value to that root.
//
// It never rebuilds the checkpoint root: the reader does not have the process
// state, so the rebuild would prove nothing to it.
func VerifyReadAttested(resp *ReadResponse, ck *types.ProcessCheckpoint, key string, highWaterSlot uint64) error {
	if !resp.Attested {
		return ErrUnattested
	}
	if ck == nil {
		return ErrUnattested
	}
	if err := checkpoint.VerifyHolderSignatures(ck); err != nil {
		return fmt.Errorf("%w: %v", ErrUnattested, err)
	}
	// The signed body binds the key's value; StateRoot is not signed, so the
	// value comparison — not a root comparison — is the security check.
	if !bytes.Equal(ck.State[key], resp.Value) {
		return types.ErrTxStale
	}
	if resp.Slot != ck.Slot {
		return ErrUnattested
	}
	if highWaterSlot > ck.Slot && highWaterSlot-ck.Slot > uint64(stalenessDelta) {
		return types.ErrTxStale
	}
	if !bytes.Equal(resp.Proof.Value, resp.Value) || !smt.Verify(&resp.Proof, resp.Root) {
		return types.ErrTxStale
	}
	return nil
}

// VerifyRead is the client-side verification (SDD §12.3): the read is
// accepted only when it is recent (anti-rollback), its root matches a trusted
// commitment, and the Merkle proof verifies. Returns types.ErrTxStale for a
// stale read.
func VerifyRead(resp *ReadResponse, trustedRoot hash.H256, currentHeight int64) error {
	if resp.Height < currentHeight-stalenessDelta {
		return types.ErrTxStale
	}
	if resp.Root != trustedRoot {
		return types.ErrTxStale
	}
	if !bytes.Equal(resp.Proof.Value, resp.Value) || !smt.Verify(&resp.Proof, resp.Root) {
		return types.ErrTxStale
	}
	return nil
}
