package node

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
)

// Peer request authorization (progress.md §18.40).
//
// A mutating node endpoint — one that changes shared state, not one that reads
// it — used to accept any caller. CORS did not protect it either: the whole mux
// answered Access-Control-Allow-Origin: *, so a page in the operator's browser
// could reach a node's mutating routes. Two changes together close that:
//
//   - the transport applies CORS per route, and only read routes get it
//     (network.HTTPTransport.HandleFuncRead), so a browser cannot even read a
//     mutating route's answer;
//   - this file gates the mutating routes on a SIGNED request: the caller
//     proves possession of a node key over the exact method, path, body and
//     timestamp, and — once this node knows any peer at all — that identity
//     must be a peer this node has learned.
//
// The signature covers the body by digest, so a captured request cannot be
// reused with different content, and the timestamp bounds replay. It is a
// bearer proof of key possession, not a session: node keys never leave their
// node.
const (
	peerKeyHeader  = "X-HB-Peer-Key"
	peerTimeHeader = "X-HB-Peer-Time"
	peerSigHeader  = "X-HB-Peer-Sig"

	// peerAuthSkew bounds clock drift between mesh nodes. Wide enough for
	// unsynchronized clocks, narrow enough that a captured request is not
	// reusable an hour later.
	peerAuthSkew = 5 * time.Minute
)

// ErrUnauthorizedPeer is returned when a mutating request carries no valid
// peer identity, or one this node does not know.
var ErrUnauthorizedPeer = errors.New("node: peer authorization required")

// peerAllowFromEnv parses HB_PEER_ALLOW: a comma-separated list of node
// identities (64 hex characters, the same value /api/v1/status reports as
// `owner`/nodeID). Empty means no allowlist — the mesh-wide signed-peer
// posture, appropriate behind a firewall/VPN. A malformed entry FAILS BOOT
// rather than being skipped: a typo that silently opened the mesh would
// defeat the setting.
func peerAllowFromEnv() (map[hash.H256]struct{}, error) {
	raw := strings.TrimSpace(os.Getenv("HB_PEER_ALLOW"))
	if raw == "" {
		return nil, nil
	}
	allow := map[hash.H256]struct{}{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		s := strings.TrimPrefix(strings.TrimPrefix(part, "0x"), "0X")
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 32 {
			return nil, fmt.Errorf("node: HB_PEER_ALLOW entry %q is not a 32-byte hex node identity", part)
		}
		var a hash.H256
		copy(a[:], b)
		allow[a] = struct{}{}
	}
	if len(allow) == 0 {
		return nil, nil
	}
	return allow, nil
}

// peerAuthBytes is the canonical message a peer signs. It binds the request
// method, the request URI (path AND query, so /blob?root=… is covered), a
// timestamp, and the digest of the body.
//
// It uses URL.RequestURI(), not Request.RequestURI: the latter is only set on
// the SERVER side of a request, so signing with it would produce a different
// message on each end and no request would ever verify.
func peerAuthBytes(r *http.Request, body []byte, ts string) []byte {
	sum := hash.Sum256(body)
	return []byte("HB-PEER-AUTH/1\n" + r.Method + "\n" + r.URL.RequestURI() + "\n" + ts + "\n" + hex.EncodeToString(sum[:]))
}

// SignPeerRequest attaches this node's identity and signature to an outbound
// mesh request. Call it after the body and URL are final: both are covered.
func (n *Node) SignPeerRequest(req *http.Request, body []byte) {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sig, err := n.Keys.Sign(peerAuthBytes(req, body, ts))
	if err != nil {
		// The caller's request will be refused at the far end; the error is
		// not actionable here (a key that cannot sign cannot do anything),
		// but the operator should see it.
		return
	}
	req.Header.Set(peerKeyHeader, hex.EncodeToString(n.Keys.PublicKeyBytes()))
	req.Header.Set(peerTimeHeader, ts)
	req.Header.Set(peerSigHeader, hex.EncodeToString(sig))
}

// authorizePeerRequest verifies the signed identity on a mutating request,
// then requires that identity to be a known peer.
func (n *Node) authorizePeerRequest(r *http.Request) (hash.H256, error) {
	addr, _, err := n.verifyPeerRequest(r)
	if err != nil {
		return addr, err
	}
	if err := n.authorizePeerIdentity(addr); err != nil {
		return addr, err
	}
	return addr, nil
}

// verifyPeerRequest checks the signature only and returns the caller's
// address and the body it signed. It reads (and restores) the body, so
// handlers downstream still see it.
func (n *Node) verifyPeerRequest(r *http.Request) (hash.H256, []byte, error) {
	var zero hash.H256
	keyHex := r.Header.Get(peerKeyHeader)
	ts := r.Header.Get(peerTimeHeader)
	sigHex := r.Header.Get(peerSigHeader)
	if keyHex == "" || ts == "" || sigHex == "" {
		return zero, nil, ErrUnauthorizedPeer
	}
	when, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return zero, nil, ErrUnauthorizedPeer
	}
	drift := time.Since(time.Unix(when, 0))
	if drift > peerAuthSkew || drift < -peerAuthSkew {
		return zero, nil, ErrUnauthorizedPeer
	}
	pub, err := hex.DecodeString(keyHex)
	if err != nil {
		return zero, nil, ErrUnauthorizedPeer
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return zero, nil, ErrUnauthorizedPeer
	}
	var body []byte
	if r.Body != nil {
		body, err = io.ReadAll(r.Body)
		_ = r.Body.Close()
		if err != nil {
			return zero, nil, ErrUnauthorizedPeer
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	kp, err := keys.FromPublicKey(pub)
	if err != nil {
		return zero, nil, ErrUnauthorizedPeer
	}
	if !kp.Verify(peerAuthBytes(r, body, ts), sig) {
		return zero, nil, ErrUnauthorizedPeer
	}
	return kp.Address(), body, nil
}

// authorizePeerIdentity decides whether this node accepts mutations from the
// holder of `addr`.
//
// Known peers only: self, or an identity learned through the mesh (knownAddrs,
// filled from each peer's /peers endpoint — the same registry the executor
// gate uses). Posture: a node that has learned NO other peer yet accepts any
// signed identity, because it has no peer set to check against and a fresh
// joiner would otherwise be locked out of its own mesh. The moment it learns
// one peer, the set is enforced. That first contact is bounded: the signature
// is still required, so the caller is a node, not an anonymous scanner.
func (n *Node) authorizePeerIdentity(addr hash.H256) error {
	if addr == n.Keys.Address() {
		return nil // self: this node's own administration
	}
	// A configured allowlist is the deployment answer to internet exposure:
	// the first-contact fallback below accepts any signed identity on a node
	// that has not learned a peer yet, which is fine on a trusted network and
	// too loose on a public one. With HB_PEER_ALLOW set, only the listed
	// identities (and self) may mutate anything, from the first request on.
	if len(n.peerAllow) > 0 {
		if _, ok := n.peerAllow[addr]; !ok {
			return ErrUnauthorizedPeer
		}
		return nil
	}
	n.addrMu.Lock()
	known := false
	learned := 0
	for url, a := range n.knownAddrs {
		if a == addr && url != n.Address() {
			known = true
		}
		if url != n.Address() {
			learned++
		}
	}
	n.addrMu.Unlock()
	if known || learned == 0 {
		return nil
	}
	return ErrUnauthorizedPeer
}

// peerAddrCtxKey carries the VERIFIED caller identity from a peer gate to the
// handler it wraps. Handlers that need the caller (rate limiting, attribution)
// must not re-verify — the body is already consumed and a second signature
// check is pure cost — and must not read the request body's own claims.
type peerAddrCtxKey struct{}

// verifiedPeerAddr returns the identity a peerGate authenticated for this
// request. ok is false on a route reached outside a gate.
func verifiedPeerAddr(r *http.Request) (hash.H256, bool) {
	addr, ok := r.Context().Value(peerAddrCtxKey{}).(hash.H256)
	return addr, ok
}

// peerGate wraps a mutating handler so only an authorized peer can reach it.
func (n *Node) peerGate(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		addr, err := n.authorizePeerRequest(r)
		if err != nil {
			http.Error(w, "peer authorization required", http.StatusForbidden)
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), peerAddrCtxKey{}, addr)))
	}
}

// peerGateMothers gates a mutating route on the caller being a designated
// MOTHER of the process the request names, not merely a node somewhere in the
// mesh. This is the tight answer for routes whose effect is per-process state:
// a node that is not part of the process's mother set has no business
// committing a shard of it or archiving its blobs, whatever else it has
// learned about this node.
//
// Two allowances, both narrow: this node itself (operator actions), and — when
// the process is not applied here yet, so there is no mother set to check
// against — a known mesh peer, the same posture the other mutating routes use.
func (n *Node) peerGateMothers(h http.HandlerFunc, processOf func(body []byte) string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		addr, body, err := n.verifyPeerRequest(r)
		if err != nil {
			http.Error(w, "signed peer request required", http.StatusForbidden)
			return
		}
		pid := processOf(body)
		if pid == "" {
			http.Error(w, "request names no process", http.StatusBadRequest)
			return
		}
		if n.peerIsMotherOf(pid, addr) {
			h(w, r)
			return
		}
		if _, known := n.Engine.GetProcess(pid); !known {
			// Nothing to authorize against yet (the process may trail the
			// caller). Fall back to mesh identity rather than refuse state we
			// cannot reason about.
			if n.authorizePeerIdentity(addr) == nil {
				h(w, r)
				return
			}
		}
		http.Error(w, "not a designated mother of this process", http.StatusForbidden)
	}
}

// peerIsMotherOf reports whether `addr` is in processID's mother set,
// resolving the same identity forms the executor gate does (pinned key form,
// nodeID, or a URL bound through knownAddrs).
func (n *Node) peerIsMotherOf(processID string, addr hash.H256) bool {
	if addr == n.Keys.Address() {
		return true // this node: operator action
	}
	mothers := n.AssignRoles(processID, 0).Mothers
	if p, ok := n.Engine.GetProcess(processID); ok && len(p.Mothers) > 0 {
		mothers = p.Mothers
	}
	// A mother entry is spelled either as the cryptographic identity —
	// hex(BLAKE3(pubkey)), which IS the signing address — or as a transport
	// URL, which is bound to a key only through knownAddrs.
	want := fmt.Sprintf("%x", addr)
	for _, m := range mothers {
		if m == want {
			return true
		}
		if n.isSelfMotherEntry(m) {
			continue
		}
		if a, err := n.motherAddrHash(m); err == nil && a == addr {
			return true
		}
	}
	return false
}

// peerGateWrites gates the WRITE half of a route that also serves reads (GET
// and HEAD pass through untouched, as content-addressed reads are public).
func (n *Node) peerGateWrites(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			h(w, r)
			return
		}
		n.peerGate(h)(w, r)
	}
}
