package node

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/network"
	"github.com/harambeeprotocolke/core/types"
)

// ── P1.3 quorum failover ─────────────────────────────────────────────────────
//
// A primary changes ONLY through a quorum event. The electorate is the
// process's agreed mother set (non-holders never vote, ever); the threshold is
// len(holders)/2+1; and a majority must SIGN the successor + epoch. The
// evictor never reassigns a primary locally — it proposes (P0.3), and this is
// what consumes the proposal.
//
// Rules (pinned in the plan):
//   - quorum is over the TOTAL designated set, not the live subset: with 3
//     mothers and 1 reachable the process stalls (safety over liveness);
//   - every voter checks the old primary is genuinely unreachable from its
//     own vantage and signs at most one failover per cooldown window (this is
//     what makes two disjoint majorities impossible in a 3-set);
//   - the successor is deterministic: lexical-min of the members that answer
//     alive (excluding the old primary).

const failoverVoteCooldown = 30 * time.Second

// failoverRequest is the proposal + vote payload.
type failoverRequest struct {
	Process    string `json:"process"`
	OldPrimary string `json:"old_primary"`
	Successor  string `json:"successor"`
	Epoch      uint64 `json:"epoch"`
	Requester  string `json:"requester"`
}

// failoverVote is a holder's signed response.
type failoverVote struct {
	Approve   bool   `json:"approve"`
	Member    string `json:"member"`
	PubKey    []byte `json:"pub_key,omitempty"`
	Signature []byte `json:"signature,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// failoverDigest is the canonical byte string every voter signs.
func failoverDigest(req failoverRequest) []byte {
	raw := strings.Join([]string{
		req.Process, req.OldPrimary, req.Successor, strconv.FormatUint(req.Epoch, 10),
	}, "|")
	sum := hash.Sum256([]byte(raw))
	return sum[:]
}

// failoverThreshold is the majority of the agreed mother set (len/2+1).
func failoverThreshold(holders int) int { return holders/2 + 1 }

// holderContains reports whether an identity entry denotes one of the
// process's holders (exact, resolvable key form, or self-alias form).
func (n *Node) holderContains(p *types.Process, entry string) bool {
	for _, m := range p.Mothers {
		if m == entry {
			return true
		}
		if key, _ := n.canonicalMother(m); key != "" && key == entry {
			return true
		}
		if n.isSelfMotherEntry(m) && n.isSelfMotherEntry(entry) {
			return true
		}
	}
	return false
}

func (n *Node) adoptedPrimaryEpoch(pid string) uint64 {
	n.failoverMu.Lock()
	defer n.failoverMu.Unlock()
	return n.adoptedPrimaryEpochs[pid]
}

func (n *Node) rememberAdoptedPrimary(pid string, epoch uint64) {
	n.failoverMu.Lock()
	defer n.failoverMu.Unlock()
	if n.adoptedPrimaryEpochs == nil {
		n.adoptedPrimaryEpochs = map[string]uint64{}
	}
	if epoch > n.adoptedPrimaryEpochs[pid] {
		n.adoptedPrimaryEpochs[pid] = epoch
	}
}

func (n *Node) adoptedMembershipEpoch(pid string) uint64 {
	n.failoverMu.Lock()
	defer n.failoverMu.Unlock()
	return n.adoptedMembershipEpochs[pid]
}

func (n *Node) rememberAdoptedMembershipEpoch(pid string, epoch uint64) {
	n.failoverMu.Lock()
	defer n.failoverMu.Unlock()
	if n.adoptedMembershipEpochs == nil {
		n.adoptedMembershipEpochs = map[string]uint64{}
	}
	if epoch > n.adoptedMembershipEpochs[pid] {
		n.adoptedMembershipEpochs[pid] = epoch
	}
}

func (n *Node) failoverAllowed(pid string) bool {
	n.failoverMu.Lock()
	defer n.failoverMu.Unlock()
	if n.failoverVotedAt == nil {
		n.failoverVotedAt = map[string]time.Time{}
	}
	if t, ok := n.failoverVotedAt[pid]; ok && time.Since(t) < failoverVoteCooldown {
		return false
	}
	n.failoverVotedAt[pid] = time.Now()
	return true
}

// ReconcileFromRegistry adopts quorum-versioned primary changes seen in the
// registry (P1.2c pull-on-read), and, when the local copy is stale, adopts the
// advertised mother set too (P1.2c2). Rules:
//   - only entries with a strictly newer epoch than we last adopted for that
//     process (per-field guards, so a primary change and a mothers-only change
//     each advance their own counter without double-churn);
//   - only for processes this node holds;
//   - primary changes: only when the entry's own mother set contains the
//     advertised primary;
//   - mother-set changes: only when we already agree on the primary and the
//     registry's set is a strict superset of our current set (so a stale or
//     shrunk read-model entry is never trusted, and the engine's signed
//     membership stays authoritative for shrinks and foreign primaries).
//
// This is how a replica that missed a mother-notify heals within one heartbeat
// cycle: the primary's next re-advertisement carries the grown set and a newer
// epoch, and ReconcileFromRegistry (run on every pull) applies it. Without it
// the replica keeps serving the old set until the next mutation or a restart.
func (n *Node) ReconcileFromRegistry(nodes []network.NodeInfo) {
	adopted := 0
	for _, info := range nodes {
		if info.LastSeen > 0 && !info.Online {
			continue // swept offline: never trusted
		}
		for _, pr := range info.Processes {
			if pr.Primary == "" || pr.Epoch == 0 {
				continue
			}
			if pr.Epoch <= n.adoptedPrimaryEpoch(pr.ID) {
				continue
			}
			p, ok := n.Engine.GetProcess(pr.ID)
			if !ok {
				continue
			}
			if p.PrimaryMother == pr.Primary {
				n.rememberAdoptedPrimary(pr.ID, pr.Epoch)
				// P1.2c2: heal a stale mother set from the registry when we
				// already agree on the primary. Trust only a strict superset so
				// a stale/shrunk read-model entry is never applied — the engine's
				// signed set is authoritative for shrinks and foreign primaries.
				if pr.Epoch > n.adoptedMembershipEpoch(pr.ID) && len(pr.Mothers) > len(p.Mothers) {
					subset := true
					for _, m := range p.Mothers {
						found := false
						for _, am := range pr.Mothers {
							if am == m {
								found = true
								break
							}
						}
						if !found {
							subset = false
							break
						}
					}
					if subset {
						// P1.2c2 (target): adopt the registry's declared MotherTarget too
						// when it is at least as high as the local floor — a replica picks
						// up the primary's declared target within one heartbeat cycle
						// without ever shrinking a floor the engine already raised. A
						// registry target below the local floor is ignored (the engine's
						// signed floor is authoritative and the registry is a read-model
						// catch-up source, never a downsampler).
						target := uint8(0)
						if pr.MotherTarget > 0 && pr.MotherTarget >= p.MotherTarget {
							target = pr.MotherTarget
						}
						if err := n.Engine.UpdateProcessMothers(pr.ID, pr.Mothers, target); err != nil {
							log.Printf("node %s: registry reconcile set mothers for %s: %v", n.ID, pr.ID, err)
						} else {
							if p2, ok := n.Engine.GetProcess(pr.ID); ok {
								n.updateProcessMembership(p2)
							}
							n.rememberAdoptedMembershipEpoch(pr.ID, pr.Epoch)
							n.BumpProcessEpoch(pr.ID) // re-advertise the healed set
							// A node promoted to mother from the registry holds no
							// process state yet: pull the committed stream from its
							// primary (the same catch-up a mother-notify triggers).
							if n.Engine.AppliedSlot(pr.ID) == 0 {
								go n.pullProcessLogs(pr.ID)
							}
							adopted++
							log.Printf("node %s: registry reconcile adopted mothers %v (target %d) for %s @ epoch %d", n.ID, pr.Mothers, target, pr.ID, pr.Epoch)
						}
					}
				}
				continue
			}
			// The advertised primary must hold the process per the entry.
			contains := false
			for _, m := range pr.Mothers {
				if m == pr.Primary {
					contains = true
					break
				}
			}
			if !contains {
				log.Printf("node %s: registry reconcile for %s rejected: primary %s not in advertised mothers", n.ID, pr.ID, pr.Primary)
				continue
			}
			if err := n.Engine.SetPrimaryMother(pr.ID, pr.Primary); err != nil {
				log.Printf("node %s: registry reconcile set primary for %s: %v", n.ID, pr.ID, err)
				continue
			}
			n.rememberAdoptedPrimary(pr.ID, pr.Epoch)
			if p2, ok := n.Engine.GetProcess(pr.ID); ok {
				n.updateProcessMembership(p2)
			}
			n.BumpProcessEpoch(pr.ID) // re-advertise the adopted primary
			if n.Engine.AppliedSlot(pr.ID) == 0 {
				go n.pullProcessLogs(pr.ID)
			}
			adopted++
			log.Printf("node %s: registry reconcile adopted primary %s for %s @ epoch %d", n.ID, pr.Primary, pr.ID, pr.Epoch)
		}
	}
	if adopted > 0 {
		log.Printf("node %s: registry reconcile adopted %d change(s)", n.ID, adopted)
	}
}

// maybeFailoverPrimary consumes an evictor failover proposal. It acts only
// when a majority of the agreed mother set has signed; otherwise it logs and
// waits for the next sweep. `processID` is re-fetched so the caller's snapshot
// cannot race membership mutations.
func (n *Node) maybeFailoverPrimary(processID, oldPrimary string) {
	p, ok := n.Engine.GetProcess(processID)
	if !ok || p.PrimaryMother != oldPrimary {
		return
	}
	n.failoverMu.Lock()
	if t, ok := n.failoverAttemptAt[processID]; ok && time.Since(t) < failoverVoteCooldown {
		n.failoverMu.Unlock()
		return
	}
	if n.failoverAttemptAt == nil {
		n.failoverAttemptAt = map[string]time.Time{}
	}
	n.failoverAttemptAt[processID] = time.Now()
	n.failoverMu.Unlock()
	atomic.AddUint64(&n.failoverProposals, 1)

	successor := n.failoverSuccessor(p, oldPrimary)
	if successor == "" {
		log.Printf("node %s: failover %s: no live successor among %v — deferred", n.ID, processID, p.Mothers)
		return
	}

	req := failoverRequest{
		Process:    processID,
		OldPrimary: oldPrimary,
		Successor:  successor,
		Epoch:      uint64(time.Now().UnixMilli()),
		Requester:  n.motherKey(),
	}
	threshold := failoverThreshold(len(p.Mothers))
	approvals := 0

	// Self vote first (only if this node is a holder).
	selfMember := false
	for _, m := range p.Mothers {
		if n.isSelfMotherEntry(m) {
			selfMember = true
			break
		}
	}
	if selfMember {
		if v := n.handleFailoverVote(req); v.Approve {
			approvals++
		} else {
			log.Printf("node %s: failover %s: self vote rejected: %s", n.ID, processID, v.Reason)
			return
		}
	}

	// Fan out to the other holders.
	type result struct{ vote failoverVote }
	ch := make(chan failoverVote, len(p.Mothers))
	pending := 0
	for _, m := range p.Mothers {
		if n.isSelfMotherEntry(m) {
			continue
		}
		url := n.resolveMotherEntry(m)
		if url == "" {
			continue
		}
		pending++
		go func(u string) {
			v, err := failoverPost(n, u, req)
			if err != nil {
				ch <- failoverVote{Reason: err.Error()}
				return
			}
			ch <- v
		}(url)
	}
	deadline := time.After(8 * time.Second)
	for i := 0; i < pending; i++ {
		select {
		case v := <-ch:
			if n.verifyFailoverVote(p, req, v) {
				approvals++
			}
		case <-deadline:
			i = pending
		}
	}

	if approvals < threshold {
		log.Printf("node %s: failover %s PENDING: %d/%d signed (need majority %d) — deferred to next sweep",
			n.ID, processID, approvals, len(p.Mothers), threshold)
		return
	}
	// Quorum reached: apply the change locally and propagate it.
	if err := n.Engine.SetPrimaryMother(processID, successor); err != nil {
		log.Printf("node %s: failover %s apply: %v", n.ID, processID, err)
		return
	}
	n.rememberAdoptedPrimary(processID, req.Epoch)
	atomic.AddUint64(&n.failoverCompletions, 1)
	if p2, ok := n.Engine.GetProcess(processID); ok {
		n.updateProcessMembership(p2)
	}
	go n.NotifyAllMothers(processID) // carries primary + epoch (P1.2/P1.3)
	log.Printf("node %s: FAILOVER %s COMPLETE: primary %s -> %s (epoch %d, %d/%d signed)",
		n.ID, processID, oldPrimary, successor, req.Epoch, approvals, len(p.Mothers))
}

// verifyFailoverVote validates a signed approval against the electorate.
func (n *Node) verifyFailoverVote(p *types.Process, req failoverRequest, v failoverVote) bool {
	if !v.Approve || v.Member == "" || len(v.PubKey) == 0 || len(v.Signature) == 0 {
		log.Printf("node %s: failover %s: rejected vote: %s", n.ID, req.Process, v.Reason)
		return false
	}
	kp, err := keys.FromPublicKey(v.PubKey)
	if err != nil || fmt.Sprintf("%x", kp.Address()) != v.Member {
		log.Printf("node %s: failover %s: vote pubkey/member mismatch", n.ID, req.Process)
		return false
	}
	if !n.holderContains(p, v.Member) {
		log.Printf("node %s: failover %s: vote from non-holder %s", n.ID, req.Process, v.Member[:8])
		return false
	}
	if !kp.Verify(failoverDigest(req), v.Signature) {
		log.Printf("node %s: failover %s: bad vote signature from %s", n.ID, req.Process, v.Member[:8])
		return false
	}
	return true
}

// handleFailoverVote decides one proposal as a holder: approve + sign only if
// the old primary is genuinely unreachable from here, the successor is a
// holder, and this node has not voted recently. It NEVER mutates.
func (n *Node) handleFailoverVote(req failoverRequest) failoverVote {
	reject := func(reason string) failoverVote {
		return failoverVote{Approve: false, Reason: reason}
	}
	p, ok := n.Engine.GetProcess(req.Process)
	if !ok {
		return reject("unknown process")
	}
	if !n.holderContains(p, n.motherKey()) && !n.isSelfHolder(p) {
		return reject("not a holder")
	}
	if !n.holderContains(p, req.Requester) {
		return reject("requester not a holder")
	}
	if !n.holderContains(p, req.Successor) {
		return reject("successor not a holder")
	}
	if p.PrimaryMother != req.OldPrimary {
		return reject("primary already changed")
	}
	// The old primary must actually be unreachable from THIS node's vantage.
	if url := n.resolveMotherEntry(req.OldPrimary); url != "" && probeHealthyFresh(url) {
		return reject("old primary still reachable")
	}
	if !n.failoverAllowed(req.Process) {
		return reject("already voted recently")
	}
	sig, err := n.Keys.Sign(failoverDigest(req))
	if err != nil {
		return reject("sign: " + err.Error())
	}
	return failoverVote{
		Approve:   true,
		Member:    n.motherKey(),
		PubKey:    n.Keys.PublicKeyBytes(),
		Signature: sig,
	}
}

// isSelfHolder reports whether this node appears in the process's holder set.
func (n *Node) isSelfHolder(p *types.Process) bool {
	for _, m := range p.Mothers {
		if n.isSelfMotherEntry(m) {
			return true
		}
	}
	return false
}

// failoverSuccessor picks the deterministic successor: the lexical-min of the
// members (excluding the old primary) that answer a fresh probe, including
// self when this node is a member.
func (n *Node) failoverSuccessor(p *types.Process, oldPrimary string) string {
	alive := []string{}
	for _, m := range p.Mothers {
		if m == oldPrimary {
			continue
		}
		if n.isSelfMotherEntry(m) {
			alive = append(alive, m)
			continue
		}
		url := n.resolveMotherEntry(m)
		if url == "" {
			continue
		}
		if probeHealthyFresh(url) {
			alive = append(alive, m)
		}
	}
	if len(alive) == 0 {
		return ""
	}
	min := alive[0]
	for _, m := range alive[1:] {
		if m < min {
			min = m
		}
	}
	return min
}

// failoverPost is overridable in tests. It takes the proposing node because
// the request is SIGNED: /gossip/failover makes a holder attest a primary
// change, so it may not answer an anonymous caller.
var failoverPost = func(n *Node, url string, req failoverRequest) (failoverVote, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return failoverVote{}, err
	}
	hreq, err := http.NewRequest(http.MethodPost, strings.TrimRight(url, "/")+"/gossip/failover", bytes.NewReader(body))
	if err != nil {
		return failoverVote{}, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	n.SignPeerRequest(hreq, body)
	client := network.NewNetClient()
	client.Timeout = 6 * time.Second
	resp, err := client.Do(hreq)
	if err != nil {
		return failoverVote{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return failoverVote{}, fmt.Errorf("status %d", resp.StatusCode)
	}
	var v failoverVote
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return failoverVote{}, err
	}
	return v, nil
}

// handleFailoverHTTP is the /gossip/failover endpoint: authenticate, decode,
// decide, sign.
//
// The response is a holder's SIGNED attestation that a process's primary may
// change, and deciding it burns this node's per-process vote cooldown. Both
// used to be available to any caller: an unauthenticated POST could extract
// signatures over an attacker-chosen (process, old primary, successor, epoch)
// tuple and, by getting the cooldown to fire, silence this node as a voter for
// 30s at a time. The cooldown is the anti-double-vote rule that makes two
// disjoint majorities impossible in a 3-mother set, so burning it is a safety
// attack, not just noise.
//
// Gate: the request must carry a signed peer identity (method + path + body +
// timestamp, so the proposal cannot be altered or replayed), that identity
// must be a designated HOLDER of the named process — the electorate — and the
// body's `requester` must be that same identity rather than a borrowed name.
func (n *Node) handleFailoverHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	addr, _, err := n.verifyPeerRequest(r)
	if err != nil {
		http.Error(w, "signed peer request required", http.StatusForbidden)
		return
	}
	var req failoverRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Process == "" {
		http.Error(w, "request names no process", http.StatusBadRequest)
		return
	}
	if _, ok := n.Engine.GetProcess(req.Process); !ok {
		http.Error(w, "unknown process", http.StatusForbidden)
		return
	}
	if !n.peerIsMotherOf(req.Process, addr) {
		http.Error(w, "not a designated holder of this process", http.StatusForbidden)
		return
	}
	if !n.sameMotherIdentity(req.Requester, addr) {
		http.Error(w, "proposal requester is not the signing holder", http.StatusForbidden)
		return
	}
	v := n.handleFailoverVote(req)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// sameMotherIdentity reports whether a mother-set entry denotes addr. Mother
// entries are spelled as the signed key form, this node's own aliases, or a
// transport URL bound to a key through the resolver.
func (n *Node) sameMotherIdentity(entry string, addr hash.H256) bool {
	if entry == "" {
		return false
	}
	if entry == fmt.Sprintf("%x", addr) {
		return true
	}
	if a, err := n.motherAddrHash(entry); err == nil && a == addr {
		return true
	}
	return false
}
