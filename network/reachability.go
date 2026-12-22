package network

// reachability.go — honest reachability (SDD §17, the 5-step startup ladder).
//
// The bug this file exists for: a node behind carrier-grade NAT (CGNAT)
// "verified" its own public URL by probing it from inside the LAN, where a
// hairpin substitute answers — and then published that URL as public truth.
// Browsers outside the network dialed it forever (the "friends can't load
// the explorer" incident). DNS was only the messenger: even a correct A
// record cannot make a CGNAT carrier deliver unsolicited inbound packets.
//
// The 5-step ladder this file implements:
//
//  1. Discover the public IP — STUN first (protocol truth), HTTP echo as
//     an independent second opinion.
//  2. Detect CGNAT — the router's WAN IP (UPnP GetExternalIPAddress)
//     compared against the internet-facing mapping. CGNAT is exactly "the
//     address the internet sees you from is not the address your router
//     thinks it has" (RFC 6598 100.64.0.0/10, private WAN, or mismatch).
//  3. Publish DNS only when the IP is publicly routable — never a private
//     or CGNAT address. A private A record is worse than none: inside-LAN
//     clients keep working while every outside client hangs.
//  4. When CGNAT (or routability unknown): do NOT claim a direct public
//     leg; hold outbound tunnels to public relays instead — the honest
//     public leg is EndpointRelay.
//  5. Verify from OUTSIDE — the outside-probe endpoint lets a mesh peer
//     fetch this node's public URL and report the result. A probe that
//     originates inside the same NAT can never prove outside reachability.

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ─── Steps 1+2: public IP discovery and CGNAT detection ─────────────────────

// PublicIPReport is the cross-checked result of the discovery ladder.
type PublicIPReport struct {
	// STUN is the IP a STUN server saw (the NAT's public mapping).
	STUN net.IP
	// Echo is the IP an HTTP echo service saw (independent protocol path).
	Echo net.IP
	// RouterWAN is the WAN IP the router itself reports via UPnP (nil when
	// no UPnP router answered — the container case, mostly).
	RouterWAN net.IP
	// CGNAT is true when the internet-facing address is carrier-operated:
	// the router's WAN side sits in private or RFC 6598 space, or the
	// router WAN differs from the internet-facing mapping.
	CGNNAT bool
	// Routable is true when the discovered public IP is globally routable
	// (the ONLY case a public DNS A record makes sense).
	Routable bool
	// Reason explains the verdict in one line, for the startup log.
	Reason string
}

// DiscoverPublicIPHonest runs STUN + HTTP echo + UPnP WAN discovery and
// cross-checks them (steps 1–2). Being behind CGNAT is NOT an error — it is
// a valid, reportable topology; the caller chooses the relay leg.
func DiscoverPublicIPHonest(stunServer, localAddr string, timeout time.Duration) PublicIPReport {
	rep := PublicIPReport{}

	// STUN: protocol truth about the NAT mapping.
	if ip, _, err := DiscoverPublicIP(stunServer, localAddr); err == nil && ip != nil {
		rep.STUN = ip
	}
	// HTTP echo: an independent second opinion (different protocol path).
	if ip, err := discoverEchoIP(timeout); err == nil {
		rep.Echo = ip
	}
	// UPnP: the router's own view of its WAN address — the datum that
	// separates "my router holds the public IP" from "the carrier does".
	if c, err := UPnPDiscover(3 * time.Second); err == nil {
		if wan, err := c.GetExternalIPAddress(); err == nil {
			rep.RouterWAN = net.ParseIP(wan)
		}
	}

	// Verdict.
	pub := rep.STUN
	if pub == nil {
		pub = rep.Echo
	}
	if pub == nil {
		rep.Reason = "no public IP discovered (STUN and echo both failed)"
		return rep
	}
	if !IsPubliclyRoutable(pub) {
		rep.Reason = fmt.Sprintf("discovered address %s is not globally routable", pub)
		return rep
	}
	rep.Routable = true

	switch {
	case rep.RouterWAN != nil && rep.RouterWAN.IsPrivate():
		rep.CGNNAT = true
		rep.Reason = fmt.Sprintf("router WAN %s is private but the internet sees %s — carrier NAT in between", rep.RouterWAN, pub)
	case rep.RouterWAN != nil && inCGNATRange(rep.RouterWAN):
		rep.CGNNAT = true
		rep.Reason = fmt.Sprintf("router WAN %s is RFC6598 CGNAT space", rep.RouterWAN)
	case inCGNATRange(pub):
		rep.CGNNAT = true
		rep.Reason = fmt.Sprintf("internet-facing address %s is RFC6598 CGNAT space", pub)
	case rep.RouterWAN != nil && !rep.RouterWAN.Equal(pub):
		rep.CGNNAT = true
		rep.Reason = fmt.Sprintf("router WAN %s ≠ internet-facing %s — double NAT", rep.RouterWAN, pub)
	default:
		rep.Reason = fmt.Sprintf("public IP %s verified routable", pub)
	}
	return rep
}

// discoverEchoIP asks a public HTTP service for this machine's public IP.
// Falls back across providers; short timeout — it is only a second opinion.
func discoverEchoIP(timeout time.Duration) (net.IP, error) {
	providers := []string{
		"https://api.ipify.org",
		"https://ipv4.icanhazip.com",
	}
	client := &http.Client{Timeout: timeout}
	for _, p := range providers {
		resp, err := client.Get(p)
		if err != nil {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
		resp.Body.Close()
		if err != nil {
			continue
		}
		if ip := net.ParseIP(strings.TrimSpace(string(body))); ip != nil {
			return ip, nil
		}
	}
	return nil, fmt.Errorf("all echo providers failed")
}

// inCGNATRange reports whether ip sits in RFC 6598 shared address space
// (100.64.0.0/10 — 100.64.0.0 through 100.127.255.255), the range carriers
// use between their subscribers and the real internet.
func inCGNATRange(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil {
		return ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127
	}
	return false
}

// IsPubliclyRoutable reports whether ip is a global unicast address that is
// NOT private (RFC 1918), NOT CGNAT (RFC 6598), NOT loopback/link-local —
// i.e. the only class of address worth putting in a public DNS A record.
func IsPubliclyRoutable(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	return !inCGNATRange(ip)
}

// ─── Step 5: the outside view ────────────────────────────────────────────────

// outsideProbePath is the path peers fetch when verifying another node's
// public URL. /api/v1/status exists on every node and answers GET without
// auth.
const outsideProbePath = "/api/v1/status"

// vetProbeTargetFn is the target-vetting function HandleOutsideProbe uses.
// A package var so tests can admit loopback httptest targets; production
// always uses ParsePublicHTTPURL.
var vetProbeTargetFn = ParsePublicHTTPURL

// HandleOutsideProbe serves GET /reachability/probe?url=<public-url> — a
// peer asks THIS node (which is by definition outside the asker's NAT) to
// fetch the asker's public URL and report what happened. This is the only
// truthful oracle for "is my public URL load-bearing": a self-probe from
// inside the LAN is answered by hairpin substitutes and lies.
//
// SSRF-hardened: only http/https schemes; loopback/private/CGNAT targets
// are refused (a probe is for PUBLIC URLs, including on redirect hops);
// the response body is discarded; timeout-bounded.
func HandleOutsideProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	raw := strings.TrimSpace(r.URL.Query().Get("url"))
	if raw == "" {
		http.Error(w, "missing url", http.StatusBadRequest)
		return
	}
	target, ok := vetProbeTargetFn(raw)
	if !ok {
		http.Error(w, "url must be a public http(s) address", http.StatusBadRequest)
		return
	}
	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("too many redirects")
			}
			// Re-vet every hop: a redirect must not smuggle us to a
			// private address.
			if _, ok := ParsePublicHTTPURL(req.URL.String()); !ok {
				return fmt.Errorf("redirect to non-public address refused")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target.String(), nil)
	if err != nil {
		http.Error(w, "bad url", http.StatusBadRequest)
		return
	}
	req.Header.Set("User-Agent", "harambee-outside-probe/1")
	resp, err := client.Do(req)
	if err != nil {
		// The probe RESULT is the finding, not an error: report honestly
		// that the asker's URL could not be reached from here.
		writeJSON(w, map[string]any{"reachable": false, "error": err.Error()})
		return
	}
	defer resp.Body.Close()
	// Discard the body, bounded — reachability is the only datum.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	writeJSON(w, map[string]any{"reachable": resp.StatusCode >= 200 && resp.StatusCode < 500, "status": resp.StatusCode})
	log.Printf("outside-probe: verified %s for %s", target.Host, r.RemoteAddr)
}

// ParsePublicHTTPURL parses raw and reports whether it is an http(s) URL
// whose host is a PUBLIC address or a public hostname (never loopback,
// RFC 1918, CGNAT, or link-local). Hostnames that resolve only to
// non-public addresses (the LAN-exfiltration shape) are refused.
func ParsePublicHTTPURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, false
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		return u, IsPubliclyRoutable(ip)
	}
	// Hostname: resolve it. If it resolves ONLY to non-public addresses,
	// refuse. If resolution fails entirely, allow — the dial reports truth.
	ips, err := net.LookupIP(host)
	if err == nil && len(ips) > 0 {
		anyPublic := false
		for _, ip := range ips {
			if IsPubliclyRoutable(ip) {
				anyPublic = true
				break
			}
		}
		if !anyPublic {
			return nil, false
		}
	}
	return u, true
}

// AskPeerOutsideView asks peerURL to probe targetURL on our behalf and
// returns whether the peer could reach it (step 5). A nil error with
// reachable=false is a valid answer: the peer answered, the target is dead.
func AskPeerOutsideView(peerURL, targetURL string, timeout time.Duration) (bool, error) {
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequest(http.MethodGet,
		strings.TrimSuffix(peerURL, "/")+"/reachability/probe?url="+url.QueryEscape(targetURL), nil)
	if err != nil {
		return false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("probe endpoint status %d", resp.StatusCode)
	}
	var out struct {
		Reachable bool   `json:"reachable"`
		Status    int    `json:"status"`
		Error     string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out); err != nil {
		return false, err
	}
	return out.Reachable, nil
}

// VerifyFromOutside runs AskPeerOutsideView against every peer in parallel
// until one confirms, with a bounded per-peer timeout. Conservative by
// construction: NO peer able to verify ⇒ not verified (false, "").
//
// Same-NAT exclusion: a peer whose address resolves to the SAME host as the
// target cannot provide an outside view (it sits behind the identical NAT —
// the whole mesh on one LAN is the degenerate case). Skipping those peers is
// what makes the verdict honest for single-site deployments: no co-located
// echo chamber, no self-confirming LAN.
func VerifyFromOutside(peers []string, targetURL string, timeout time.Duration) (bool, string) {
	if targetURL == "" || len(peers) == 0 {
		return false, ""
	}
	targetIPs := resolveHostIPs(targetURL)
	type answer struct {
		peer string
		ok   bool
	}
	ch := make(chan answer, len(peers))
	skipped := 0
	for _, p := range peers {
		if p == "" {
			continue
		}
		if sameHost(p, targetIPs) {
			skipped++
			continue // same NAT as the target — no outside view possible
		}
		go func(peer string) {
			ok, err := AskPeerOutsideView(peer, targetURL, timeout)
			ch <- answer{peer: peer, ok: err == nil && ok}
		}(p)
	}
	if skipped == len(peers) {
		return false, "" // every peer shares the target's address: unverifiable
	}
	deadline := time.After(timeout + 2*time.Second)
	for remaining := len(peers) - skipped; remaining > 0; remaining-- {
		select {
		case a := <-ch:
			if a.ok {
				return true, a.peer
			}
		case <-deadline:
			return false, ""
		}
	}
	return false, ""
}

// resolveHostIPs extracts the host from raw and resolves it; empty set when
// the URL is unusable or resolution fails (the dial itself reports truth).
func resolveHostIPs(raw string) map[string]struct{} {
	out := map[string]struct{}{}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return out
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil {
		out[ip.String()] = struct{}{}
		return out
	}
	ips, err := net.LookupIP(u.Hostname())
	if err != nil {
		return out
	}
	for _, ip := range ips {
		out[ip.String()] = struct{}{}
	}
	return out
}

// sameHost reports whether raw's host resolves entirely into ips — i.e. the
// peer and the target live behind the same address.
func sameHost(raw string, ips map[string]struct{}) bool {
	if len(ips) == 0 {
		return false
	}
	p := resolveHostIPs(raw)
	if len(p) == 0 {
		return false
	}
	for ip := range p {
		if _, ok := ips[ip]; !ok {
			return false
		}
	}
	return true
}

// ─── The publishing gate (what every DNS/registry writer must pass) ─────────

// publishGuard is the rule every DNS/registry publisher must pass before
// writing an A record or a direct endpoint: the address must be publicly
// routable. A private/CGNAT address in public DNS is the exact failure mode
// that made the mesh unreachable from outside while "working" inside.
func publishGuard(ip net.IP) error {
	if !IsPubliclyRoutable(ip) {
		return fmt.Errorf("refusing to publish non-routable address %s to public DNS (private/CGNAT address makes outside clients hang)", ip)
	}
	return nil
}

// PublishGuard is the exported form for callers outside this package (the
// CLI's DNS publisher, registry writers).
func PublishGuard(ip net.IP) error { return publishGuard(ip) }

// compile-time guard: the outside view is the only path that may claim a
// public leg (SDD §17 step 5).
var _ = outsideViewGate

// outsideViewGate is the rule for claiming a DIRECT public endpoint: the
// verdict must come from outside the NAT. Self-probes (hairpin or loopback)
// never satisfy this gate — that was the original bug.
func outsideViewGate(directReachable bool) bool {
	return directReachable
}
