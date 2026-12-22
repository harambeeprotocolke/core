package access

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/harambeeprotocolke/core/network"
	"github.com/harambeeprotocolke/core/types"
)

// hnsRegistryProcess is the conventional id of the name registry process
// (SDD §21 / #29): names live in its state, keyed `n:<name>`.
const hnsRegistryProcess = "hns"

// handleHNS is the Harambee Name System gateway (SDD §21.6, access path 1):
// `GET /hb/<domain>/<path>` resolves the name in the name registry and serves
// its current target.
func (a *API) handleHNS(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/hb/")
	name, restPath, _ := strings.Cut(rest, "/")
	if name == "" {
		http.Error(w, "missing name", http.StatusBadRequest)
		return
	}
	// Canonical URL: `/hb/<name>` redirects to `/hb/<name>/` so RELATIVE
	// asset URLs in the app's HTML (e.g. `assets/index.js`) resolve against
	// `/hb/<name>/` instead of `/hb/`. Without this, the no-slash form
	// serves the HTML but every asset request 404s (and stylesheets are
	// refused as text/plain) — a page that loads but renders blank.
	if restPath == "" && !strings.HasSuffix(r.URL.Path, "/") {
		http.Redirect(w, r, r.URL.Path+"/", http.StatusMovedPermanently)
		return
	}
	a.serveName(w, r, normalizeName(name), restPath)
}

// serveName resolves a name to its current alias and serves it. Read-serving
// policy (SDD §21.6): reads are ALWAYS served through phone read gateways
// while a healthy one is registered — node mothers are only the fallback
// when there are no phones (or no phone could serve). After the gateway
// attempt: checks the local name cache first (populated by mother-notify),
// then falls back to the HNS backend for non-mother nodes.
func (a *API) serveName(w http.ResponseWriter, r *http.Request, name, rest string) {
	// Phones-first: try a registered, heartbeat-fresh phone gateway before
	// any node-mother routing. serveThroughGateway writes NOTHING and
	// returns false when no healthy gateway could serve, so the node
	// paths below remain the fallback ("unless there are no phones —
	// then the nodes serve reads").
	if a.serveThroughGateway(w, r, name, rest) {
		return
	}
	if a.lookupName != nil {
		// Chain/registry state is AUTHORITATIVE: if the cached entry points at
		// a process the HNS record (or the registry dictionary) has already
		// superseded — e.g. a redeploy — the cache is stale and must not
		// serve the old app. Fall through to the fresh resolution below.
		if cachedPID, cachedMothers, _, cachedOK := a.lookupName(name); cachedOK && !a.nameCacheStale(name, cachedPID) {
			isMother := false
			for _, m := range cachedMothers {
				// Match ANY self-identity form: process.Mothers may hold the
				// wallet key OR the gossip nodeID depending on who wrote the
				// record (deployToNode writes the status nodeID; standalone
				// hubs write SHA256(pubkey)). Comparing only selfNodeID here
				// caused self-redirect loops when the forms differed.
				if a.isSelfID(m) {
					isMother = true
					break
				}
			}
			if !isMother {
				if len(cachedMothers) > 0 {
					target := a.resolveMotherURL(cachedMothers[0])
					if target != "" && !a.isSelfID(cachedMothers[0]) {
						http.Redirect(w, r, target+"/hb/"+name+"/"+rest, http.StatusFound)
						return
					}
				}
				// No OTHER resolvable mother — serve locally rather than
				// loop-redirect to ourselves (we synced the chain, so we
				// usually hold the process).
				if p, ok := a.backend.GetProcess(cachedPID); ok && p.ModuleFormat == types.ModuleFormatAppProcess {
					a.serveAppProcess(w, r, cachedPID, rest)
					return
				}
				a.serveProcessPath(w, r, cachedPID, rest)
				return
			}
			// We ARE a mother — serve directly.
			if p, ok := a.backend.GetProcess(cachedPID); ok && p.ModuleFormat == types.ModuleFormatAppProcess {
				a.serveAppProcess(w, r, cachedPID, rest)
				return
			}
			a.serveProcessPath(w, r, cachedPID, rest)
			return
		}
	}

	// Registry-dictionary fallback (P1.1/9.13): a node that is NOT a holder
	// learns the name from the mesh process dictionary and transparently
	// proxies to a holder. Mesh URLs are node-dialable, not browser-safe, so
	// a 302 would strand the client — this is what turns the non-holder 404
	// into a served page.
	//
	// The chain's HNS record is AUTHORITATIVE when present: resolve ITS
	// process, not just any dictionary entry that happens to carry the name.
	// A redeploy leaves the superseded process advertising the same
	// historical Name, so name-matching alone can nondeterministically serve
	// the old app.
	var holders []string
	var pid string
	resolved := false
	if rec, rok := a.nameRecord(name); rok && strings.HasPrefix(rec.Target, "process:") {
		pid = strings.TrimPrefix(rec.Target, "process:")
		if a.holderLookup != nil {
			holders, resolved = a.holderLookup(pid)
		}
	}
	if !resolved && a.lookupProcess != nil {
		holders, pid, resolved = a.lookupProcess(name)
	}
	if resolved {
		selfHolder := false
		for _, m := range holders {
			if a.isSelfID(m) {
				selfHolder = true
				break
			}
		}
		if selfHolder {
			if p, ok := a.backend.GetProcess(pid); ok && p.ModuleFormat == types.ModuleFormatAppProcess {
				a.serveAppProcess(w, r, pid, rest)
				return
			}
			a.serveProcessPath(w, r, pid, rest)
			return
		}
		for _, m := range holders {
			if a.isSelfID(m) {
				continue
			}
			u := a.resolveMotherURL(m)
			if u == "" {
				continue
			}
			a.transparentProxy(w, r, u+"/hb/"+name+"/"+rest)
			return
		}
		http.Error(w, "no dialable holder for "+name, http.StatusServiceUnavailable)
		return
	}

	// Slow path: HNS backend (non-mother nodes, uncached names).
	rec, ok := a.nameRecord(name)
	if !ok {
		// Constant app naming (SDD §20/§21.6): a name with no HNS record
		// but a DEPLOYED app of that name serves the app directly —
		// `/hb/explorer/`, `/hb/landing/` — so the gateway path is just
		// the app's name, no `.hb` alias needed. Registered names and the
		// name cache always win (above); this is the fallback for
		// otherwise-unknown names only.
		if _, isApp := a.appManifest(name); isApp {
			a.serveApp(w, r, name, rest)
			return
		}
		http.Error(w, "unknown name "+name, http.StatusNotFound)
		return
	}
	switch {
	case strings.HasPrefix(rec.Target, "app:"):
		appName := strings.TrimPrefix(rec.Target, "app:")
		if appName == "" {
			http.Error(w, "name "+name+" has an empty app target", http.StatusInternalServerError)
			return
		}
		a.serveApp(w, r, appName, rest)
	case strings.HasPrefix(rec.Target, "process:"):
		processID := strings.TrimPrefix(rec.Target, "process:")
		if processID == "" {
			http.Error(w, "name "+name+" has an empty process target", http.StatusInternalServerError)
			return
		}
		if !a.isMotherForProcess(rec, processID) {
			a.redirectToReachableHolder(w, r, rec, name, rest, processID)
			return
		}
		if !a.IsReachable() {
			a.serveThroughReachableHolder(w, r, processID, rest)
			return
		}
		if p, ok := a.backend.GetProcess(processID); ok && p.ModuleFormat == types.ModuleFormatAppProcess {
			a.serveAppProcess(w, r, processID, rest)
			return
		}
		a.serveProcessPath(w, r, processID, rest)
	case strings.HasPrefix(rec.Target, "asset:"):
		http.Error(w, "asset targets are served by the Read Mesh (not in the slice)", http.StatusNotImplemented)
	default:
		http.Error(w, "name "+name+" has no target set", http.StatusNotFound)
	}
}

// GatewayHandler returns the HNS gateway (SDD §21.6, access path 1).
func (a *API) GatewayHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				http.Error(w, fmt.Sprintf("gateway error: %v", rec), http.StatusInternalServerError)
			}
		}()
		if name, ok := a.nameFromGatewayHost(r.Host); ok {
			a.serveName(w, r, name, strings.TrimPrefix(r.URL.Path, "/"))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/hb/") {
			a.handleHNS(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/registry/") {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path != "/" {
			if target, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/"); target != "" {
				r.SetPathValue("target", target)
				a.handleURL(w, r)
				return
			}
		}
		a.handleGatewayLanding(w, r)
	})
}

// SetGatewayDomain configures the gateway's own domain (the DNS bridge of
// SDD §21.6).
func (a *API) SetGatewayDomain(domain string) { a.GatewayDomain = domain }

// nameFromGatewayHost resolves a request's Host header to a registered name.
func (a *API) nameFromGatewayHost(host string) (string, bool) {
	h, _, err := net.SplitHostPort(host)
	if err != nil {
		h = host
	}
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" {
		return "", false
	}
	if _, ok := a.nameRecord(h); ok {
		return h, true
	}
	if a.GatewayDomain != "" {
		d := strings.ToLower(strings.TrimPrefix(a.GatewayDomain, "."))
		if d != "" && strings.HasSuffix(h, "."+d) {
			name := strings.TrimSuffix(h, "."+d) + ".hb"
			if _, ok := a.nameRecord(name); ok {
				return name, true
			}
		}
	}
	return "", false
}

// handleGatewayLanding serves the gateway root.
func (a *API) handleGatewayLanding(w http.ResponseWriter, r *http.Request) {
	recs, _ := a.allNames()
	var b strings.Builder
	b.WriteString("<!doctype html><html><head><title>Harambee Gateway</title></head><body>")
	b.WriteString("<h1>Harambee Gateway</h1><p>Names registered on this gateway:</p><ul>")
	for _, rec := range recs {
		target := rec.Target
		if target == "" {
			target = "(no target set)"
		}
		fmt.Fprintf(&b, "<li><a href=\"/hb/%s/\">%s</a> → %s</li>", rec.Name, rec.Name, target)
	}
	b.WriteString("</ul><p>The bare host form (<code>http://" + "<name>" + "</code>) works once the name resolves to this gateway (e.g. an /etc/hosts entry).</p></body></html>")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

// allNames lists every registered name record.
func (a *API) allNames() ([]types.NameRecord, bool) {
	st, ok := a.backend.State(hnsRegistryProcess)
	if !ok {
		return nil, false
	}
	recs := []types.NameRecord{}
	for k, raw := range st {
		if !strings.HasPrefix(k, "n:") {
			continue
		}
		var rec types.NameRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			continue
		}
		recs = append(recs, rec)
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].Name < recs[j].Name })
	return recs, true
}

// serveProcessPath runs the URL pipeline against a process for a raw path.
func (a *API) serveProcessPath(w http.ResponseWriter, r *http.Request, processID, rest string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var segs []string
	if rest != "" {
		segs = strings.Split(rest, "/")
	}
	if len(segs) == 0 {
		segs = []string{"now"}
	}
	rd, format, err := a.walkPipeline(processID, segs)
	if err != nil {
		status := http.StatusBadRequest
		if isNotFound(err) {
			status = http.StatusNotFound
		}
		http.Error(w, err.Error(), status)
		return
	}
	a.renderURLRead(w, rd, format)
}

// serveAppProcess serves an app-as-process request.
func (a *API) serveAppProcess(w http.ResponseWriter, r *http.Request, processID, rest string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	urlPath := strings.TrimPrefix(rest, "/")
	if urlPath == "" {
		urlPath = "/"
	}

	out, _, _, _, err := a.backend.ReadProcess(processID, "get-manifest", nil)
	if err != nil {
		http.Error(w, "no manifest deployed", http.StatusNotFound)
		return
	}
	var m types.AppManifest
	if err := json.Unmarshal(out, &m); err != nil {
		http.Error(w, "invalid manifest", http.StatusInternalServerError)
		return
	}

	var bestRoute *types.AppRoute
	bestLen := -1
	for i := range m.Routes {
		route := &m.Routes[i]
		rp := strings.TrimPrefix(route.Path, "/")
		if rp == "" {
			if bestLen < 0 {
				bestRoute = route
			}
			continue
		}
		if urlPath == rp || strings.HasPrefix(urlPath, rp+"/") {
			if len(rp) > bestLen {
				bestRoute = route
				bestLen = len(rp)
			}
		}
	}
	if bestRoute == nil {
		http.Error(w, "no route for path", http.StatusNotFound)
		return
	}

	if processID, isProcess := strings.CutPrefix(bestRoute.Target, "process:"); isProcess {
		var segs []string
		remainder := strings.TrimPrefix(urlPath, strings.TrimPrefix(bestRoute.Path, "/"))
		remainder = strings.TrimPrefix(remainder, "/")
		if remainder != "" {
			segs = strings.Split(remainder, "/")
		}
		if len(segs) == 0 {
			segs = []string{"now"}
		}
		rd, format, err := a.walkPipeline(processID, segs)
		if err != nil {
			status := http.StatusBadRequest
			if isNotFound(err) {
				status = http.StatusNotFound
			}
			http.Error(w, err.Error(), status)
			return
		}
		a.renderURLRead(w, rd, format)
		return
	}

	assetPath, ok := strings.CutPrefix(bestRoute.Target, "asset:")
	if !ok {
		http.Error(w, "bad route target "+bestRoute.Target, http.StatusInternalServerError)
		return
	}

	refOut, _, _, _, err := a.backend.ReadProcess(processID, "get-asset-ref", []string{assetPath})
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}

	s := string(refOut)
	hexEnd := strings.IndexByte(s, ' ')
	if hexEnd < 0 || hexEnd != 64 {
		http.Error(w, "invalid asset reference", http.StatusInternalServerError)
		return
	}
	hexStr := s[:hexEnd]
	ct := s[hexEnd+1:]
	if ct == "" {
		ct = "application/octet-stream"
	}

	var assetHash [32]byte
	decoded, err := hex.DecodeString(hexStr)
	if err != nil || len(decoded) != 32 {
		http.Error(w, "invalid asset hash", http.StatusInternalServerError)
		return
	}
	copy(assetHash[:], decoded)

	bytes, err := a.backend.FetchAsset(assetHash)
	if err != nil {
		p, ok := a.backend.GetProcess(processID)
		if !ok {
			http.Error(w, "process not found", http.StatusNotFound)
			return
		}
		bytes, err = a.pullAssetFromPeer(p, hexStr)
		if err != nil {
			http.Error(w, "asset not held: "+err.Error(), http.StatusNotFound)
			return
		}
	}

	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(bytes)
}

// pullAssetFromPeer fetches a Data Layer blob from a peer mother node.
func (a *API) pullAssetFromPeer(p *types.Process, hexHash string) ([]byte, error) {
	if len(p.Mothers) == 0 {
		return nil, fmt.Errorf("no mothers to pull from")
	}
	hc := network.NewNetClient()
	hc.Timeout = 10 * time.Second
	for _, motherNodeID := range p.Mothers {
		motherURL := a.resolveMotherURL(motherNodeID)
		if motherURL == "" {
			continue
		}
		url := motherURL + "/api/v1/asset?hash=" + hexHash
		resp, err := hc.Get(url)
		if err != nil {
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			continue
		}
		bytes, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			continue
		}
		return bytes, nil
	}
	return nil, fmt.Errorf("no peer held asset %s", hexHash)
}

// resolveMotherURL resolves a 32-byte mother node ID to its URL.
func (a *API) resolveMotherURL(motherID string) string {
	if strings.HasPrefix(motherID, "https://") || strings.HasPrefix(motherID, "http://") {
		return motherID
	}
	if a.resolveNodeURL != nil {
		url := a.resolveNodeURL(motherID)
		if url == "" {
			return ""
		}
		if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
			url = "https://" + url
		}
		return url
	}
	return ""
}

// isMotherForProcess checks if this node is a mother for the given process.
func (a *API) isMotherForProcess(rec *types.NameRecord, processID string) bool {
	if a.selfNodeID == "" {
		return true
	}

	if p, ok := a.backend.GetProcess(processID); ok {
		for _, m := range p.Mothers {
			if a.isSelfID(m) {
				return true
			}
		}
	}

	if len(rec.Nodes) == 0 {
		return true
	}
	for _, n := range rec.Nodes {
		if a.isSelfID(n.ID) {
			return true
		}
	}
	return false
}

// resolveReachableMotherURL resolves a mother node ID to its best EXTERNALLY
// reachable URL, skipping non-public mothers.
func (a *API) resolveReachableMotherURL(motherID string) string {
	if u := a.resolveReachableURL(motherID); u != "" {
		return u
	}
	return a.resolveMotherURL(motherID)
}

// redirectToReachableHolder redirects the browser to a mother that can serve
// this request AND is externally reachable.
func (a *API) redirectToReachableHolder(w http.ResponseWriter, r *http.Request, rec *types.NameRecord, name, rest, processID string) {
	var motherIDs []string
	if p, ok := a.backend.GetProcess(processID); ok {
		motherIDs = p.Mothers
	}
	if len(motherIDs) == 0 {
		if len(rec.Nodes) > 0 {
			for _, n := range rec.Nodes {
				if n.ID != "" {
					motherIDs = append(motherIDs, n.ID)
				}
			}
		}
	}
	for _, id := range motherIDs {
		// NEVER redirect to ourselves — that just loops back to this same
		// handler (the 302-loop bug). We only reach here when we are NOT a
		// serving mother, so skip every self-identity form.
		if a.isSelfID(id) {
			continue
		}
		u := a.resolveReachableURL(id)
		if u != "" {
			target := redirectURL(u, name, rest)
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
	}
	// No externally-resolvable mother found. Last resort: SERVE directly.
	// This node synced the chain, so it likely holds the process state —
	// serving is always better than redirecting (redirecting to our own
	// reachable base loops back to this same handler: the 302-loop bug).
	if p, ok := a.backend.GetProcess(processID); ok && p.ModuleFormat == types.ModuleFormatAppProcess {
		a.serveAppProcess(w, r, processID, rest)
		return
	}
	a.serveProcessPath(w, r, processID, rest)
}

// serveThroughReachableHolder serves an app/process that this node holds but
// is not externally reachable for, by proxying through a reachable holder.
func (a *API) serveThroughReachableHolder(w http.ResponseWriter, r *http.Request, processID, rest string) {
	if p, ok := a.backend.GetProcess(processID); ok && len(p.Mothers) > 0 {
		for _, id := range p.Mothers {
			if id == a.selfNodeID {
				continue
			}
			u := a.resolveReachableURL(id)
			if u == "" {
				continue
			}
			upstream := u + "/hb/" + nameFromRequest(r) + "/" + rest
			a.transparentProxy(w, r, upstream)
			return
		}
	}
	if a.IsReachable() {
		if p, ok := a.backend.GetProcess(processID); ok && p.ModuleFormat == types.ModuleFormatAppProcess {
			a.serveAppProcess(w, r, processID, rest)
			return
		}
		a.serveProcessPath(w, r, processID, rest)
		return
	}
	// No reachable holder — try a registered gateway as fallback.
	if gwURL := a.resolveGatewayURL(nameFromRequest(r)); gwURL != "" {
		upstream := gwURL + "/hb/" + nameFromRequest(r) + "/" + rest
		a.transparentProxy(w, r, upstream)
		return
	}
	// Last resort: serve locally. This node holds the process state (it
	// synced the chain), and serving is always better than a 503 — the
	// request already proved no other reachable holder exists.
	if p, ok := a.backend.GetProcess(processID); ok && p.ModuleFormat == types.ModuleFormatAppProcess {
		a.serveAppProcess(w, r, processID, rest)
		return
	}
	a.serveProcessPath(w, r, processID, rest)
}

// redirectURL builds the redirect target for a name on a reachable base URL.
func redirectURL(base, name, rest string) string {
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	path := "/hb/" + name
	if rest != "" {
		path += "/" + rest
	}
	return base + strings.TrimPrefix(path, "/")
}

// nameFromRequest returns the name segment from a /hb/<name>/... request.
func nameFromRequest(r *http.Request) string {
	rest := strings.TrimPrefix(r.URL.Path, "/hb/")
	name, _, _ := strings.Cut(rest, "/")
	return name
}

// transparentProxy proxies the request to upstream and copies the response
// back to the client.
func (a *API) transparentProxy(w http.ResponseWriter, r *http.Request, upstream string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Mesh TLS is self-signed by design (ephemeral certs): the proxy must dial
	// with the mesh client (insecure-skip-verify), not a verifying default.
	client := network.NewNetClient()
	client.Timeout = 10 * time.Second
	resp, err := client.Get(upstream)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("X-Forwarded-Host", r.Host)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// redirectToMother sends a 302 redirect to a mother node that can serve this
// request.
func (a *API) redirectToMother(w http.ResponseWriter, r *http.Request, rec *types.NameRecord, name, rest string) {
	for _, n := range rec.Nodes {
		if n.ID == "" {
			continue
		}
		target := a.resolveReachableMotherURL(n.ID)
		if target == "" {
			continue
		}
		targetURL := target + "/hb/" + name + "/" + rest
		http.Redirect(w, r, targetURL, http.StatusFound)
		return
	}
	http.Error(w, "no reachable mothers available for "+name, http.StatusServiceUnavailable)
}

// nameCacheStale reports whether the local mother-notify name cache points at
// a process that the chain (HNS record) or the registry dictionary has
// superseded — the redeploy case: the old process still exists, but the name
// now targets a new one. Chain state is authoritative.
func (a *API) nameCacheStale(name, cachedPID string) bool {
	if rec, ok := a.nameRecord(name); ok && rec.Target != "" && rec.Target != "process:"+cachedPID {
		return true
	}
	if a.lookupProcess != nil {
		if _, pid, ok := a.lookupProcess(name); ok && pid != cachedPID {
			return true
		}
	}
	return false
}

// normalizeName canonicalizes a name to lowercase.
func normalizeName(name string) string { return strings.ToLower(name) }

// nameRecord reads a name's record from the name registry process's state.
func (a *API) nameRecord(name string) (*types.NameRecord, bool) {
	st, ok := a.backend.State(hnsRegistryProcess)
	if !ok {
		return nil, false
	}
	raw, ok := st["n:"+name]
	if !ok {
		return nil, false
	}
	var rec types.NameRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, false
	}
	return &rec, true
}

// ── Phone read-gateway routing (SDD §21.6: phones serve reads) ───────────

const (
	// gatewayHeartbeatTTL is how long after a gateway's last heartbeat the
	// mesh still considers it healthy. Phone gateways heartbeat every 30s
	// (mobile.gatewayLoop), so this tolerates 3 missed beats — battery
	// saver, brief radio gaps — before reads fall back to node mothers
	// ("unless there are no phones — then the nodes serve").
	gatewayHeartbeatTTL = 90 * time.Second
	// gatewayHopHeader marks a request that is ALREADY being served through
	// a phone gateway. A node that receives it must NOT proxy again — it
	// serves from its own state / mothers. This breaks proxy loops when a
	// full node is itself registered as a gateway (A→B→A would otherwise
	// never terminate).
	gatewayHopHeader = "X-Harambee-Gateway-Hop"
	// servedByGatewayHeader marks responses that WERE served through a
	// phone read gateway (observability: makes the phones-first policy
	// verifiable from the client side).
	servedByGatewayHeader = "X-Harambee-Read-Source"
)

// activeGatewayURLs returns candidate phone gateway URLs for read serving,
// freshest heartbeat first. The gateway process (`gw:` records — written by
// /api/v1/gateway/register, heartbeat every 30s from phones) is the source
// of truth; the hns process's legacy `g:` records (register_gateway action)
// are appended as a secondary source so old registrations still route.
// Unifying these two registries matters: before this, phones registered via
// the gateway API were invisible to routing, which only read hns `g:` keys.
func (a *API) activeGatewayURLs() []string {
	now := time.Now().Unix()
	type candidate struct {
		url  string
		beat int64
	}
	var cands []candidate
	seen := map[string]bool{}
	add := func(url string, beat int64) {
		url = strings.TrimSpace(url)
		if url == "" {
			return
		}
		if !strings.Contains(url, "://") {
			url = "https://" + url
		}
		url = strings.TrimRight(url, "/")
		key := strings.ToLower(url)
		if seen[key] {
			return
		}
		seen[key] = true
		cands = append(cands, candidate{url: url, beat: beat})
	}

	// Primary: the gateway process registry (heartbeated, Active-flagged).
	if st, ok := a.backend.State("gateway"); ok {
		for k, raw := range st {
			if !strings.HasPrefix(k, "gw:") || k == "gw:pool" ||
				strings.Contains(k, ":usage:") || strings.Contains(k, ":rewards:") {
				continue
			}
			var rec GatewayRecord
			if err := json.Unmarshal(raw, &rec); err != nil {
				continue
			}
			// Healthy = registered active AND heartbeat fresh. A gateway
			// that stopped heartbeating is, for routing purposes, gone:
			// its reads fall back to node mothers.
			if !rec.Active || rec.LastHeartbeat <= 0 ||
				now-rec.LastHeartbeat > int64(gatewayHeartbeatTTL/time.Second) {
				continue
			}
			add(rec.URL, rec.LastHeartbeat)
		}
	}

	// Secondary: legacy hns `g:` records (URL-only, rental expiry). No
	// heartbeat info — they rank below any heartbeated phone.
	if st, ok := a.backend.State(hnsRegistryProcess); ok {
		for k, raw := range st {
			if !strings.HasPrefix(k, "g:") {
				continue
			}
			var rec types.NameRecord
			if err := json.Unmarshal(raw, &rec); err != nil {
				continue
			}
			if rec.ExpiresAt <= now {
				continue
			}
			add(rec.Name, 0)
		}
	}

	sort.SliceStable(cands, func(i, j int) bool { return cands[i].beat > cands[j].beat })
	urls := make([]string, len(cands))
	for i, c := range cands {
		urls[i] = c.url
	}
	return urls
}

// serveThroughGateway serves a read through a registered phone gateway and
// reports whether it did. It writes NOTHING to the client when it returns
// false, so callers fall through to node-mother serving. Phones-first is
// the read policy; this is its single entry point (every /hb/<name> read
// funnels through serveName).
func (a *API) serveThroughGateway(w http.ResponseWriter, r *http.Request, name, rest string) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	// Loop guard: this request is ALREADY being served through a gateway —
	// we were chosen as the phone; serve via node paths, never re-proxy.
	if r.Header.Get(gatewayHopHeader) != "" {
		return false
	}
	for _, gw := range a.activeGatewayURLs() {
		if a.proxyViaGateway(w, r, gw, name, rest) {
			return true
		}
	}
	return false
}

// proxyViaGateway proxies one read to a phone gateway. Returns true only if
// the gateway actually served the read (2xx/3xx) and the response was
// written. Transport errors and 4xx/5xx leave the client untouched so the
// next candidate — or the node fallback — can serve.
func (a *API) proxyViaGateway(w http.ResponseWriter, r *http.Request, gwBase, name, rest string) bool {
	// Mesh dial through the centralized client: dev skips (self-signed),
	// production verifies.
	client := network.NewNetClient()
	client.Timeout = 5 * time.Second
	upstream := gwBase + "/hb/" + name + "/"
	if rest != "" {
		upstream += strings.TrimPrefix(rest, "/")
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, upstream, nil)
	if err != nil {
		return false
	}
	// Mark the hop so a full node acting as a gateway never re-proxies.
	req.Header.Set(gatewayHopHeader, "1")
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		// The phone could not serve this read (unknown name, upstream
		// failure) — treat as "gateway unavailable" and fall through.
		return false
	}
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set(servedByGatewayHeader, "gateway")
	w.Header().Set("X-Harambee-Gateway", gwBase)
	w.Header().Set("X-Forwarded-Host", r.Host)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
	return true
}

// resolveGatewayURL returns the first registered phone gateway that responds
// to a HEAD probe on /hb/<name>/, candidates ordered freshest heartbeat
// first (gateway process registry, then legacy hns `g:` records). Used as
// the proxy fallback when this node holds a name but no node mother is
// reachable (serveThroughReachableHolder).
func (a *API) resolveGatewayURL(name string) string {
	for _, gw := range a.activeGatewayURLs() {
		client := network.NewNetClient()
		client.Timeout = 3 * time.Second
		resp, err := client.Head(gw + "/hb/" + name + "/")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode < 500 {
				return gw
			}
		}
	}
	return ""
}
