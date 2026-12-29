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
// policy: reads are served ONLY by the process's mothers, locally. A
// non-mother never proxies or forwards a read — it refuses immediately with
// 421 not_mother carrying the mother route (IDs + URLs) so the client retargets
// directly. The local name cache (populated by mother-notify) and the mesh
// process dictionary are used only to locate a process this node mothers.
func (a *API) serveName(w http.ResponseWriter, r *http.Request, name, rest string) {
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
				// record. Comparing only selfNodeID here caused self-redirect
				// loops when the forms differed.
				if a.isSelfID(m) {
					isMother = true
					break
				}
			}
			if !isMother {
				if route, bad := a.readMisdirectedRoute(cachedPID); bad {
					writeReadNotMother(w, route, fmt.Sprintf("process %q is served by its mothers, not this node", cachedPID))
					return
				}
				if a.rejectNonMotherReadMothers(w, cachedPID, cachedMothers) {
					return
				}
			}
			// We ARE a mother (or the cache carries no route at all) — serve
			// through the mother-gated process paths below.
			if p, ok := a.backend.GetProcess(cachedPID); ok && p.ModuleFormat == types.ModuleFormatAppProcess {
				a.serveAppProcess(w, r, cachedPID, rest)
				return
			}
			a.serveProcessPath(w, r, cachedPID, rest)
			return
		}
	}

	// Registry-dictionary lookup (P1.1/9.13): locate the process id and its
	// holder/mother set. A node this process does not mother refuses with 421;
	// it never proxies to a holder.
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
		if route, bad := a.readMisdirectedRoute(pid); bad {
			writeReadNotMother(w, route, fmt.Sprintf("process %q is served by its mothers, not this node", pid))
			return
		}
		if a.rejectNonMotherReadMothers(w, pid, holders) {
			return
		}
		http.Error(w, "no mother for "+name+" on this node", http.StatusServiceUnavailable)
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
			if route, bad := a.readMisdirectedRoute(processID); bad {
				writeReadNotMother(w, route, fmt.Sprintf("process %q is served by its mothers, not this node", processID))
				return
			}
			motherIDs := make([]string, 0, len(rec.Nodes))
			for _, n := range rec.Nodes {
				if n.ID != "" {
					motherIDs = append(motherIDs, n.ID)
				}
			}
			if p, ok := a.backend.GetProcess(processID); ok && len(p.Mothers) > 0 {
				motherIDs = p.Mothers
			}
			if a.rejectNonMotherReadMothers(w, processID, motherIDs) {
				return
			}
			http.Error(w, "no mother for "+name+" on this node", http.StatusServiceUnavailable)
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
	if a.rejectNonMotherRead(w, processID) {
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
		a.writeReadPipelineError(w, err)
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
	if a.rejectNonMotherRead(w, processID) {
		return
	}

	urlPath := strings.TrimPrefix(rest, "/")
	if urlPath == "" {
		urlPath = "/"
	}

	out, _, _, _, err := a.backend.ReadProcess(processID, "get-manifest", nil)
	if err != nil {
		if a.writeReadMisdirected(w, err) {
			return
		}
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
		if a.rejectNonMotherRead(w, processID) {
			return
		}
		rd, format, err := a.walkPipeline(processID, segs)
		if err != nil {
			a.writeReadPipelineError(w, err)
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
		if a.writeReadMisdirected(w, err) {
			return
		}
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
