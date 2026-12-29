package access

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/harambeeprotocolke/core/types"
)

// appRegistryProcess is the LEGACY serverless app registry process id (SDD
// §20): old meshes keep deployed manifests in its state, keyed `a:<name>`.
//
// Apps no longer live there. A deployment puts the manifest in the app's OWN
// process (`AppProcess.manifest`) and points the hns name at it with a
// `process:<id>` target, so the name registry — already core — is the only
// replicated record an app needs. This constant survives as a read-compat
// path for chains founded before the fold; nothing new is ever written to it.
const appRegistryProcess = "apps"

// Serverless applications (SDD §20 / #28): processes are the backend
// functions, Data-Layer assets are the static content, and this router is
// the HTTP edge. A request to `/apps/<name>/<path>` resolves the app's
// current manifest (a chain fact) and routes by longest path prefix:
//
//	asset:<path>   → serve the content-addressed bytes (I-APP-1)
//	process:<id>   → the URL pipeline against that process: GET = read,
//	                 POST = signed write (I-APP-2)
//
// A redeploy is one committed manifest that atomically flips the app's
// pointer, so the edge serves the new version at the same URL (I-APP-3,
// §20.5); in production the Read Mesh maps the app's hostname (myshop.hb,
// §21) onto this router, and `/apps/<name>` is the dev convention.
func (a *API) handleApp(w http.ResponseWriter, r *http.Request) {
	// Canonical URL (same as the HNS gateway): `/apps/<app>` redirects to
	// `/apps/<app>/` so relative asset URLs in the HTML resolve correctly.
	if escapedRest(r) == "" && !strings.HasSuffix(r.URL.Path, "/") {
		http.Redirect(w, r, r.URL.Path+"/", http.StatusMovedPermanently)
		return
	}
	a.serveApp(w, r, r.PathValue("app"), escapedRest(r))
}

// serveApp is the shared app-serving core (SDD §20): resolves the app's
// current manifest (a chain fact) and routes the request path by longest
// prefix. It is used by both the `/apps/<name>/<path>` dev convention and
// the HNS gateway (`/hb/<domain>/<path>`, SDD §21 — a name whose target is
// `app:<name>` serves that app at the domain).
func (a *API) serveApp(w http.ResponseWriter, r *http.Request, app, rest string) {
	m, ok := a.appManifest(app)
	if !ok {
		http.Error(w, "unknown app "+app, http.StatusNotFound)
		return
	}
	route, pipeline := matchRoute(m, rest)
	if route == nil {
		http.Error(w, "no route for path", http.StatusNotFound)
		return
	}
	if assetPath, isAsset := strings.CutPrefix(route.Target, "asset:"); isAsset {
		a.serveAppAsset(w, r, m, assetPath)
		return
	}
	processID, ok := strings.CutPrefix(route.Target, "process:")
	if !ok {
		http.Error(w, "bad route target "+route.Target, http.StatusInternalServerError)
		return
	}
	// App-as-process serving: if the app points at a process whose target
	// is a process ID (e.g. app → process:xxxxxxxx…), serve through that
	// process. The app's routes reference process: or asset: targets.
	if p, ok := a.backend.GetProcess(processID); ok && p.ModuleFormat == types.ModuleFormatAppProcess {
		// Serve the app's own manifest-driven assets/processes.
		a.serveAppAssetViaProcess(w, r, p, rest)
		return
	}
	switch r.Method {
	case http.MethodGet:
		if a.rejectNonMotherRead(w, processID) {
			return
		}
		segs := pipeline
		if len(segs) == 0 {
			segs = []string{"now"}
		}
		rd, format, err := a.walkPipeline(processID, segs)
		if err != nil {
			a.writeReadPipelineError(w, err)
			return
		}
		a.renderURLRead(w, rd, format)
	case http.MethodPost:
		var req TxRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		a.submitTx(w, req)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// serveAppAssetViaProcess serves an app whose manifest routes point at
// process: or asset: targets by resolving the app's manifest from the
// app-process state and serving the matched asset or process pipeline.
// This is the app-as-process serving path for /apps/<name>/<path>.
func (a *API) serveAppAssetViaProcess(w http.ResponseWriter, r *http.Request, proc *types.Process, rest string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.rejectNonMotherRead(w, proc.ID) {
		return
	}
	out, _, _, _, err := a.backend.ReadProcess(proc.ID, "get-manifest", nil)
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
	route, pipeline := matchRoute(&m, rest)
	if route == nil {
		http.Error(w, "no route for path", http.StatusNotFound)
		return
	}
	if assetPath, isAsset := strings.CutPrefix(route.Target, "asset:"); isAsset {
		// Serve the asset from the process state via content address.
		refOut, _, _, _, err := a.backend.ReadProcess(proc.ID, "get-asset-ref", []string{assetPath})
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
			bytes, err = a.pullAssetFromPeer(proc, hexStr)
			if err != nil {
				http.Error(w, "asset not held: "+err.Error(), http.StatusNotFound)
				return
			}
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes)
		return
	}
	// Process target: delegate to the URL pipeline.
	processID, _ := strings.CutPrefix(route.Target, "process:")
	if a.rejectNonMotherRead(w, processID) {
		return
	}
	segs := pipeline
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

// walkPipeline is the URL-pipeline dispatcher for a process (SDD §17.4).
// The real node implements this on its API struct; the access package wires
// it through the backend's ReadProcess for process-as-URL routes.

// appManifest resolves an app's current manifest.
//
// Canonical path first: the app's own process, found through its hns name
// record. A deploy registers `<name>` with target `process:<app-process-id>`
// and the process holds the manifest, so the name registry plus the app's
// process is the whole record — there is no second registry to replicate.
// The legacy `apps` registry is still read when that yields nothing, which
// keeps apps deployed before the fold serving unchanged.
func (a *API) appManifest(name string) (*types.AppManifest, bool) {
	if m, ok := a.appManifestFromName(name); ok {
		return m, true
	}
	return a.appManifestFromRegistry(name)
}

// appManifestFromName looks the app up through hns. Both the bare name and
// the `.hb` alias are tried: the deploy hub registers whichever form the
// operator gave it, and `/hb/explorer/` vs `/hb/explorer.hb/` must resolve
// to the same app. A `process:` target is read directly; an `app:` target
// is the legacy indirection into the old registry, kept working.
func (a *API) appManifestFromName(name string) (*types.AppManifest, bool) {
	for _, n := range []string{name, name + ".hb"} {
		rec, ok := a.nameRecord(n)
		if !ok {
			continue
		}
		switch {
		case strings.HasPrefix(rec.Target, "process:"):
			pid := strings.TrimPrefix(rec.Target, "process:")
			if m, ok := a.appProcessManifest(pid); ok {
				return m, true
			}
		case strings.HasPrefix(rec.Target, "app:"):
			appName := strings.TrimPrefix(rec.Target, "app:")
			if m, ok := a.appManifestFromRegistry(appName); ok {
				return m, true
			}
		}
	}
	return nil, false
}

// appProcessManifest reads the `manifest` key of an app-as-process. A local
// replica answers directly; a node that holds no copy forwards the single
// key through the proof-carrying read (decision D1), so every node serves
// every deployed app without replicating it. On the process's own mother a
// miss is authoritative and stays a miss.
func (a *API) appProcessManifest(pid string) (*types.AppManifest, bool) {
	if pid == "" {
		return nil, false
	}
	if st, ok := a.backend.State(pid); ok {
		if raw, ok := st["manifest"]; ok {
			var m types.AppManifest
			if err := json.Unmarshal(raw, &m); err == nil {
				return &m, true
			}
		}
	}
	if raw, _, _, err := a.backend.StateProof(pid, "manifest"); err == nil && len(raw) > 0 {
		var m types.AppManifest
		if err := json.Unmarshal(raw, &m); err == nil {
			return &m, true
		}
	}
	return nil, false
}

// appManifestFromRegistry is the pre-fold read: a manifest keyed `a:<name>`
// in the `apps` process. Kept verbatim (including the one-hop proof read) so
// existing meshes keep serving; new deployments never write it.
func (a *API) appManifestFromRegistry(name string) (*types.AppManifest, bool) {
	if st, ok := a.backend.State(appRegistryProcess); ok {
		if raw, ok := st["a:"+name]; ok {
			var m types.AppManifest
			if err := json.Unmarshal(raw, &m); err != nil {
				return nil, false
			}
			return &m, true
		}
	}
	// Not a replica of the app registry (the state read above is local
	// only): read the manifest key through the proof-carrying single-key
	// path, which forwards one hop to the registry's primary mother on a
	// non-replica (decision D1) — the same scoped read story as the
	// computed-read path, so every node serves every deployed app. On the
	// registry's own mother this is a local evaluation and a miss stays
	// authoritative.
	if raw, _, _, err := a.backend.StateProof(appRegistryProcess, "a:"+name); err == nil && len(raw) > 0 {
		var m types.AppManifest
		if err := json.Unmarshal(raw, &m); err == nil {
			return &m, true
		}
	}
	return nil, false
}

// serveAppAsset serves a static file by its content address.
func (a *API) serveAppAsset(w http.ResponseWriter, r *http.Request, m *types.AppManifest, path string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	for _, asset := range m.Assets {
		if asset.Path == path {
			bytes, err := a.backend.FetchAsset(asset.Hash)
			if err != nil {
				// Blob not held locally: pull from a co-mother of the app
				// registry (pull-based Data Layer sync). Without this, a
				// mother holds the manifest but 404s every file.
				hexHash := fmt.Sprintf("%x", asset.Hash)
				if p, ok := a.backend.GetProcess(appRegistryProcess); ok {
					bytes, err = a.pullAssetFromPeer(p, hexHash)
				}
				if err != nil {
					http.Error(w, "asset not held", http.StatusNotFound)
					return
				}
			}
			ct := asset.ContentType
			if ct == "" {
				ct = "application/octet-stream"
			}
			w.Header().Set("Content-Type", ct)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes)
			return
		}
	}
	http.Error(w, "asset not in manifest", http.StatusNotFound)
}

// matchRoute finds the longest route matching the path and returns it plus
// the pipeline remainder (the path after the route, for process routes).
// Asset routes match exactly; process routes match by prefix; the "/" route
// is the catch-all.
func matchRoute(m *types.AppManifest, path string) (*types.AppRoute, []string) {
	routes := append([]types.AppRoute(nil), m.Routes...)
	sort.SliceStable(routes, func(i, j int) bool {
		return len(routes[i].Path) > len(routes[j].Path)
	})
	for i := range routes {
		rp := strings.TrimPrefix(routes[i].Path, "/")
		if rp == "" {
			// The root route is the catch-all.
			return &routes[i], nil
		}
		if path == rp {
			return &routes[i], nil
		}
		if strings.HasPrefix(path, rp+"/") {
			remainder := strings.TrimPrefix(path, rp)
			remainder = strings.TrimPrefix(remainder, "/")
			var segs []string
			if remainder != "" {
				segs = strings.Split(remainder, "/")
			}
			return &routes[i], segs
		}
	}
	return nil, nil
}

// escapedRest returns the request path after the `/apps/<name>` prefix,
// split on the escaped path so percent-encoded slashes stay inside one
// segment, and unescapes each segment.
func escapedRest(r *http.Request) string {
	esc := r.URL.EscapedPath()
	// Strip "/apps/<name>" (the first two segments).
	rest := esc
	for i := 0; i < 2 && rest != ""; i++ {
		iSlash := strings.IndexByte(rest[1:], '/')
		if iSlash < 0 {
			return ""
		}
		rest = rest[iSlash+2:]
	}
	if rest == "" {
		return ""
	}
	segs := strings.Split(rest, "/")
	for i, s := range segs {
		if u, err := url.PathUnescape(s); err == nil {
			segs[i] = u
		}
	}
	return strings.Join(segs, "/")
}
