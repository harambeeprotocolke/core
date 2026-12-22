package access

import (
	"fmt"
	"html"
	"net/http"
)

// Root route ("the root is never a dead end"): a human or browser hitting the
// node's bare URL must always land on something useful — never a bare
// "404 page not found".
//
// Resolution order for the reserved name "landing":
//  1. Serverless-model app (deployed via the `apps` registry manifest).
//  2. App-as-process model (the deploy-hub path): resolve the HNS name
//     "landing" — local name cache first (mothers), HNS backend second —
//     and serve it exactly like /hb/landing/ would, including the
//     redirect-to-mother behavior on nodes that do not hold the process.
//  3. Built-in alive page: a node with no landing deployed still shows a
//     live, self-describing page instead of a bare 404.
//
// Registering "/" is safe alongside the URL-pipeline catch-all ("/{target}"):
// Go's ServeMux ranks the single-segment wildcard above the root pattern, so
// only the truly-empty path reaches this handler.
func (a *API) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		// Defensive: the "/" pattern only matches the empty path.
		http.NotFound(w, r)
		return
	}

	// 1. Serverless-model landing (app registry manifest → asset routes).
	if _, ok := a.appManifest("landing"); ok {
		a.serveApp(w, r, "landing", "")
		return
	}

	// 2. App-as-process landing: same name-resolution chain as the HNS
	// gateway. serveName handles cache vs backend, mother vs non-mother,
	// redirects and process serving — root adds nothing new to it.
	if a.lookupName != nil {
		if _, _, _, ok := a.lookupName("landing"); ok {
			a.serveName(w, r, normalizeName("landing"), "")
			return
		}
	}
	if _, ok := a.nameRecord("landing"); ok {
		a.serveName(w, r, normalizeName("landing"), "")
		return
	}

	// 3. Fallback: built-in alive page.
	a.serveAlivePage(w, r)
}

// serveAlivePage writes the built-in fallback: a small, self-describing page
// (dark/light aware) proving the node is up and pointing at the next steps.
func (a *API) serveAlivePage(w http.ResponseWriter, _ *http.Request) {
	nodeID := a.selfNodeID
	if nodeID == "" {
		nodeID = "unknown"
	}
	addr := a.selfAddr
	if addr == "" {
		addr = "unknown"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, alivePageTmpl,
		html.EscapeString(nodeID), html.EscapeString(addr), a.backend.Height())
}

const alivePageTmpl = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Harambee node — alive</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
         display: flex; min-height: 100vh; align-items: center; justify-content: center;
         margin: 0; background: #F7F5F0; color: #141414; }
  @media (prefers-color-scheme: dark) {
    body { background: #0B0B0D; color: #EDEBE4; }
  }
  .card { max-width: 560px; padding: 2.5rem; border: 1px solid #8884; }
  h1 { font-size: 1.4rem; margin: 0 0 .35rem; letter-spacing: .06em; }
  .ok { color: #008751; font-weight: 700; }
  .row { margin: .55rem 0; font-size: .82rem; word-break: break-all; }
  .row b { opacity: .55; font-weight: 500; letter-spacing: .12em; text-transform: uppercase; font-size: .68rem; display: block; }
  code { font-size: .78rem; background: #8882; padding: .1rem .35rem; border-radius: 3px; }
  a { color: inherit; }
  p  { font-size: .8rem; line-height: 1.55; opacity: .75; }
</style>
</head>
<body>
  <div class="card">
    <h1>HARAMBEE <span class="ok">● ALIVE</span></h1>
    <p>This node is running and serving the mesh. No landing app is deployed on
       it yet — the operator can deploy one with
       <code>hb deploy-hub --name landing --node &lt;this-url&gt; ./dist</code>.</p>
    <div class="row"><b>Node ID</b>%s</div>
    <div class="row"><b>Address</b>%s</div>
    <div class="row"><b>Chain height</b>%d</div>
    <div class="row"><b>API</b><a href="/api/v1/status">/api/v1/status</a> · <a href="/api/v1/stats">/api/v1/stats</a></div>
  </div>
</body>
</html>
`
