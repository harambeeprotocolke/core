package access

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/network"
	"github.com/harambeeprotocolke/core/scp"
	"github.com/harambeeprotocolke/core/state/smt"
	"github.com/harambeeprotocolke/core/types"
)

// RegisterURLPipeline mounts the URL-native access routes (SDD §17): the
// catch-all <target>/<pipeline> patterns that make a process readable and
// writable by URL (GET reads committed state, POST submits a signed write).
// It must be registered LAST — after Register — so Go 1.22+ mux precedence
// keeps the more-specific literal routes (/api/*, /hb/*, /apps/*) ahead of
// this catch-all. It also covers nodeID-routed URLs (/<nodeID>/<rest>),
// which proxy to the target node in O(1) when the nodeID is not us.
func (a *API) RegisterURLPipeline(register func(pattern string, h func(w http.ResponseWriter, r *http.Request))) {
	register("/{target}", a.handleURL)
	register("/{target}/{rest...}", a.handleURL)
}

// URL-native access (SDD §17, master.md §17): a process exposes an HTTP
// interface where the URL path is a pipeline of read-only operations applied
// to the process's state — no SDK, no transaction, no gas, just curl.
//
//	GET  /<target>/<pipeline>   — a dynamic read (never changes state)
//	POST /<target>              — submit a signed write (routes to /api/v1/tx)
//
// <target>   := <process-id>~process@<version>   (a bare process id is accepted)
// <pipeline> := <segment> (/<segment>)*
// <segment>  := now | module | state/<key> | call/<fn>/<arg>* |
//
//	compute/<fn> | serialize~json@1.0 | serialize~cbor@1.0 |
//	serialize~hex@1.0
//
// A read is served from committed state with proof-carrying evidence
// (I-DR-2 state reads, I-DR-3 computed reads); a write requires a signature
// and a GET can never write (I-DR-4).
func (a *API) handleURL(w http.ResponseWriter, r *http.Request) {
	target := r.PathValue("target")
	rest := r.PathValue("rest")

	// Process-target detection: if target contains ~process@, it's a
	// process target (bare or with suffix), NOT a nodeID. This must come
	// BEFORE nodeID detection because processIDs are also 64-char hex.
	//   GET /<processID>~process@1.0/state/<key>
	//   GET /<processID>/state/<key>  (bare, convenience)
	if strings.Contains(target, "~process@") || (rest == "" && len(target) == 64) {
		processID, err := parseTarget(target)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		switch r.Method {
		case http.MethodGet:
			a.handleURLGet(w, r, processID)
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
		return
	}

	// NodeID-in-path detection: if target is a 64-char hex string and there
	// is a rest segment, this is a nodeID-routed URL:
	//   GET /<nodeID>/<processID>~process@1.0/state/<key>
	//   GET /<nodeID>/<processID>/state/<key>  (bare processID)
	if len(target) == 64 && rest != "" {
		if _, err := hex.DecodeString(target); err == nil {
			a.handleNodeURL(w, r, target, rest)
			return
		}
	}

	processID, err := parseTarget(target)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodGet:
		a.handleURLGet(w, r, processID)
	case http.MethodPost:
		// POST is a write: decode the signed message envelope and route it
		// through the exact same admission as /api/v1/tx (I-DR-4).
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

// handleNodeURL handles the nodeID-in-path URL pattern:
//
//	GET /<nodeID>/<processID>~process@1.0/state/<key>
//	GET /<nodeID>/<processID>~process@1.0/compute/<fn>
//	GET /<nodeID>/<processID>~process@1.0/now
//
// The first path segment is the 32-byte nodeID. If it matches this node,
// we serve locally. If not, we proxy to the correct node in O(1).
func (a *API) handleNodeURL(w http.ResponseWriter, r *http.Request, nodeID, rest string) {
	// O(1) routing: if nodeID is not us, proxy to the correct node.
	if nodeID != a.selfNodeID && a.resolveNodeURL != nil {
		nodeURL := a.resolveNodeURL(nodeID)
		if nodeURL != "" {
			// Build the proxied URL.
			proxyPath := "/" + rest
			if r.URL.RawQuery != "" {
				proxyPath += "?" + r.URL.RawQuery
			}
			proxyURL := nodeURL + proxyPath
			// Mesh dial: centralized mesh client (env-aware TLS).
			client := network.NewNetClient()
			client.Timeout = 10 * time.Second
			proxyReq, err := http.NewRequestWithContext(r.Context(), r.Method, proxyURL, r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			proxyResp, err := client.Do(proxyReq)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			defer proxyResp.Body.Close()
			w.Header().Set("Content-Type", proxyResp.Header.Get("Content-Type"))
			w.WriteHeader(proxyResp.StatusCode)
			_, _ = io.Copy(w, proxyResp.Body)
			return
		}
	}
	// Local serve: rest is <target>[/<pipeline>]. Rebase the URL onto the
	// target (strip the nodeID segment) BEFORE serving — handleURLGet
	// re-derives the pipeline segments from r.URL.Path, and leaving the
	// nodeID segment in made the pipeline start with the target name
	// ("unknown pipeline op \"hb\""). This is the hot path: every hinted
	// read whose nodeId resolves to THIS node (the common single-backbone
	// lite/phone case) lands here.
	r.URL.Path = "/" + rest
	r.URL.RawPath = "" // EscapedPath() prefers RawPath — rebase both
	target := rest
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		target = rest[:i]
	}
	processID, err := parseTarget(target)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodGet:
		a.handleURLGet(w, r, processID)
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

// parseTarget splits a URL target into its process id. The canonical form is
// <process-id>~process@<version>; a bare id is accepted for convenience.
func parseTarget(target string) (string, error) {
	if target == "" {
		return "", errors.New("missing process target")
	}
	if i := strings.Index(target, "~"); i >= 0 {
		id, tag := target[:i], target[i+1:]
		if !strings.HasPrefix(tag, "process@") {
			return "", fmt.Errorf("unknown target type %q (want ~process@version)", tag)
		}
		return id, nil
	}
	return target, nil
}

// urlRead is the accumulated result of walking a URL pipeline.
type urlRead struct {
	kind     string // "now" | "module" | "state" | "call"
	key      string // state reads: the requested key
	value    []byte // state/call: the payload bytes
	proof    *smt.Proof
	root     hash.H256
	readKeys []string
	proofs   map[string]smt.Proof
	process  *types.Process
}

// handleURLGet walks the pipeline and renders the result in the requested
// serialization format (default json).
func (a *API) handleURLGet(w http.ResponseWriter, r *http.Request, processID string) {
	// Split the ESCAPED path so an encoded slash (%2F) stays inside one
	// segment (package names like harambee.dev/x/counter), then unescape
	// each segment individually.
	esc := r.URL.EscapedPath()
	rest := ""
	if i := strings.IndexByte(esc[1:], '/'); i >= 0 {
		rest = esc[i+2:]
	}
	segs := []string{}
	if rest != "" {
		for _, s := range strings.Split(rest, "/") {
			if u, err := url.PathUnescape(s); err == nil {
				s = u
			}
			segs = append(segs, s)
		}
	}
	if len(segs) == 0 {
		// A bare GET /<target> defaults to `now`: the process's current
		// commitment.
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

// walkPipeline applies pipeline segments left-to-right, ending at the first
// serialize segment (or the end). The returned format is "json" (default),
// "hex", or "cbor".
func (a *API) walkPipeline(processID string, segs []string) (urlRead, string, error) {
	rd := urlRead{}
	format := "json"
	for i := 0; i < len(segs); i++ {
		seg := segs[i]
		switch {
		case seg == "now":
			p, ok := a.backend.GetProcess(processID)
			if !ok {
				return rd, format, scp.ErrProcessNotFound
			}
			rd = urlRead{kind: "now", root: p.StateRoot}

		case seg == "module":
			p, ok := a.backend.GetProcess(processID)
			if !ok {
				return rd, format, scp.ErrProcessNotFound
			}
			rd = urlRead{kind: "module", process: p}

		case seg == "state":
			// state/<key>: the key runs to the next op/serialize segment, so
			// compound keys like Balances/hb1juma span URL segments.
			key, n := consumeUntil(segs[i+1:])
			if key == "" {
				return rd, format, errors.New("state requires a key")
			}
			value, proof, root, err := a.backend.StateProof(processID, key)
			if err != nil {
				return rd, format, err
			}
			rd = urlRead{kind: "state", key: key, value: value, proof: &proof, root: root}
			i += n

		case seg == "call" || seg == "compute":
			// call/<fn>/<arg>* runs a read-only handler; compute/<fn> is the
			// same with no arguments.
			if i+1 >= len(segs) || isOp(segs[i+1]) {
				return rd, format, fmt.Errorf("%s requires a handler name", seg)
			}
			fn := segs[i+1]
			var args []string
			if seg == "call" {
				args, _ = consumeArgs(segs[i+2:])
			}
			outputs, readKeys, root, proofs, err := a.backend.ReadProcess(processID, fn, args)
			if err != nil {
				return rd, format, err
			}
			rd = urlRead{kind: "call", value: outputs, root: root, readKeys: readKeys, proofs: proofs}
			i += 1 + len(args)

		case strings.HasPrefix(seg, "serialize~"):
			switch seg {
			case "serialize~json@1.0":
				format = "json"
			case "serialize~cbor@1.0":
				format = "cbor"
			case "serialize~hex@1.0":
				format = "hex"
			default:
				return rd, format, fmt.Errorf("unknown serializer %q", seg)
			}

		default:
			return rd, format, fmt.Errorf("unknown pipeline op %q", seg)
		}
	}
	return rd, format, nil
}

// consumeUntil eats segments until an op keyword or a serialize segment and
// returns the joined key plus how many segments were consumed.
func consumeUntil(segs []string) (string, int) {
	parts := []string{}
	for i, s := range segs {
		if isOp(s) || strings.HasPrefix(s, "serialize~") {
			return strings.Join(parts, "/"), i
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, "/"), len(segs)
}

// consumeArgs eats the argument segments of a call op: everything until an
// op keyword or a serialize segment.
func consumeArgs(segs []string) ([]string, int) {
	out := []string{}
	for i, s := range segs {
		if isOp(s) || strings.HasPrefix(s, "serialize~") {
			return out, i
		}
		out = append(out, s)
	}
	return out, len(segs)
}

// isOp reports whether a segment is a pipeline op keyword (not an argument).
func isOp(seg string) bool {
	switch seg {
	case "now", "module", "state", "call", "compute":
		return true
	}
	return false
}

// isNotFound classifies read errors that mean the target/key does not exist.
func isNotFound(err error) bool {
	if errors.Is(err, scp.ErrProcessNotFound) || errors.Is(err, scp.ErrNotReadable) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "not found") || strings.Contains(msg, "unknown key") ||
		strings.Contains(msg, "unknown process") || strings.Contains(msg, "no VM registered")
}

// renderURLRead renders the walked pipeline in the requested format.
func (a *API) renderURLRead(w http.ResponseWriter, rd urlRead, format string) {
	if format == "cbor" {
		raw, err := json.Marshal(rd.object(a.backend.Height(), false))
		if err != nil {
			http.Error(w, "serialization failed", http.StatusInternalServerError)
			return
		}
		var generic any
		if err := json.Unmarshal(raw, &generic); err != nil {
			http.Error(w, "serialization failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/cbor")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(cborEncode(generic))
		return
	}
	writeJSON(w, http.StatusOK, rd.object(a.backend.Height(), format == "hex"))
}

// object builds the JSON object for the walked read.
func (rd urlRead) object(height int64, hexVal bool) map[string]any {
	switch rd.kind {
	case "now":
		return map[string]any{
			"height": height,
			"root":   hex.EncodeToString(rd.root[:]),
		}
	case "module":
		return map[string]any{"process": rd.process}
	case "state":
		return map[string]any{
			"key":    rd.key,
			"value":  renderValue(rd.value, hexVal),
			"proof":  rd.proof,
			"root":   hex.EncodeToString(rd.root[:]),
			"height": height,
		}
	case "call":
		return map[string]any{
			"result":       renderValue(rd.value, hexVal),
			"root":         hex.EncodeToString(rd.root[:]),
			"height":       height,
			"inputs_proof": rd.proofs,
		}
	}
	return map[string]any{}
}

// renderValue renders a payload byte string. A payload that IS JSON is
// inlined as its value — so a registry `resolve` yields `"result": {…}` and
// a numeric KV balance yields `"result": 250` (the spec's shape) — while
// plain text stays a string and binary falls back to base64; hexVal forces
// the hex form (serialize~hex@1.0).
func renderValue(v []byte, hexVal bool) any {
	if hexVal {
		return hex.EncodeToString(v)
	}
	if json.Valid(v) {
		var parsed any
		if err := json.Unmarshal(v, &parsed); err == nil {
			return parsed
		}
	}
	if utf8.Valid(v) {
		return string(v)
	}
	return base64.StdEncoding.EncodeToString(v)
}
