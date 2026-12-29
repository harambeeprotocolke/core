package access

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/harambeeprotocolke/core/types"
)

// localReadChecker is the node-side mother gate for reads. Non-mothers refuse
// reads; they never forward them to a mother.
type localReadChecker interface {
	ServesLocalReads(processID string) bool
}

// readRouteProvider exposes a process's mother route (primary first, then the
// remaining mothers) without the access layer importing the node package.
type readRouteProvider interface {
	ReadRoute(processID string) (types.ReadRoute, bool)
}

// readRoutingError is the structural form of node.NotMotherError.
type readRoutingError interface {
	Routing() types.ReadRoute
}

// fallbackReadRoute builds a route from the process record when the backend
// does not implement ReadRoute (tests / lightweight backends).
func (a *API) fallbackReadRoute(processID string, p *types.Process) types.ReadRoute {
	route := types.ReadRoute{
		ProcessID: processID,
		SelfID:    a.selfNodeID,
		SelfURL:   a.selfAddr,
	}
	primary := p.PrimaryMother
	if primary == "" && len(p.Mothers) > 0 {
		primary = p.Mothers[0]
	}
	route.Primary = primary
	entries := make([]string, 0, len(p.Mothers)+1)
	if primary != "" {
		entries = append(entries, primary)
	}
	for _, m := range p.Mothers {
		if m != "" && m != primary {
			entries = append(entries, m)
		}
	}
	seen := map[string]struct{}{}
	for _, e := range entries {
		id := e
		u := ""
		if strings.HasPrefix(e, "http://") || strings.HasPrefix(e, "https://") {
			u = strings.TrimRight(e, "/")
		} else if a.resolveNodeURL != nil {
			u = strings.TrimRight(a.resolveNodeURL(e), "/")
		}
		key := id
		if key == "" {
			key = u
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		isPrimary := len(route.Mothers) == 0
		if isPrimary {
			route.PrimaryID = id
			route.PrimaryURL = u
			route.NodeID = id
		}
		route.Mothers = append(route.Mothers, types.MotherEndpoint{
			NodeID: id, URL: u, Primary: isPrimary,
		})
	}
	if route.NodeID == "" {
		route.NodeID = route.Primary
	}
	return route
}

// readMisdirectedRoute reports whether processID is known and this node is not
// one of its mothers, returning the process's mother route.
func (a *API) readMisdirectedRoute(processID string) (types.ReadRoute, bool) {
	checker, ok := a.backend.(localReadChecker)
	if !ok {
		return types.ReadRoute{}, false
	}
	p, known := a.backend.GetProcess(processID)
	if !known {
		return types.ReadRoute{}, false
	}
	if checker.ServesLocalReads(processID) {
		return types.ReadRoute{}, false
	}
	if rp, ok := a.backend.(readRouteProvider); ok {
		if route, ok := rp.ReadRoute(processID); ok {
			return route, true
		}
	}
	return a.fallbackReadRoute(processID, p), true
}

// writeReadNotMother writes the 421 not_mother body carrying the mother route.
func writeReadNotMother(w http.ResponseWriter, route types.ReadRoute, message string) {
	if route.NodeID == "" {
		route.NodeID = route.PrimaryID
	}
	if route.NodeID == "" {
		route.NodeID = route.Primary
	}
	writeJSON(w, http.StatusMisdirectedRequest, map[string]any{
		"error":       "not_mother",
		"message":     message,
		"process":     route.ProcessID,
		"node_id":     route.NodeID,
		"primary":     route.Primary,
		"primary_id":  route.PrimaryID,
		"primary_url": route.PrimaryURL,
		"mothers":     route.Mothers,
		"self":        route.SelfID,
		"self_url":    route.SelfURL,
	})
}

// rejectNonMotherRead refuses a read before admission/billing when this node
// is known not to be a mother of the process. Returns true when it wrote 421.
func (a *API) rejectNonMotherRead(w http.ResponseWriter, processID string) bool {
	route, bad := a.readMisdirectedRoute(processID)
	if !bad {
		return false
	}
	writeReadNotMother(w, route, fmt.Sprintf("process %q is served by its mothers, not this node", processID))
	return true
}

// writeReadMisdirected maps a node.NotMotherError to 421 + routing detail.
// Returns false for any other error so callers keep their normal handling.
func (a *API) writeReadMisdirected(w http.ResponseWriter, err error) bool {
	var rr readRoutingError
	if !errors.As(err, &rr) {
		return false
	}
	route := rr.Routing()
	if route.SelfID == "" {
		route.SelfID = a.selfNodeID
	}
	if route.SelfURL == "" {
		route.SelfURL = a.selfAddr
	}
	writeReadNotMother(w, route, err.Error())
	return true
}

// writeReadError is the package-level form used by GatewayAPI handlers,
// which hold only the Backend (the typed route already carries self IDs).
func writeReadError(w http.ResponseWriter, err error) bool {
	var rr readRoutingError
	if !errors.As(err, &rr) {
		return false
	}
	writeReadNotMother(w, rr.Routing(), err.Error())
	return true
}

// writeNotPrimaryError maps a node.NotPrimaryError to 421 not_primary.
func writeNotPrimaryError(w http.ResponseWriter, err error) bool {
	var pi primaryInfo
	if !errors.As(err, &pi) {
		return false
	}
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
	return true
}

// rejectNonMotherReadMothers refuses a read using a known mother list when
// the process record itself is not available locally (e.g. a name-cache or
// registry-dictionary hit on a node that never replicated the process).
func (a *API) rejectNonMotherReadMothers(w http.ResponseWriter, processID string, mothers []string) bool {
	if len(mothers) == 0 {
		return false
	}
	route := a.fallbackReadRoute(processID, &types.Process{ID: processID, Mothers: mothers})
	writeReadNotMother(w, route, fmt.Sprintf("process %q is served by its mothers, not this node", processID))
	return true
}
