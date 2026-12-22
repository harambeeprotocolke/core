package access

import "github.com/harambeeprotocolke/core/econ"

// Read-hit accounting (plan 3.3.4).
//
// A Lite node serves two kinds of read: a MISS, which goes to a backbone and is
// already charged and metered by handleKey on the node that proved it, and a
// HIT, which comes out of the local cache in about two microseconds and used to
// be invisible. That invisibility is the hole: a phone or an edge node could
// serve unlimited cached reads with no admission cost and no usage record.
//
// ReadHitObserver closes it. It is a lite.ReadObserver (structurally — this
// package does not import access/lite, so the dependency stays one-way), and it
// does exactly two things: charge the caller's bucket before a hit is served,
// and count the hit afterwards. It never bills: a hit has no proof to bind a
// receipt to, and pricing the cheapest path would defeat the cache.
//
// Deliberately tier 1: the identity ladder needs an HTTP request (a wallet
// signature or a gateway token), and the observer is called from the cache path
// where only a caller label exists. The node that proved a miss applied the full
// ladder; an edge node admitting hits on a shared bucket is the conservative
// reading.
type ReadHitObserver struct {
	api *API
}

// ReadHitObserver returns an observer wired to this API's admission buckets and
// meter. It returns nil when the API has no read machinery, so callers can wire
// it unconditionally.
func (a *API) ReadHitObserver() *ReadHitObserver {
	if a == nil || a.reads == nil || a.limits == nil {
		return nil
	}
	return &ReadHitObserver{api: a}
}

// Admit charges one hit against the caller's bucket. A miss is not charged here
// — it was already charged where it was proved.
func (o *ReadHitObserver) Admit(caller, process, key string, hit bool) bool {
	if !hit || o == nil || o.api == nil || o.api.limits == nil {
		return true
	}
	if caller == "" {
		caller = "anon"
	}
	return o.api.limits.allow(caller, 1, readCost(econ.ReadStateHit))
}

// Served records the hit. Misses are recorded by the node that served them.
func (o *ReadHitObserver) Served(caller, process, key string, hit bool, slot uint64, nbytes int) {
	if !hit || o == nil || o.api == nil || o.api.reads == nil {
		return
	}
	if caller == "" {
		caller = "anon"
	}
	o.api.reads.RecordHit(caller, process, nbytes)
}
