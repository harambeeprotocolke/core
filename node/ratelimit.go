package node

import (
	"sync"
	"time"
)

// peerRateLimiter bounds how fast ONE authenticated peer can drive a route.
//
// The signed peer gates (§18.40) answer "may this caller act at all" — they do
// not answer "how often". A peer inside the mesh can therefore loop a mutating
// route as fast as it can sign, and every accepted request costs the receiver a
// quorum probe, an engine write, or a state root. That is a denial-of-service
// surface a mesh key buys for free (one compromised or merely buggy member),
// so routes whose per-request work is not already bounded by a shared
// consensus fact get a per-caller bucket.
//
// Buckets are kept per caller and evicted lazily: a bucket idle for longer than
// idleTTL is dropped on the next sweep, so a rotating caller set cannot grow
// the map without bound.
type peerRateLimiter struct {
	rate  float64 // tokens added per second
	burst float64 // bucket capacity (also the largest instantaneous burst)

	mu        sync.Mutex
	buckets   map[string]*rateBucket
	lastSweep time.Time
	now       func() time.Time
}

type rateBucket struct {
	tokens float64
	seen   time.Time
}

const rateLimitIdleTTL = 10 * time.Minute

func newPeerRateLimiter(rate, burst float64) *peerRateLimiter {
	if burst < 1 {
		burst = 1
	}
	return &peerRateLimiter{
		rate:      rate,
		burst:     burst,
		buckets:   make(map[string]*rateBucket),
		lastSweep: time.Now(),
		now:       time.Now,
	}
}

// allow consumes one token for key, reporting whether the request may proceed.
// An unknown key starts with a full bucket, so a node's first requests are
// never throttled.
func (l *peerRateLimiter) allow(key string) bool {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	// Lazy sweep: bounded map, at most once a minute.
	if now.Sub(l.lastSweep) > time.Minute {
		for k, b := range l.buckets {
			if now.Sub(b.seen) > rateLimitIdleTTL {
				delete(l.buckets, k)
			}
		}
		l.lastSweep = now
	}

	b, ok := l.buckets[key]
	if !ok {
		b = &rateBucket{tokens: l.burst, seen: now}
		l.buckets[key] = b
	}
	if elapsed := now.Sub(b.seen).Seconds(); elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
	}
	b.seen = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Slot grant rate. A /slot request is one deduction: a mother executing real
// traffic answers as many as its mempool hands it, and the busy-mesh rate is
// bounded by the executor's own drain cycle — 400/s per peer leaves that
// headroom while capping what a single signer can impose on the receiver.
const (
	slotGrantRate  = 400
	slotGrantBurst = 800
)
