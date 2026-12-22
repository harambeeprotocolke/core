package access

import (
	"encoding/hex"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/harambeeprotocolke/core/econ"
)

// Edge admission for reads (plan W3.2, decision D2).
//
// A read is admitted by a per-caller token bucket whose size follows the
// IDENTITY LADDER: a signed wallet proves the most and gets the largest
// bucket; a gateway token is bound to the issuing gateway's address and gets
// a medium one; a bare remote address gets the smallest. The bucket is what
// keeps an anonymous caller from using the mesh as a free amplification
// device, and it is charged BEFORE the work is done — a rejected read costs
// the node nothing.

type readBucket struct {
	tokens float64
	last   time.Time
}

type readLimiter struct {
	mu        sync.Mutex
	rate      float64 // tokens per second at tier 1
	burst     float64 // bucket capacity at tier 1
	maxKeys   int
	buckets   map[string]*readBucket
	lastSweep time.Time
	// now is injectable for tests.
	now func() time.Time
}

const (
	readLimiterRate  = 200 // sustained reads/s for an anonymous caller
	readLimiterBurst = 400 // instantaneous
	readIdleTTL      = 10 * time.Minute
	readLimiterMax   = 50_000
)

func newReadLimiter(rate, burst float64) *readLimiter {
	return &readLimiter{
		rate:    rate,
		burst:   burst,
		maxKeys: readLimiterMax,
		buckets: map[string]*readBucket{},
		now:     time.Now,
	}
}

// allow takes cost tokens from key's bucket. tier scales both capacity and
// refill, so a wallet-backed caller may burst four times as far.
func (l *readLimiter) allow(key string, tier int, cost float64) bool {
	if tier < 1 {
		tier = 1
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastSweep) > time.Minute {
		l.sweepLocked(now)
		l.lastSweep = now
	}
	b, ok := l.buckets[key]
	capacity := l.burst * float64(tier)
	if !ok {
		if len(l.buckets) >= l.maxKeys {
			l.sweepLocked(now)
		}
		b = &readBucket{tokens: capacity, last: now}
		l.buckets[key] = b
	}
	// Refill, capped at capacity.
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rate * float64(tier)
		if b.tokens > capacity {
			b.tokens = capacity
		}
		b.last = now
	}
	if b.tokens < cost {
		return false
	}
	b.tokens -= cost
	return true
}

func (l *readLimiter) sweepLocked(now time.Time) {
	for k, b := range l.buckets {
		if now.Sub(b.last) > readIdleTTL {
			delete(l.buckets, k)
		}
	}
}

// ReadCaller derives the rate-limit identity from the strongest proof the
// request carries. It never trusts an unverified claim of identity beyond what
// it can check: the wallet header must be a 32-byte hex address (a signed
// request carries it), a gateway token is opaque and bucketed as a gateway,
// and everything else is the remote address.
func ReadCaller(r *http.Request) (key string, tier int) {
	if w := strings.TrimSpace(r.Header.Get("X-HB-Wallet")); w != "" {
		raw := strings.TrimPrefix(strings.ToLower(w), "0x")
		if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
			return "w:" + raw, econ.ReadTier(true, false)
		}
	}
	if t := strings.TrimSpace(r.Header.Get("X-HB-Gateway-Token")); t != "" {
		return "g:" + t, econ.ReadTier(false, true)
	}
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return "ip:" + host, econ.ReadTier(false, false)
}

// readCost is how many tokens a class consumes: a cache hit is a lookup, a
// miss is a proof, and a computed read is an execution.
func readCost(class econ.ReadClass) float64 {
	switch class {
	case econ.ReadStateMiss:
		return 1
	case econ.ReadPinned:
		return 2
	case econ.ReadComputed:
		return 4
	default:
		return 0.25
	}
}
