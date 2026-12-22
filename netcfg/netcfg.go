// Package netcfg holds the shared mesh HTTP client and TLS dial policy.
// It is a leaf package (no core imports) so light clients can dial the mesh
// without linking the full network transport.
package netcfg

import (
	"crypto/tls"
	"net/http"
	"sync"
	"time"
)

var (
	tlsModeMu     sync.RWMutex
	tlsSkipVerify bool // false = VERIFY (the default)
)

// SetTLSInsecure sets the mesh dial policy. Called ONLY by dev-mode
// entrypoints; the zero value (never called) verifies.
func SetTLSInsecure(skip bool) {
	tlsModeMu.Lock()
	tlsSkipVerify = skip
	tlsModeMu.Unlock()
}

// TLSInsecure reports whether mesh dials currently skip verification.
func TLSInsecure() bool {
	tlsModeMu.RLock()
	defer tlsModeMu.RUnlock()
	return tlsSkipVerify
}

// MeshTLSConfig is the TLS config every mesh dial uses. In dev mode
// (explicit opt-in) it accepts the ephemeral self-signed certs; otherwise it
// is a standard verifying config against the system roots.
func MeshTLSConfig() *tls.Config {
	if TLSInsecure() {
		return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	}
	return &tls.Config{MinVersion: tls.VersionTLS12}
}

// NewNetClient returns an HTTP client that uses the mesh TLS policy.
// Used by all node-to-node HTTP calls (gossip, registry, bootstrap, lite reads).
func NewNetClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			// Mode-aware: dev accepts ephemeral self-signed certs; production
			// VERIFIES (secure by default — see MeshTLSConfig).
			TLSClientConfig: MeshTLSConfig(),
		},
	}
}
