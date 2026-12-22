package network

import (
	"crypto/tls"

	"github.com/harambeeprotocolke/core/netcfg"
)

// Mesh client TLS policy lives in the leaf netcfg package so lite clients can
// share the same dial policy without importing the full network transport.

// SetTLSInsecure sets the mesh dial policy. Called ONLY by dev-mode
// entrypoints; the zero value (never called) verifies.
func SetTLSInsecure(skip bool) { netcfg.SetTLSInsecure(skip) }

// TLSInsecure reports whether mesh dials currently skip verification.
func TLSInsecure() bool { return netcfg.TLSInsecure() }

// MeshTLSConfig is the TLS config every mesh dial uses.
func MeshTLSConfig() *tls.Config { return netcfg.MeshTLSConfig() }
