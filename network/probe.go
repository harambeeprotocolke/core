package network

import (
	"fmt"
	"net/http"
	"time"
)

// ProbeHTTPS verifies that a node's endpoint answers over HTTPS from the
// outside world: a TCP dial + TLS handshake + a GET that must return 2xx/3xx.
// Nodes self-dial their public URL through the NAT — if this succeeds the
// direct leg is real and is published; if it fails the leg is withheld and
// the relay leg (outbound tunnel) serves instead (SDD §17).
func ProbeHTTPS(url string, timeout time.Duration) (int64, error) {
	if url == "" {
		return 0, fmt.Errorf("probe: empty url")
	}
	start := time.Now()
	hc := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: MeshTLSConfig(), // dev: ephemeral self-signed; prod: verify
		},
	}
	resp, err := hc.Get(url)
	if err != nil {
		return 0, fmt.Errorf("probe %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0, fmt.Errorf("probe %s: HTTP %d", url, resp.StatusCode)
	}
	return time.Since(start).Milliseconds(), nil
}
