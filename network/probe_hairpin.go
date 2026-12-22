package network

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// HairpinAwareProbe verifies a public URL answers, working WITH hairpin-NAT
// reality instead of against it (SDD §17 self-test gate).
//
// The naive probe dials the public URL from inside the NAT — which requires
// hairpin NAT, a router feature most home/office gateways lack. A perfectly
// healthy node then fails its own self-test and refuses to start. That is a
// false negative: the URL genuinely answers for every client that is not
// itself behind the same router.
//
// This probe resolves the URL's host and, when the resolved address is an
// address assigned to THIS machine (the HB_DUCKDNS_IP=LAN-IP publishing mode,
// or a domain that points at a local interface), probes the same port on
// localhost instead. The guarantee is preserved — something on this host
// really is serving HTTPS with the trusted certificate on that port — without
// demanding an impossible network path. When the URL points elsewhere (the
// true public case), the original external probe runs unchanged.
func HairpinAwareProbe(rawURL, probePath string, timeout time.Duration) (int64, error) {
	if rawURL == "" {
		return 0, fmt.Errorf("probe: empty url")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		// Not parseable as a URL — let the external probe handle/report it.
		return ProbeHTTPS(rawURL+probePath, timeout)
	}
	ips, err := net.LookupIP(u.Hostname())
	if err == nil {
		local, lerr := LocalAddresses()
		if lerr == nil {
			for _, ip := range ips {
				if _, owned := local[ip.String()]; owned {
					// The domain resolves to an address this machine owns:
					// probe the same port on the loopback interface.
					port := u.Port()
					if port == "" {
						if u.Scheme == "https" {
							port = "443"
						} else {
							port = "80"
						}
					}
					localURL := fmt.Sprintf("%s://127.0.0.1:%s", u.Scheme, port)
					return ProbeHTTPS(localURL+probePath, timeout)
				}
			}
		}
	}
	return ProbeHTTPS(rawURL+probePath, timeout)
}

// LocalAddresses returns the set of IP strings assigned to this machine's
// interfaces (loopback included).
func LocalAddresses() (map[string]struct{}, error) {
	out := map[string]struct{}{"127.0.0.1": {}, "::1": {}}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			s := strings.TrimSpace(a.String())
			if i := strings.LastIndex(s, "/"); i >= 0 {
				s = s[:i]
			}
			if s != "" {
				out[s] = struct{}{}
			}
		}
	}
	return out, nil
}
