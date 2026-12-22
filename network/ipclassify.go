package network

import (
	"net"
	"os"
	"strings"
)

// nodeIP extracts the bare IP from a node address such as
// "https://1.2.3.4:8080" or "1.2.3.4:8080". Returns "" when no IP can be
// parsed (hostnames, empty).
func NodeIP(addr string) string {
	a := strings.TrimSpace(addr)
	// Strip scheme.
	if i := strings.Index(a, "://"); i >= 0 {
		a = a[i+3:]
	}
	// Strip path.
	if i := strings.Index(a, "/"); i >= 0 {
		a = a[:i]
	}
	host, _, err := net.SplitHostPort(a)
	if err != nil {
		// Maybe no port.
		host = a
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return ""
	}
	return ip.String()
}

// datacenterCIDRs is the starter list of cloud/hosting provider ranges. It is
// intentionally small; operators extend it with HB_DATACENTER_CIDRS. Tagging is
// non-blocking — it only marks a node, never rejects registration.
var datacenterCIDRs = []string{
	// DigitalOcean
	"104.131.0.0/16",
	"159.89.0.0/16",
	"165.227.0.0/16",
	"178.128.0.0/16",
	// AWS (a few common EC2 ranges)
	"3.0.0.0/8",
	"13.0.0.0/8",
	"18.0.0.0/8",
	"34.0.0.0/8",
	"35.0.0.0/8",
	"52.0.0.0/8",
	"54.0.0.0/8",
}

func init() {
	if v := strings.TrimSpace(os.Getenv("HB_DATACENTER_CIDRS")); v != "" {
		for _, c := range strings.Split(v, ",") {
			c = strings.TrimSpace(c)
			if c != "" {
				datacenterCIDRs = append(datacenterCIDRs, c)
			}
		}
	}
}

// IsDatacenterIP reports whether ip falls in a known hosting-provider range.
func IsDatacenterIP(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, c := range datacenterCIDRs {
		_, netw, err := net.ParseCIDR(c)
		if err != nil {
			continue
		}
		if netw.Contains(parsed) {
			return true
		}
	}
	return false
}