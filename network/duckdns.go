// Package network implements the Harambee gossip transport layer.
// This file implements a DuckDNS DNS-01 challenge provider for Let's Encrypt
// autocert. It allows all nodes to get real TLS certificates without needing
// port 80 open (HTTP-01) or port 443 (TLS-ALPN-01).
//
// DuckDNS API: https://www.duckdns.org/spec.jsp
//
// Usage:
//
//	provider := network.NewDuckDNSProvider("token-here")
//	m := &autocert.Manager{
//		Prompt:     autocert.AcceptTOS,
//		HostPolicy: autocert.HostWhitelist(domain),
//		Cache:      autocert.DirCache(certDir),
//		ChallengePicker: func(challenges []acme.Challenge) acme.Challenge {
//			return provider.PickChallenge(challenges)
//		},
//	}
package network

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// DuckDNSProvider implements DNS-01 challenge validation via the DuckDNS API.
// It sets and clears TXT records on _acme-challenge.<domain> to prove domain
// ownership to Let's Encrypt.
type DuckDNSProvider struct {
	token  string
	client *http.Client
}

// NewDuckDNSProvider creates a new DuckDNS DNS-01 provider.
// token is the DuckDNS API token for the account that owns the domains.
func NewDuckDNSProvider(token string) *DuckDNSProvider {
	return &DuckDNSProvider{
		token: token,
		client: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// PickChallenge selects a DNS-01 challenge from the list, or returns the first
// challenge if no DNS-01 is available (autocert will handle the fallback).
func (d *DuckDNSProvider) PickChallenge(challenges []acme.Challenge) acme.Challenge {
	for _, ch := range challenges {
		if ch.Type == "dns-01" {
			return ch
		}
	}
	// Fallback — return first challenge (autocert handles the rest).
	if len(challenges) > 0 {
		return challenges[0]
	}
	return acme.Challenge{Type: "dns-01"}
}

// SetTXTRecord creates or updates a TXT record on DuckDNS.
// domain is the full domain (e.g. "harambeenet.duckdns.org").
// value is the ACME challenge token (base64url-encoded SHA-256 of key auth).
//
// NOTE: the update endpoint doubles as the A-record API, so DuckDNS also
// refreshes the name's IPv4 address to the caller's address on every call.
// That happens to be the right thing for a node publishing itself, but it is a
// side effect — use UpdateA when the address must be explicit.
func (d *DuckDNSProvider) SetTXTRecord(ctx context.Context, domain, value string) error {
	// DuckDNS expects just the subdomain, not the full domain.
	return d.update(ctx, fmt.Sprintf(
		"https://www.duckdns.org/update?domains=%s&token=%s&txt=%s",
		duckDNSName(domain), d.token, value,
	))
}

// UpdateA points the DuckDNS name at ip (and ipv6, when given), refreshing the
// name's address record.
//
// A node calls this with the address it will actually serve on, so the name
// keeps following the node instead of drifting to whatever machine last set a
// TXT record.
func (d *DuckDNSProvider) UpdateA(ctx context.Context, domain, ip, ipv6 string) error {
	if strings.TrimSpace(ip) == "" && strings.TrimSpace(ipv6) == "" {
		return fmt.Errorf("duckdns: UpdateA needs an ip or ipv6 address")
	}
	query := fmt.Sprintf(
		"https://www.duckdns.org/update?domains=%s&token=%s&ip=%s",
		duckDNSName(domain), d.token, ip,
	)
	if ipv6 != "" {
		query += "&ipv6=" + ipv6
	}
	return d.update(ctx, query)
}

// update performs a DuckDNS update request and validates the OK response.
func (d *DuckDNSProvider) update(ctx context.Context, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("duckdns: create request: %w", err)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return fmt.Errorf("duckdns: update request: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("duckdns: update failed (%d): %s", resp.StatusCode, string(body))
	}
	// DuckDNS answers "OK" on success and "KO" on a bad domain/token.
	if !strings.Contains(string(body), "OK") {
		return fmt.Errorf("duckdns: unexpected response: %s", string(body))
	}
	return nil
}

// ClearTXTRecord removes the TXT record from DuckDNS.
//
// WARNING: DuckDNS's only clear mechanism is the clear=true parameter, which
// the same endpoint treats as a request to drop the name's ADDRESSES when used
// without txt. Certificate issuance therefore never calls this — a leftover
// challenge record is harmless (the next challenge overwrites it), whereas
// clearing the name's address takes the node's own URL offline.
func (d *DuckDNSProvider) ClearTXTRecord(ctx context.Context, domain string) error {
	subdomain := duckDNSName(domain)

	// Clear the TXT record by setting empty value.
	url := fmt.Sprintf(
		"https://www.duckdns.org/update?domains=%s&token=%s&txt=&clear=true",
		subdomain, d.token,
	)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("duckdns: create clear request: %w", err)
	}

	resp, err := d.client.Do(req)
	if err != nil {
		return fmt.Errorf("duckdns: clear TXT record: %w", err)
	}
	defer resp.Body.Close()

	return nil
}

// acmeChallengeLabel is the RFC 8555 dns-01 challenge record prefix.
const acmeChallengeLabel = "_acme-challenge."

// duckDNSName reduces a challenge FQDN to the DuckDNS subdomain the API takes.
//
// RFC 8555 publishes the dns-01 challenge at "_acme-challenge.<domain>", but
// DuckDNS keeps ONE TXT record per name and serves it for every sub-subdomain
// beneath it. The base name therefore satisfies the challenge on its own, and
// DuckDNS rejects the challenge label as a domain — so callers hand us the
// challenge FQDN and we strip the label here.
//
//	"_acme-challenge.harambeenet.duckdns.org"         → "harambeenet"
//	"harambeenet.duckdns.org"                         → "harambeenet"
//	"_acme-challenge.n1.harambeeprotocol.duckdns.org" → "n1.harambeeprotocol"
func duckDNSName(fqdn string) string {
	fqdn = strings.TrimSuffix(strings.TrimSpace(fqdn), ".")
	fqdn = strings.TrimPrefix(fqdn, acmeChallengeLabel)
	return strings.TrimSuffix(fqdn, ".duckdns.org")
}

// DNSChallengeSolver wraps DuckDNSProvider to implement the acme.ChallengeSolver
// interface for use with autocert or the ACME client directly.
type DNSChallengeSolver struct {
	provider *DuckDNSProvider
}

// NewDNSChallengeSolver creates a solver that uses DuckDNS for DNS-01 challenges.
func NewDNSChallengeSolver(token string) *DNSChallengeSolver {
	return &DNSChallengeSolver{
		provider: NewDuckDNSProvider(token),
	}
}

// Accept returns true if this solver can handle the given challenge.
func (s *DNSChallengeSolver) Accept(ch acme.Challenge) bool {
	return ch.Type == "dns-01"
}
