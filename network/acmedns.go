// Package network — dns-01 ACME certificate issuance (RFC 8555).
//
// The usual helper, autocert, supports only the http-01 and tls-alpn-01
// challenges — both of which need an INBOUND connection from the public
// internet. A node behind CGNAT, an enterprise firewall, or a container with
// no published ports can therefore never get a certificate through it.
//
// dns-01 proves control of a name by publishing a TXT record instead, so it
// needs no inbound connectivity at all. That matters for two reasons:
//
//  1. A relay MUST hold a real, browser-trusted certificate. Clients reach a
//     tunnelled node at <relay>/gw/<node_id>/…, so the relay's certificate is
//     the one every browser validates — a self-signed cert there would raise a
//     warning on every app on the network.
//  2. Relays are often behind the very NAT that makes a DNS challenge
//     necessary, so dns-01 is the only way they can be trusted at all.
//
// The certificate and the ACME account key are cached under CacheDir, so a
// restart reuses them instead of re-issuing (Let's Encrypt caps duplicate
// certificates at a few per week), and RunCertRenewal re-issues only when the
// cached certificate is close to expiry.
package network

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
)

// LetsEncryptDirectory is the Let's Encrypt production ACME directory.
const LetsEncryptDirectory = acme.LetsEncryptURL

// LetsEncryptStagingDirectory issues certificates that browsers do NOT trust,
// but has no meaningful rate limits. Development and CI should use it.
const LetsEncryptStagingDirectory = "https://acme-staging-v02.api.letsencrypt.org/directory"

// DefaultRenewBefore is how long before expiry a cached certificate is
// re-issued. Let's Encrypt certificates last 90 days, so a daily check
// re-issues around the 60-day mark.
const DefaultRenewBefore = 30 * 24 * time.Hour

// txtPropagationTimeout bounds how long we wait for the challenge TXT record
// to become visible.
const txtPropagationTimeout = 3 * time.Minute

// txtProbeServers are queried DIRECTLY for the challenge record, bypassing the
// system resolver.
//
// The system resolver cannot be trusted for this check. Inside a container it
// is Docker's embedded resolver (127.0.0.11), chained to the host's
// systemd-resolved and then to whatever upstream the host learned over DHCP.
// That chain routinely keeps serving a stale TXT answer for minutes after
// DuckDNS has published a new one — and a stale read is indistinguishable
// from "never propagated", so a perfectly good challenge is abandoned and no
// certificate is ever issued.
//
// Public resolvers honour the record's 60-second TTL, so within the wait
// window at least one of them sees the new value. The CA validates against the
// AUTHORITATIVE servers, so waitForTXT also queries those directly (see
// authoritativeServers): they are the source of truth and cannot be stale.
var txtProbeServers = []string{
	"8.8.8.8:53", // Google
	"1.1.1.1:53", // Cloudflare
	"9.9.9.9:53", // Quad9
}

// DNS01Provider publishes the TXT record that proves control of a name for an
// ACME dns-01 challenge.
//
// fqdn is always the challenge name, "_acme-challenge.<domain>" (RFC 8555
// §8.4) — providers that store records against the base name (e.g. DuckDNS)
// translate it themselves.
type DNS01Provider interface {
	SetTXTRecord(ctx context.Context, fqdn, value string) error
	ClearTXTRecord(ctx context.Context, fqdn string) error
}

// ACMECacheDir returns the on-disk cache directory for an ACME directory URL.
//
// Staging and production MUST NOT share a cache. A staging certificate is
// CA-signed and unexpired, so it passes every usability check — sharing a
// directory would make a node that once touched staging serve that untrusted
// certificate forever instead of obtaining a real one.
func ACMECacheDir(baseDir, directoryURL string) string {
	if strings.Contains(directoryURL, "staging") {
		return filepath.Join(baseDir, "staging")
	}
	return filepath.Join(baseDir, "production")
}

// ACMECertPaths returns the certificate and key paths a domain's certificate
// is cached at under cacheDir. Node startup uses them to load whatever
// certificate already exists — or to park a self-signed placeholder there —
// before the ACME flow overwrites it with the real one.
func ACMECertPaths(cacheDir, domain string) (certFile, keyFile string) {
	dir := filepath.Join(cacheDir, domain)
	return filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "key.pem")
}

// EnsureSelfSigned writes a self-signed certificate and key for domain (plus
// localhost and the machine's own addresses) at the given paths.
//
// It exists so a node can serve HTTPS the instant it starts, while a trusted
// certificate is still being negotiated in the background. certUsable
// deliberately refuses to treat the result as a real certificate, so the ACME
// flow always replaces it.
func EnsureSelfSigned(certFile, keyFile, domain string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("acme: placeholder keygen: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return fmt.Errorf("acme: placeholder serial: %w", err)
	}
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && !ipNet.IP.IsLoopback() {
				ips = append(ips, ipNet.IP)
			}
		}
	}
	names := []string{"localhost"}
	if domain != "" {
		names = append(names, domain)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: domain, Organization: []string{"Harambee Protocol"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  ips,
		DNSNames:     names,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("acme: placeholder cert: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("acme: placeholder key marshal: %w", err)
	}
	if err := writeFileAtomic(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	return writeFileAtomic(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
}

// EnsureCertDNS01 returns the paths of a certificate and key for domain,
// issuing one with a dns-01 challenge when the cached certificate is missing
// or within defaultRenewBefore of expiry.
//
// email is optional (Let's Encrypt uses it for expiry warnings). directory
// defaults to the production directory; pass LetsEncryptStagingDirectory for
// testing. cacheDir persists the ACME account key and the issued certificate
// across restarts.
func EnsureCertDNS01(
	ctx context.Context,
	domain, email, directory, cacheDir string,
	provider DNS01Provider,
) (certFile, keyFile string, err error) {
	if domain == "" {
		return "", "", errors.New("acme: domain required")
	}
	if provider == nil {
		return "", "", errors.New("acme: dns-01 provider required")
	}
	if directory == "" {
		directory = LetsEncryptDirectory
	}
	certDir := filepath.Join(cacheDir, domain)
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		return "", "", fmt.Errorf("acme: create cache dir: %w", err)
	}
	certFile, keyFile = ACMECertPaths(cacheDir, domain)

	if ok, why := certUsable(certFile, domain, DefaultRenewBefore); ok {
		return certFile, keyFile, nil
	} else {
		log.Printf("acme: %s: %s — issuing a new certificate", domain, why)
	}

	accountKey, err := loadOrCreateAccountKey(filepath.Join(cacheDir, "acme-account.key"))
	if err != nil {
		return "", "", fmt.Errorf("acme: account key: %w", err)
	}
	client := &acme.Client{
		Key:          accountKey,
		DirectoryURL: directory,
		// Bound EVERY individual ACME HTTP call. x/crypto/acme defaults to
		// http.DefaultClient — no timeout — so one black-holed keep-alive
		// connection to the CA blocks the whole issuance goroutine forever,
		// silently. With a 30s cap each call either completes or errors, and
		// the phase logs below tell the operator exactly where things stand.
		HTTPClient: &http.Client{Timeout: 30 * time.Second},
	}
	if _, err := client.Register(ctx, &acme.Account{Contact: contactFor(email)}, acme.AcceptTOS); err != nil &&
		!errors.Is(err, acme.ErrAccountAlreadyExists) {
		return "", "", fmt.Errorf("acme: register account: %w", err)
	}

	// RFC 8555: create an order, satisfy every pending authorization with a
	// dns-01 challenge, then finalize it with a CSR.
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domain))
	if err != nil {
		return "", "", fmt.Errorf("acme: authorize order: %w", err)
	}
	log.Printf("acme: %s: order created (%d authorization(s) pending)", domain, len(order.AuthzURLs))
	chalFQDN := "_acme-challenge." + domain
	for _, authzURL := range order.AuthzURLs {
		az, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return "", "", fmt.Errorf("acme: get authorization: %w", err)
		}
		if az.Status == acme.StatusValid {
			continue // already authorized (a recent order reused the authz)
		}
		challenge := dns01Challenge(az)
		if challenge == nil {
			return "", "", fmt.Errorf("acme: %s: no dns-01 challenge offered by the CA", domain)
		}
		record, err := client.DNS01ChallengeRecord(challenge.Token)
		if err != nil {
			return "", "", fmt.Errorf("acme: dns-01 record: %w", err)
		}
		if err := provider.SetTXTRecord(ctx, chalFQDN, record); err != nil {
			return "", "", fmt.Errorf("acme: publish TXT %s: %w", chalFQDN, err)
		}
		log.Printf("acme: %s: TXT challenge published — verifying propagation", chalFQDN)
		if err := waitForTXT(ctx, chalFQDN, record); err != nil {
			return "", "", err
		}
		log.Printf("acme: %s: TXT propagated — submitting challenge to the CA", chalFQDN)
		if _, err := client.Accept(ctx, challenge); err != nil {
			return "", "", fmt.Errorf("acme: accept challenge: %w", err)
		}
		if err := waitAuthorizationLogged(ctx, client, az.URI); err != nil {
			return "", "", err
		}
		log.Printf("acme: %s: authorization valid", domain)
		// NOTE: the challenge record is deliberately NOT cleared afterwards.
		// DuckDNS keeps exactly ONE TXT per name, and its API only offers
		// clear=true to remove it — the same endpoint whose A-record API uses
		// clear=true to drop the name's addresses. Calling it risked taking the
		// node's own name offline, so it is never called. A leftover record is
		// harmless: the next challenge overwrites it and nothing else reads it.
	}

	ready, err := waitOrderLogged(ctx, client, order.URI)
	if err != nil {
		return "", "", err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("acme: leaf key: %w", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		DNSNames: []string{domain},
		Subject:  pkix.Name{CommonName: domain},
	}, leafKey)
	if err != nil {
		return "", "", fmt.Errorf("acme: create CSR: %w", err)
	}
	chain, _, err := client.CreateOrderCert(ctx, ready.FinalizeURL, csr, true)
	if err != nil {
		return "", "", fmt.Errorf("acme: finalize order: %w", err)
	}
	if len(chain) == 0 {
		return "", "", errors.New("acme: CA returned no certificate")
	}

	var certPEM []byte
	for _, der := range chain {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return "", "", fmt.Errorf("acme: marshal key: %w", err)
	}
	if err := writeFileAtomic(certFile, certPEM, 0o644); err != nil {
		return "", "", err
	}
	if err := writeFileAtomic(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return "", "", err
	}
	return certFile, keyFile, nil
}

// waitAuthorizationLogged polls an authorization with a hard deadline and
// per-poll status logging. The previous call passed context.Background() with
// no deadline and no output: when the CA kept reporting "pending" (rate
// limit, validation outage, DNS hiccup) the goroutine polled SILENTLY
// forever, and the operator saw one startup line and then nothing — looking
// exactly like a hang. Now every poll reports the CA's own status and
// problem detail, and the whole wait is bounded.
func waitAuthorizationLogged(ctx context.Context, client *acme.Client, authzURL string) error {
	dctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	for {
		az, err := client.GetAuthorization(dctx, authzURL)
		if err != nil {
			return fmt.Errorf("acme: wait authorization: %w", err)
		}
		switch az.Status {
		case acme.StatusValid:
			return nil
		case acme.StatusInvalid:
			detail := ""
			for _, ch := range az.Challenges {
				if ch.Error != nil {
					detail = ch.Error.Error()
					break
				}
			}
			return fmt.Errorf("acme: authorization failed for %s: %s", az.Identifier.Value, detail)
		default: // pending — the interesting case: say WHY, every 15s.
			log.Printf("acme: authorization still %s (CA validation in progress; detailed errors appear once validation finishes)", az.Status)
			select {
			case <-dctx.Done():
				return fmt.Errorf("acme: authorization not granted within 5m — CA status: %s (rate limits: https://letsencrypt.org/docs/rate-limits/)", az.Status)
			case <-time.After(15 * time.Second):
			}
		}
	}
}

// waitOrderLogged bounds WaitOrder (which can otherwise poll indefinitely)
// and reports once per 15s while the order is not yet ready.
func waitOrderLogged(ctx context.Context, client *acme.Client, orderURI string) (*acme.Order, error) {
	dctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	type orderResult struct {
		order *acme.Order
		err   error
	}
	res := make(chan orderResult, 1)
	go func() {
		o, err := client.WaitOrder(dctx, orderURI)
		res <- orderResult{o, err}
	}()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case r := <-res:
			if r.err != nil {
				return nil, fmt.Errorf("acme: wait order: %w", r.err)
			}
			return r.order, nil
		case <-ticker.C:
			log.Printf("acme: order not yet ready — CA is processing the authorization")
		case <-dctx.Done():
			return nil, fmt.Errorf("acme: order not ready within 5m")
		}
	}
}

// RunCertRenewal re-checks the certificate on the given interval and re-issues
// it when it is close to expiry. It returns when stop is closed or ctx is
// done. A reloading certificate provider (see CertReloader) picks the renewed
// certificate up without a restart.
func RunCertRenewal(
	ctx context.Context,
	domain, email, directory, cacheDir string,
	provider DNS01Provider,
	interval time.Duration,
	stop <-chan struct{},
) {
	if interval <= 0 {
		interval = 12 * time.Hour
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, _, err := EnsureCertDNS01(ctx, domain, email, directory, cacheDir, provider); err != nil {
				log.Printf("acme: renewal check for %s failed: %v", domain, err)
			}
		}
	}
}

// dns01Challenge returns the dns-01 challenge from an authorization.
func dns01Challenge(az *acme.Authorization) *acme.Challenge {
	for _, ch := range az.Challenges {
		if ch != nil && ch.Type == "dns-01" {
			return ch
		}
	}
	return nil
}

// contactFor builds the ACME account contact list.
func contactFor(email string) []string {
	if strings.TrimSpace(email) == "" {
		return nil
	}
	return []string{"mailto:" + email}
}

// waitForTXT polls the challenge name from several independent DNS servers and
// returns as soon as ANY of them shows the expected value.
//
// Asking a single resolver — in particular the host's own — is what made
// issuance fail in practice: a cache in the resolution path kept returning the
// PREVIOUS challenge value for the whole wait window, so the check concluded
// the record had never propagated while the authoritative servers had it all
// along. Querying public resolvers and the zone's authoritative nameservers in
// parallel means one stale cache can no longer block a correct record.
func waitForTXT(ctx context.Context, fqdn, want string) error {
	// An empty entry means the system resolver. Authoritative servers are
	// resolved once: the delegation does not change mid-order.
	servers := append([]string{""}, txtProbeServers...)
	servers = append(servers, authoritativeServers(ctx, fqdn)...)

	deadline := time.Now().Add(txtPropagationTimeout)
	var lastErr error
	for {
		type answer struct {
			server string
			values []string
			err    error
		}
		results := make(chan answer, len(servers))
		for _, server := range servers {
			go func(server string) {
				qctx, cancel := context.WithTimeout(ctx, 6*time.Second)
				defer cancel()
				values, err := lookupTXTAt(qctx, server, fqdn)
				results <- answer{server, values, err}
			}(server)
		}
		for range servers {
			a := <-results
			if a.err == nil {
				for _, v := range a.values {
					if strings.TrimSpace(v) == want {
						return nil
					}
				}
				lastErr = fmt.Errorf("%s reported TXT %s = %v", probeName(a.server), fqdn, a.values)
				continue
			}
			if lastErr == nil {
				lastErr = fmt.Errorf("%s: %w", probeName(a.server), a.err)
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("acme: TXT record %s did not propagate within %s (%v)", fqdn, txtPropagationTimeout, lastErr)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}

// lookupTXTAt resolves the TXT records for fqdn using one specific DNS server,
// or the system resolver when server is empty. PreferGo plus a custom Dial is
// what lets the query bypass the host's resolver chain entirely.
func lookupTXTAt(ctx context.Context, server, fqdn string) ([]string, error) {
	if server == "" {
		return net.DefaultResolver.LookupTXT(ctx, fqdn)
	}
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, "udp", server)
		},
	}
	return r.LookupTXT(ctx, fqdn)
}

// authoritativeServers returns the addresses of the nameservers that are
// authoritative for fqdn's zone — the exact servers a CA queries when it
// validates a dns-01 challenge. They hold the record itself rather than a copy,
// so unlike a recursive resolver they cannot serve a stale answer.
func authoritativeServers(ctx context.Context, fqdn string) []string {
	labels := strings.Split(strings.TrimSuffix(fqdn, "."), ".")
	// Walk up the name to find the delegation point: the first suffix that
	// carries an NS RRset, e.g. "_acme-challenge.h.n.duckdns.org" → "duckdns.org".
	for i := 1; i < len(labels)-1; i++ {
		zone := strings.Join(labels[i:], ".")
		nss, err := net.DefaultResolver.LookupNS(ctx, zone)
		if err != nil || len(nss) == 0 {
			continue
		}
		var out []string
		for _, ns := range nss {
			ips, err := net.DefaultResolver.LookupHost(ctx, strings.TrimSuffix(ns.Host, "."))
			if err != nil {
				continue
			}
			for _, ip := range ips {
				out = append(out, net.JoinHostPort(ip, "53"))
			}
		}
		return out
	}
	return nil
}

// probeName labels a DNS server in errors so a failure names the culprit.
func probeName(server string) string {
	if server == "" {
		return "system resolver"
	}
	return "resolver " + server
}

// CertUsable reports whether the certificate in certFile is a real, trusted
// certificate for domain that stays valid for longer than renewBefore. A node
// uses it to decide whether it can serve a trusted certificate right now or
// must fall back to a self-signed placeholder while ACME issues one.
func CertUsable(certFile, domain string, renewBefore time.Duration) bool {
	ok, _ := certUsable(certFile, domain, renewBefore)
	return ok
}

// certUsable reports whether the certificate in certFile is a REAL, trusted
// certificate for domain that is still valid for longer than renewBefore.
//
// A self-signed certificate never counts, even when unexpired: a node writes
// one as a placeholder so it can serve HTTPS while a trusted certificate is
// still being negotiated, and treating that placeholder as usable would make
// the node keep the untrusted certificate forever.
//
// Self-signed detection compares the raw issuer and subject rather than using
// CheckSignatureFrom: that helper also enforces the CA basic-constraints
// extension, which a placeholder legitimately does not carry, so it reports a
// violation instead of a valid self-signature and would miss exactly the case
// this guards. Let's Encrypt always issues from a separate CA, so an issuer
// equal to the subject can only be our own placeholder.
func certUsable(certFile, domain string, renewBefore time.Duration) (bool, string) {
	raw, err := os.ReadFile(certFile)
	if err != nil {
		return false, "no cached certificate"
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return false, "cached certificate is not PEM"
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false, "cached certificate is unparsable"
	}
	if bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return false, "cached certificate is self-signed (placeholder)"
	}
	if domain != "" && !certMatchesDomain(cert, domain) {
		return false, fmt.Sprintf("cached certificate is not valid for %s", domain)
	}
	if time.Now().Add(renewBefore).After(cert.NotAfter) {
		return false, fmt.Sprintf("cached certificate expires %s", cert.NotAfter.UTC().Format(time.RFC3339))
	}
	return true, ""
}

// certMatchesDomain reports whether cert is valid for domain, honouring a
// single-label wildcard such as "*.duckdns.org".
func certMatchesDomain(cert *x509.Certificate, domain string) bool {
	for _, name := range cert.DNSNames {
		if name == domain {
			return true
		}
		if strings.HasPrefix(name, "*.") {
			// A wildcard covers exactly one label: *.example.com matches
			// a.example.com but not a.b.example.com.
			if strings.HasSuffix(domain, name[1:]) && strings.Count(domain, ".") == strings.Count(name[1:], ".") {
				return true
			}
		}
	}
	return false
}

// loadOrCreateAccountKey loads the persistent ACME account key, creating it on
// first use. A stable account key is what lets a restart reuse an existing
// certificate instead of registering again.
func loadOrCreateAccountKey(path string) (*ecdsa.PrivateKey, error) {
	if raw, err := os.ReadFile(path); err == nil {
		if block, _ := pem.Decode(raw); block != nil {
			if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				return k, nil
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// writeFileAtomic writes data to a temp file in the same directory, then
// renames it over path, so a crash mid-write never leaves a truncated key or
// certificate behind.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }() // no-op once renamed
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, perm); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// CertReloader serves a certificate from disk, re-reading it when the file
// changes so a RENEWED certificate is used without restarting the node.
type CertReloader struct {
	certFile string
	keyFile  string

	mu      sync.RWMutex
	cert    *tls.Certificate
	modTime time.Time
	size    int64
}

// NewCertReloader loads certFile/keyFile and returns a reloader for them.
func NewCertReloader(certFile, keyFile string) (*CertReloader, error) {
	r := &CertReloader{certFile: certFile, keyFile: keyFile}
	if err := r.reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// reload re-reads the pair when certFile changed on disk.
func (r *CertReloader) reload() error {
	st, err := os.Stat(r.certFile)
	if err != nil {
		return err
	}
	r.mu.RLock()
	unchanged := r.cert != nil && st.ModTime().Equal(r.modTime) && st.Size() == r.size
	r.mu.RUnlock()
	if unchanged {
		return nil
	}
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.cert = &cert
	r.modTime = st.ModTime()
	r.size = st.Size()
	r.mu.Unlock()
	return nil
}

// GetCertificate implements the tls.Config callback: it keeps serving the
// current certificate even if a reload fails mid-renewal.
func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	_ = r.reload() // best-effort; fall back to the certificate already loaded
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.cert == nil {
		return nil, fmt.Errorf("acme: no certificate loaded from %s", r.certFile)
	}
	return r.cert, nil
}
