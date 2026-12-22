package network

// The Cloudflare Tunnel leg (SDD §17, CGNAT edition).
//
// A node behind CGNAT or a home firewall cannot accept inbound connections,
// so no amount of DNS or port forwarding makes it reachable. cloudflared
// solves that by dialling OUT to Cloudflare's edge and serving this node's
// HTTP surface at a public hostname — exactly the same "only outbound
// connections" guarantee the mesh relay leg provides, but vendor-operated.
//
// This file owns the cloudflared CHILD PROCESS: start it, learn its public
// URL, verify that the URL really answers with OUR node_id, supervise it
// across crashes, and withdraw the URL the moment it stops answering. Like
// every other leg, nothing unverified is ever published (SDD §17): a
// hostname that resolves but serves someone else's node must not become
// this node's public URL.
//
// Modes:
//
//	quick    ephemeral https://<random>.trycloudflare.com URL, no Cloudflare
//	         account needed. The URL dies with the process and changes on
//	         every restart — dev/demo only (HB_CLOUDFLARE_QUICK=1).
//	named    a persistent tunnel identified by a dashboard-issued token and
//	         routed to a hostname the operator configured in Cloudflare.
//	         Stable across restarts; the hostname is known before start.
//
// Quick mode is the default opt-in because it needs zero setup and is the
// only mode this repository can validate without a Cloudflare account.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Cloudflared protocol defaults.
const (
	// CloudflaredProtocolHTTP2 uses TCP only. It is the default because
	// restrictive CGNAT/firewall deployments (the exact audience for this
	// feature) are the ones most likely to drop UDP and thus break QUIC.
	CloudflaredProtocolHTTP2 = "http2"

	// CloudflaredDefaultStartTimeout is how long startup waits for the
	// first VERIFIED public URL before giving up and letting the node fall
	// back to the mesh relay leg (or fail the strict public-leg gate).
	CloudflaredDefaultStartTimeout = 45 * time.Second

	// cloudflaredVerifyTimeout bounds one verification request.
	cloudflaredVerifyTimeout = 10 * time.Second

	// cloudflaredVerifyFailures is how many consecutive failed verifications
	// withdraw an already-published URL (a blip keeps it; a dead tunnel
	// does not stay advertised).
	cloudflaredVerifyFailures = 3
)

// quickTunnelURLRe matches the ephemeral hostname cloudflared prints for a
// quick tunnel. Strict on purpose: a stray "https://example.com" in a log
// line must never become this node's public URL.
var quickTunnelURLRe = regexp.MustCompile(`https://[a-z0-9-]+\.trycloudflare\.com`)

// ansiEscapeRe strips terminal colour codes cloudflared wraps around its
// banner so the URL regex can see the raw text.
var ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)

// CloudflaredConfig describes one cloudflared child process.
type CloudflaredConfig struct {
	// Binary is the cloudflared executable. Empty means "cloudflared" on PATH.
	Binary string
	// Quick selects the ephemeral trycloudflare.com mode.
	Quick bool
	// Token and Hostname are the named-tunnel credentials/route. Hostname is
	// the public name Cloudflare routes to us; Token is passed to cloudflared
	// through its environment, never argv (argv is world-readable in /proc).
	Token    string
	Hostname string
	// OriginAddr is where cloudflared should send traffic. Quick mode may
	// leave it empty to bind an ephemeral loopback port; named mode needs a
	// STABLE address because the dashboard's service URL points at it.
	OriginAddr string
	// OriginURL, when set, overrides the origin cloudflared is told to use
	// (for an operator who already pointed the tunnel at this node's TLS
	// listener). OriginAddr is still bound unless it is empty.
	OriginURL string
	// Protocol is "http2" (default), "quic" or "auto".
	Protocol string
	// LogLevel is cloudflared's --loglevel (default "info").
	LogLevel string
	// NodeID is THIS node's identity. The tunnel URL is advertised only
	// after /api/v1/status through it reports this exact node_id.
	NodeID string
	// StartTimeout bounds WaitReady. 0 means CloudflaredDefaultStartTimeout.
	StartTimeout time.Duration
	// AllowNonLoopback permits binding the origin on a non-loopback address
	// (a sidecar on the same Docker network). Off by default: the cleartext
	// origin must not be reachable from outside this host.
	AllowNonLoopback bool

	// Verify, when set, replaces the default public-URL verifier. Tests
	// inject it to avoid a real network round trip.
	Verify func(ctx context.Context, publicURL, nodeID string) error
	// Logf receives cloudflared output. nil discards it.
	Logf func(format string, args ...any)
}

// CloudflaredConfigFromEnv reads the HB_CLOUDFLARE_* environment into a
// config. Returns ok=false when the operator has not opted in, when the leg
// is explicitly disabled (HB_CLOUDFLARE=0), or when a public URL was
// explicitly provided (a declared URL wins over an automatic tunnel).
//
// A token selects named mode; HB_CLOUDFLARE_QUICK=1 without a token selects
// quick mode.
func CloudflaredConfigFromEnv() (CloudflaredConfig, bool) {
	if strings.TrimSpace(os.Getenv("HB_CLOUDFLARE")) == "0" {
		return CloudflaredConfig{}, false
	}
	token := strings.TrimSpace(os.Getenv("HB_CLOUDFLARE_TUNNEL_TOKEN"))
	quick := strings.TrimSpace(os.Getenv("HB_CLOUDFLARE_QUICK")) == "1"
	if token == "" && !quick {
		return CloudflaredConfig{}, false
	}
	cfg := CloudflaredConfig{
		Binary:       strings.TrimSpace(os.Getenv("HB_CLOUDFLARE_BIN")),
		Quick:        token == "", // a token wins: named mode is the durable one
		Token:        token,
		Hostname:     strings.TrimSpace(os.Getenv("HB_CLOUDFLARE_HOSTNAME")),
		OriginAddr:   strings.TrimSpace(os.Getenv("HB_CLOUDFLARE_ORIGIN_ADDR")),
		OriginURL:    strings.TrimSpace(os.Getenv("HB_CLOUDFLARE_ORIGIN_URL")),
		Protocol:     strings.TrimSpace(os.Getenv("HB_CLOUDFLARE_PROTOCOL")),
		LogLevel:     strings.TrimSpace(os.Getenv("HB_CLOUDFLARE_LOGLEVEL")),
		StartTimeout: envDuration("HB_CLOUDFLARE_START_TIMEOUT", 0),
	}
	cfg.AllowNonLoopback = strings.TrimSpace(os.Getenv("HB_CLOUDFLARE_ALLOW_NONLOOPBACK")) == "1"
	return cfg, true
}

// envDuration parses a Go duration from the environment, falling back to def
// when unset or unparseable.
func envDuration(key string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return def
	}
	return d
}

// withDefaults fills in the operator-independent defaults.
func (c CloudflaredConfig) withDefaults() CloudflaredConfig {
	if c.Binary == "" {
		c.Binary = "cloudflared"
	}
	if c.Protocol == "" {
		c.Protocol = CloudflaredProtocolHTTP2
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if c.StartTimeout <= 0 {
		c.StartTimeout = CloudflaredDefaultStartTimeout
	}
	return c
}

// validate rejects configurations that could not produce an honest leg.
func (c CloudflaredConfig) validate() error {
	switch c.Protocol {
	case "http2", "quic", "auto":
	default:
		return fmt.Errorf("cloudflared: unknown protocol %q (want http2|quic|auto)", c.Protocol)
	}
	if c.Quick {
		if c.Token != "" || c.Hostname != "" {
			return fmt.Errorf("cloudflared: quick tunnels take no token/hostname (unset HB_CLOUDFLARE_TUNNEL_TOKEN/HB_CLOUDFLARE_HOSTNAME, or unset HB_CLOUDFLARE_QUICK)")
		}
	} else {
		if c.Token == "" {
			return fmt.Errorf("cloudflared: named mode needs HB_CLOUDFLARE_TUNNEL_TOKEN")
		}
		if err := ValidateCloudflareHostname(c.Hostname); err != nil {
			return err
		}
	}
	if c.OriginURL != "" {
		u, err := url.Parse(c.OriginURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("cloudflared: HB_CLOUDFLARE_ORIGIN_URL must be an http(s) URL, got %q", c.OriginURL)
		}
		return nil
	}
	if c.OriginAddr == "" {
		// The supervisor never binds anything itself: the caller binds the
		// cleartext loopback origin first and hands back its address.
		return fmt.Errorf("cloudflared: no origin bound — start the node's auxiliary plain-HTTP listener and set OriginAddr")
	}
	return c.validateOriginAddr()
}

// validateOriginAddr enforces the loopback-only cleartext origin.
func (c CloudflaredConfig) validateOriginAddr() error {
	if c.OriginAddr == "" {
		return nil // quick mode binds an ephemeral loopback port
	}
	host, port, err := net.SplitHostPort(c.OriginAddr)
	if err != nil {
		return fmt.Errorf("cloudflared: origin address %q must be host:port: %w", c.OriginAddr, err)
	}
	if port == "" {
		return fmt.Errorf("cloudflared: origin address %q needs a port", c.OriginAddr)
	}
	if c.AllowNonLoopback {
		return nil
	}
	if host == "" {
		return fmt.Errorf("cloudflared: origin address %q binds every interface — use 127.0.0.1:<port> (or set HB_CLOUDFLARE_ALLOW_NONLOOPBACK=1 for a sidecar)", c.OriginAddr)
	}
	if ip := net.ParseIP(host); ip != nil && !ip.IsLoopback() {
		return fmt.Errorf("cloudflared: origin address %q is not loopback — the cleartext origin must stay local (or set HB_CLOUDFLARE_ALLOW_NONLOOPBACK=1 for a sidecar)", c.OriginAddr)
	}
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip == nil {
		// A hostname: only "localhost" is safe enough to accept blind.
		return fmt.Errorf("cloudflared: origin address %q must be a loopback IP (127.0.0.1 or [::1])", c.OriginAddr)
	}
	return nil
}

// ValidateCloudflareHostname accepts a bare FQDN and rejects anything that
// could smuggle a path, port or scheme into the verification URL.
func ValidateCloudflareHostname(host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return fmt.Errorf("cloudflared: named mode needs HB_CLOUDFLARE_HOSTNAME")
	}
	if strings.ContainsAny(host, "/\\ ?#") || strings.Contains(host, "://") {
		return fmt.Errorf("cloudflared: hostname %q must be a bare host (e.g. n1.example.com)", host)
	}
	if strings.Contains(host, ":") {
		return fmt.Errorf("cloudflared: hostname %q must not carry a port", host)
	}
	if _, err := url.Parse("https://" + host); err != nil {
		return fmt.Errorf("cloudflared: invalid hostname %q: %w", host, err)
	}
	return nil
}

// VerifyCloudflaredURL proves that publicURL serves THIS node: the tunnel
// must answer /api/v1/status with the node's own identity. A hostname that
// resolves to a stale tunnel, a different node, or a Cloudflare error page
// is not a public leg and must never be advertised.
func VerifyCloudflaredURL(ctx context.Context, publicURL, nodeID string) error {
	if publicURL == "" {
		return fmt.Errorf("cloudflared: no public URL to verify")
	}
	if nodeID == "" {
		return fmt.Errorf("cloudflared: no node id to verify against")
	}
	target := strings.TrimRight(publicURL, "/") + "/api/v1/status"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return fmt.Errorf("cloudflared: build probe: %w", err)
	}
	client := &http.Client{Timeout: cloudflaredVerifyTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("cloudflared: probe %s: %w", target, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("cloudflared: probe %s: HTTP %d", target, resp.StatusCode)
	}
	var status struct {
		NodeID string `json:"node_id"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&status); err != nil {
		return fmt.Errorf("cloudflared: probe %s: decode: %w", target, err)
	}
	if status.NodeID != nodeID {
		return fmt.Errorf("cloudflared: probe %s answers node_id=%q, want %q (wrong tunnel target)", target, status.NodeID, nodeID)
	}
	return nil
}

// Cloudflared supervises one cloudflared child process and exposes the
// VERIFIED public URL it provides ("" whenever the tunnel is down).
type Cloudflared struct {
	cfg CloudflaredConfig

	candidate atomic.Value // string — URL known but not yet verified
	publicURL atomic.Value // string — verified and safe to publish
	failures  atomic.Int32

	mu      sync.Mutex
	cmd     *exec.Cmd
	stopped bool

	stopOnce sync.Once
	stopCh   chan struct{}
	doneCh   chan struct{}

	verifyFn func(ctx context.Context, publicURL, nodeID string) error
}

// StartCloudflared validates cfg, locates the binary and starts supervising
// it. The returned handle is always non-nil on success; call Stop to shut the
// tunnel down. Verification runs in the background — poll URL/WaitReady.
func StartCloudflared(cfg CloudflaredConfig) (*Cloudflared, error) {
	cfg = cfg.withDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	path, err := exec.LookPath(cfg.Binary)
	if err != nil {
		return nil, fmt.Errorf("cloudflared: %q not found — install it (https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/downloads/) or set HB_CLOUDFLARE_BIN: %w", cfg.Binary, err)
	}
	cfg.Binary = path

	verify := cfg.Verify
	if verify == nil {
		verify = VerifyCloudflaredURL
	}
	c := &Cloudflared{
		cfg:      cfg,
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
		verifyFn: verify,
	}
	c.candidate.Store("")
	c.publicURL.Store("")
	go c.supervise()
	go c.verifyLoop()
	return c, nil
}

// URL returns the last VERIFIED public URL, or "" when the tunnel is down,
// unverified, or still connecting. Safe for concurrent use.
func (c *Cloudflared) URL() string {
	v, _ := c.publicURL.Load().(string)
	return v
}

// Candidate returns the URL cloudflared announced but that has not (yet)
// passed verification.
func (c *Cloudflared) Candidate() string {
	v, _ := c.candidate.Load().(string)
	return v
}

// WaitReady blocks until a verified public URL exists, the context is done,
// or the start timeout elapses. Returns "" when no URL became verified in
// time — the caller decides whether that is fatal (HB_CLOUDFLARE_REQUIRE)
// or whether to fall back to the mesh relay leg.
func (c *Cloudflared) WaitReady(ctx context.Context, timeout time.Duration) string {
	if timeout <= 0 {
		timeout = c.cfg.StartTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		if u := c.URL(); u != "" {
			return u
		}
		select {
		case <-ctx.Done():
			return c.URL()
		case <-timer.C:
			return c.URL()
		case <-c.stopCh:
			return c.URL()
		case <-tick.C:
		}
	}
}

// Stop terminates cloudflared and clears the published URL. Idempotent.
func (c *Cloudflared) Stop() {
	c.stopOnce.Do(func() {
		c.mu.Lock()
		c.stopped = true
		cmd := c.cmd
		c.mu.Unlock()

		close(c.stopCh)
		if cmd != nil && cmd.Process != nil {
			if stopProcess(cmd, c.doneCh) {
				c.clearURL()
				return
			}
		}
		select {
		case <-c.doneCh:
		case <-time.After(5 * time.Second):
		}
	})
	c.clearURL()
}

// clearURL withdraws the published URL (tunnel down → not reachable).
func (c *Cloudflared) clearURL() {
	c.publicURL.Store("")
	c.failures.Store(0)
}

// supervise runs cloudflared, restarting it with capped exponential backoff
// until Stop. A quick tunnel gets a NEW url on every restart, so the caller
// must treat URL() as mutable.
func (c *Cloudflared) supervise() {
	defer close(c.doneCh)
	backoff := time.Second
	for {
		select {
		case <-c.stopCh:
			return
		default:
		}

		started := time.Now()
		err := c.runOnce()

		c.mu.Lock()
		stopped := c.stopped
		c.mu.Unlock()
		if stopped {
			return
		}

		// The child is gone: whatever it advertised is gone with it.
		c.candidate.Store("")
		c.clearURL()
		c.Logf("cloudflared: exited (%v) — reconnecting in %s", err, backoff)

		if time.Since(started) > time.Minute {
			backoff = time.Second // it held for a while: not a crash loop
		}
		timer := time.NewTimer(backoff)
		select {
		case <-c.stopCh:
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff *= 2
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

// childEnv builds cloudflared's environment. A named token is passed via
// TUNNEL_TOKEN — never on argv, because /proc/<pid>/cmdline is world-readable
// — and any INHERITED TUNNEL_TOKEN is removed first: duplicate entries are
// resolved inconsistently across libcs, so a stale shell value could
// otherwise shadow the token this node was configured with.
func (c *Cloudflared) childEnv() []string {
	env := os.Environ()
	if c.cfg.Quick || c.cfg.Token == "" {
		return env
	}
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if strings.HasPrefix(kv, "TUNNEL_TOKEN=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "TUNNEL_TOKEN="+c.cfg.Token)
}

// runOnce starts one cloudflared process and blocks until it exits.
func (c *Cloudflared) runOnce() error {
	cmd := exec.Command(c.cfg.Binary, c.args()...)
	cmd.Env = c.childEnv()
	writer := &lineWriter{fn: c.onLine}
	cmd.Stdout = writer
	cmd.Stderr = writer
	// cloudflared spawns no children of its own; killing the group would only
	// risk taking down the node itself, so the process is addressed directly.

	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return fmt.Errorf("cloudflared: stopped")
	}
	if err := cmd.Start(); err != nil {
		c.mu.Unlock()
		return fmt.Errorf("cloudflared: start: %w", err)
	}
	c.cmd = cmd
	c.mu.Unlock()

	// A named tunnel's URL is known before the first byte of output: the
	// operator routed it in the dashboard.
	if !c.cfg.Quick && c.cfg.Hostname != "" {
		c.setCandidate("https://" + c.cfg.Hostname)
	}

	err := cmd.Wait()

	c.mu.Lock()
	c.cmd = nil
	c.mu.Unlock()
	if err == nil {
		err = fmt.Errorf("exited cleanly")
	}
	return err
}

// args builds the cloudflared argv. The token is deliberately absent (env).
func (c *Cloudflared) args() []string {
	args := []string{"tunnel", "--no-autoupdate", "--protocol", c.cfg.Protocol, "--loglevel", c.cfg.LogLevel}
	if c.cfg.Quick {
		// Quick tunnel: cloudflared asks the edge for a temporary hostname.
		args = append(args, "--url", c.originURL())
		return args
	}
	return append(args, "run")
}

// originURL is the local origin cloudflared forwards to. Explicit
// HB_CLOUDFLARE_ORIGIN_URL wins (the operator already pointed the tunnel
// somewhere); otherwise it is the loopback listener we just bound.
func (c *Cloudflared) originURL() string {
	if c.cfg.OriginURL != "" {
		return c.cfg.OriginURL
	}
	u, err := LoopbackOriginURL(c.cfg.OriginAddr)
	if err != nil {
		return "http://" + c.cfg.OriginAddr
	}
	return u
}

// setCandidate records a URL announced by cloudflared and wakes the verifier.
func (c *Cloudflared) setCandidate(u string) {
	if u == "" {
		return
	}
	if old, _ := c.candidate.Load().(string); old == u {
		return
	}
	c.candidate.Store(u)
	// A brand-new candidate deserves an immediate check, not a ticker tick.
	go c.verifyNow()
}

// onLine handles one line of cloudflared output: learn quick-tunnel URLs and
// surface the line to the operator.
func (c *Cloudflared) onLine(raw string) {
	line := strings.TrimRight(ansiEscapeRe.ReplaceAllString(raw, "\x00"), "\r\x00")
	if line == "" {
		return
	}
	if c.cfg.Quick {
		if u := quickTunnelURLRe.FindString(line); u != "" {
			c.setCandidate(u)
		}
	}
	c.Logf("[cloudflared] %s", line)
}

// verifyLoop re-verifies the candidate URL: immediately when it appears,
// on a short cadence until it succeeds, then slowly to catch a tunnel that
// dies while cloudflared keeps running.
func (c *Cloudflared) verifyLoop() {
	interval := 2 * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case <-ticker.C:
			verified := c.URL() != ""
			want := 30 * time.Second
			if !verified {
				want = 2 * time.Second
			}
			if want != interval {
				interval = want
				ticker.Reset(interval)
			}
			c.verifyNow()
		}
	}
}

// verifyNow checks the candidate once and publishes or withdraws it.
func (c *Cloudflared) verifyNow() {
	cand := c.Candidate()
	if cand == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), cloudflaredVerifyTimeout)
	defer cancel()
	if err := c.verifyFn(ctx, cand, c.cfg.NodeID); err != nil {
		n := c.failures.Add(1)
		if n >= cloudflaredVerifyFailures {
			if c.URL() != "" {
				c.clearURL()
				c.Logf("cloudflared: %s stopped answering (%v) — public URL withdrawn", cand, err)
			} else {
				c.Logf("cloudflared: %s not usable yet (%v)", cand, err)
			}
		} else {
			c.Logf("cloudflared: verifying %s (%d/%d): %v", cand, n, cloudflaredVerifyFailures, err)
		}
		return
	}
	c.failures.Store(0)
	if c.URL() != cand {
		c.publicURL.Store(cand)
		c.Logf("cloudflared: verified public URL %s", cand)
	}
}

// Logf routes a message to the configured logger (no-op when unset).
func (c *Cloudflared) Logf(format string, args ...any) {
	if c.cfg.Logf != nil {
		c.cfg.Logf(format, args...)
	}
}

// lineWriter reassembles child stdout/stderr into whole lines. Both streams
// are wired to the same instance, so a mutex is required.
type lineWriter struct {
	mu  sync.Mutex
	buf []byte
	fn  func(string)
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		line := string(w.buf[:i])
		w.buf = w.buf[i+1:]
		w.fn(line)
	}
	return len(p), nil
}

// LoopbackOriginURL converts a bound listener address into the origin URL
// cloudflared should use, normalising wildcard binds to loopback.
func LoopbackOriginURL(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("cloudflared: bound address %q is not host:port: %w", addr, err)
	}
	switch host {
	case "", "0.0.0.0", "::", "[::]":
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port), nil
}
