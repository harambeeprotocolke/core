// Package access implements Harambee's access layer (SDD §9.5, §10): OAuth
// flows derive deterministic secp256k1 wallets, session tokens gate
// authenticated interactions, and an HTTP API serves writes and reads over
// the committed state.
package access

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
)

// SessionTTL is the default OAuth session lifetime (SDD §9.5: 8 hours).
const SessionTTL = 8 * time.Hour

// OAuthWallet derives a deterministic secp256k1 wallet from an OAuth identity
// (SDD §9.5): the provider's client secret and the user's subject id seed a
// BLAKE3 key stretch, so the same provider + subject always derive the same
// wallet. The wallet is derived on demand, never stored; in production the
// exchange would verify an authorization code before deriving.
func OAuthWallet(provider, subject string, secret []byte) (*keys.KeyPair, error) {
	seed := hash.Sum256(append(append([]byte(provider), 0), append([]byte(subject), secret...)...))
	return keys.Generate(deterministicReader(seed))
}

// deterministicReader yields a long deterministic byte stream derived from
// seed (BLAKE3 hash chaining), so any amount of keygen entropy is covered and
// the derivation is reproducible.
func deterministicReader(seed hash.H256) io.Reader {
	var buf bytes.Buffer
	cur := seed
	for i := 0; i < 64; i++ {
		cur = hash.Sum256(append(cur[:], byte(i)))
		buf.Write(cur[:])
	}
	return &buf
}

// Session is an authenticated OAuth session: a token bound to a derived
// wallet address, valid until its expiry.
type Session struct {
	// Token is the bearer session token.
	Token string `json:"token"`
	// Address is the derived wallet's address.
	Address hash.H256 `json:"address"`
	// Provider is the OAuth provider (e.g. "google").
	Provider string `json:"provider"`
	// Subject is the user's id at the provider.
	Subject string `json:"subject"`
	// ExpiresAt is when the session lapses (SDD §9.5: 8 hours).
	ExpiresAt time.Time `json:"expiresAt"`
}

// SessionStore issues and validates bearer session tokens.
type SessionStore struct {
	mu       sync.Mutex
	sessions map[string]*Session
	ttl      time.Duration
}

// NewSessionStore creates a session store; a zero ttl uses SessionTTL.
func NewSessionStore(ttl time.Duration) *SessionStore {
	if ttl == 0 {
		ttl = SessionTTL
	}
	return &SessionStore{sessions: map[string]*Session{}, ttl: ttl}
}

// Issue mints a session for a wallet address and returns it.
func (s *SessionStore) Issue(addr hash.H256, provider, subject string) (*Session, error) {
	var raw [32]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return nil, err
	}
	sess := &Session{
		Token:     hex.EncodeToString(raw[:]),
		Address:   addr,
		Provider:  provider,
		Subject:   subject,
		ExpiresAt: time.Now().Add(s.ttl),
	}
	s.mu.Lock()
	s.sessions[sess.Token] = sess
	s.mu.Unlock()
	return sess, nil
}

// Validate checks a token against the store and the clock; expired sessions
// are purged. Use ValidateAt for deterministic tests.
func (s *SessionStore) Validate(token string) (*Session, bool) {
	return s.ValidateAt(token, time.Now())
}

// ValidateAt checks a token at an explicit time (deterministic expiry tests).
func (s *SessionStore) ValidateAt(token string, now time.Time) (*Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[token]
	if !ok {
		return nil, false
	}
	if now.After(sess.ExpiresAt) {
		delete(s.sessions, token)
		return nil, false
	}
	return sess, true
}

// Revoke invalidates a token.
func (s *SessionStore) Revoke(token string) {
	s.mu.Lock()
	delete(s.sessions, token)
	s.mu.Unlock()
}

// ErrOAuthCodeInvalid reports an authorization code the provider refused, or
// a provider response that does not name a subject.
var ErrOAuthCodeInvalid = errors.New("access: oauth code did not verify")

// CodeVerifier exchanges an OAuth authorization code for the subject it
// authenticates. The API derives a wallet ONLY from the subject a verifier
// returns: the caller cannot name its own identity — which it could, before
// this existed, and so could mint a session for anybody's wallet (SDD §9.5
// says the exchange verifies a code before deriving).
type CodeVerifier interface {
	Verify(ctx context.Context, code string) (subject string, err error)
}

// OAuthProviderConfig configures the standard authorization-code exchange
// (RFC 6749 §4.1.3) followed by the provider's userinfo call that yields the
// subject. SubjectField is required and never guessed: picking a "reasonable"
// field (email, name) would let a mutable display value stand in for the
// provider's stable identity.
type OAuthProviderConfig struct {
	ClientID     string
	ClientSecret string
	TokenURL     string
	UserInfoURL  string
	// SubjectField is the userinfo field holding the stable subject id
	// (OIDC "sub", GitHub "id", …).
	SubjectField string
	RedirectURI  string
	HTTPClient   *http.Client
}

// OAuthCodeVerifier is the RFC 6749 authorization-code verifier.
type OAuthCodeVerifier struct {
	cfg    OAuthProviderConfig
	client *http.Client
}

// NewOAuthCodeVerifier validates a provider config; every field is required
// except RedirectURI and HTTPClient.
func NewOAuthCodeVerifier(cfg OAuthProviderConfig) (*OAuthCodeVerifier, error) {
	switch {
	case cfg.ClientID == "":
		return nil, errors.New("access: oauth verifier needs a client id")
	case cfg.TokenURL == "":
		return nil, errors.New("access: oauth verifier needs a token URL")
	case cfg.UserInfoURL == "":
		return nil, errors.New("access: oauth verifier needs a userinfo URL")
	case cfg.SubjectField == "":
		return nil, errors.New("access: oauth verifier needs a subject field")
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	return &OAuthCodeVerifier{cfg: cfg, client: hc}, nil
}

// Verify redeems the code at the provider's token endpoint and resolves the
// subject from the userinfo response. Any refusal, transport failure, or
// response without a non-empty subject is ErrOAuthCodeInvalid: the API turns
// that into 401 and mints nothing.
func (v *OAuthCodeVerifier) Verify(ctx context.Context, code string) (string, error) {
	if code == "" {
		return "", ErrOAuthCodeInvalid
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {v.cfg.ClientID},
		"client_secret": {v.cfg.ClientSecret},
	}
	if v.cfg.RedirectURI != "" {
		form.Set("redirect_uri", v.cfg.RedirectURI)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrOAuthCodeInvalid, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := v.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: token exchange: %v", ErrOAuthCodeInvalid, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("%w: token exchange status %d", ErrOAuthCodeInvalid, resp.StatusCode)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok); err != nil || tok.AccessToken == "" {
		return "", ErrOAuthCodeInvalid
	}

	ureq, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.UserInfoURL, nil)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrOAuthCodeInvalid, err)
	}
	ureq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	ureq.Header.Set("Accept", "application/json")
	uresp, err := v.client.Do(ureq)
	if err != nil {
		return "", fmt.Errorf("%w: userinfo: %v", ErrOAuthCodeInvalid, err)
	}
	defer uresp.Body.Close()
	if uresp.StatusCode/100 != 2 {
		return "", fmt.Errorf("%w: userinfo status %d", ErrOAuthCodeInvalid, uresp.StatusCode)
	}
	dec := json.NewDecoder(io.LimitReader(uresp.Body, 1<<20))
	dec.UseNumber()
	var info map[string]any
	if err := dec.Decode(&info); err != nil {
		return "", ErrOAuthCodeInvalid
	}
	raw, ok := info[v.cfg.SubjectField]
	if !ok {
		return "", ErrOAuthCodeInvalid
	}
	subject := ""
	switch t := raw.(type) {
	case string:
		subject = t
	case json.Number:
		subject = t.String()
	}
	if subject == "" {
		return "", ErrOAuthCodeInvalid
	}
	return subject, nil
}
