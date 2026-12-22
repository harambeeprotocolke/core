package network

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/harambeeprotocolke/core/config"
)

// TLSConfig holds the TLS configuration for a node.
type TLSConfig struct {
	CertFile     string
	KeyFile      string
	AutoTLS      bool
	Domain       string
	Email        string
	EnableUPnP   bool
	DuckDNSToken string
}

// ResolveTLS determines the cert/key files to use based on the config.
// Priority: explicit cert > Let's Encrypt (handled by caller via autocert).
// Returns (certFile, keyFile, acmeReady, error).
func ResolveTLS(cfg TLSConfig) (certFile, keyFile string, acmeReady bool, err error) {
	// 1. Explicit certificate.
	if cfg.CertFile != "" && cfg.KeyFile != "" {
		return cfg.CertFile, cfg.KeyFile, false, nil
	}

	// 2. Let's Encrypt auto-TLS.
	if cfg.AutoTLS && cfg.Domain != "" {
		return "", "", true, nil
	}

	// 3. Self-signed fallback.
	dir := filepath.Join(config.UserHomeDir(), ".cache", "harambee", "certs")
	certFile = filepath.Join(dir, "auto.pem")
	keyFile = filepath.Join(dir, "auto-key.pem")
	if err := generateEphemeralCert(certFile, keyFile); err != nil {
		return "", "", false, fmt.Errorf("ephemeral cert: %w", err)
	}
	return certFile, keyFile, false, nil
}

// generateEphemeralCert creates a short-lived (24h) self-signed certificate.
func generateEphemeralCert(certPath, keyPath string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("keygen: %w", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))

	localIPs := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	addrs, err := net.InterfaceAddrs()
	if err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && !ipNet.IP.IsLoopback() {
				localIPs = append(localIPs, ipNet.IP)
			}
		}
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{Organization: []string{"Harambee Protocol"}},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  localIPs,
		DNSNames:     []string{"localhost"},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("create cert: %w", err)
	}

	dir := filepath.Dir(certPath)
	_ = os.MkdirAll(dir, 0o700)

	certFile, err := os.Create(certPath)
	if err != nil {
		return err
	}
	defer certFile.Close()
	pem.Encode(certFile, &pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyFile, err := os.Create(keyPath)
	if err != nil {
		return err
	}
	defer keyFile.Close()
	pem.Encode(keyFile, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return nil
}
