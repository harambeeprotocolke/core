package keys

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// LoadOrGenerate persists a node's identity keypair to keyFile (hex-encoded
// private key, mode 0600) and returns it. On first boot it generates and
// writes the key; on every later boot it loads the SAME key, so the node's
// address — and therefore its rewards, stakes, and genesis founder identity —
// survives restarts. A node whose key changes on every restart re-founds
// genesis with a different founder on every cycle; this file is the fix.
//
// The parent directory is created automatically (mode 0700). A corrupted key
// file is a hard error, not a silent regeneration: silently adopting a new
// identity would abandon the node's stake, rewards, and chain position
// without the operator ever knowing.
func LoadOrGenerate(keyFile string) (*KeyPair, error) {
	if keyFile == "" {
		return Generate(nil)
	}
	if err := os.MkdirAll(filepath.Dir(keyFile), 0o700); err != nil {
		return nil, fmt.Errorf("keys: create key dir: %w", err)
	}
	raw, err := os.ReadFile(keyFile)
	if err == nil {
		hexKey := strings.TrimSpace(string(raw))
		priv, err := hex.DecodeString(hexKey)
		if err != nil {
			return nil, fmt.Errorf("keys: %s is not valid hex — refusing to silently regenerate identity: %w", keyFile, err)
		}
		if len(priv) != PrivateKeySize {
			return nil, fmt.Errorf("keys: %s holds a %d-byte private key, but this build signs with secp256k1 (%d-byte keys) — the previous ML-DSA-44 identity cannot be converted. Mint a new key and fund its address; refusing to silently regenerate identity", keyFile, len(priv), PrivateKeySize)
		}
		kp, err := FromPrivateKey(priv)
		if err != nil {
			return nil, fmt.Errorf("keys: corrupt key file %s — refusing to silently regenerate identity: %w", keyFile, err)
		}
		return kp, nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("keys: read %s: %w", keyFile, err)
	}
	kp, err := Generate(nil)
	if err != nil {
		return nil, err
	}
	// 0600: the private key must not be world-readable.
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(kp.PrivateKeyBytes())+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("keys: write %s: %w", keyFile, err)
	}
	return kp, nil
}
