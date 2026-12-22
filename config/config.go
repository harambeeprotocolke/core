// Package config is the composition root (SDD v3.0 §16): node modes, the
// Config struct every mode reads, and the immutable Genesis. Genesis rules
// (consensus, fees, fund) are fixed; changing them requires a hard fork
// (I-GEN-1).
package config

import "time"

// Mode selects which modules a node runs (SDD §1.5).
type Mode string

const (
	// ModeNode is the full node: all modules. Operators: banks, universities,
	// government.
	ModeNode Mode = "node"
	// ModeLite is the read-serving client (phone or datacenter) — post-core
	// Read Mesh (SDD §12.3).
	ModeLite Mode = "lite"
	// ModeUSSDGateway is the telecom gateway mode: authenticates sessions and
	// signs transactions on the user's behalf (SDD §12.1).
	ModeUSSDGateway Mode = "ussd-gateway"
)

// Valid reports whether m is a known node mode.
func (m Mode) Valid() bool {
	switch m {
	case ModeNode, ModeLite, ModeUSSDGateway:
		return true
	}
	return false
}

// StorageConfig selects the backend (SDD §22.1): badger is the primary,
// memory is for tests and ephemeral nodes.
type StorageConfig struct {
	Backend string // "badger" | "memory"
	Path    string
}

// SCPConfig tunes the engine (defaults in parentheses).
type SCPConfig struct {
	FallbackTimeout  time.Duration // default 30s — open compute (§6.8)
	SnapshotInterval int64         // default 10_000 — future snapshots
	PruneGrace       time.Duration // default 7 days — term expiry grace (§9.3)
}

// CacheConfig tunes a Lite node's read cache (SDD §12.3).
type CacheConfig struct {
	MaxSizeMB int           // default 50, adaptive 10–100
	TTL       time.Duration // default 10s
}

// NetworkConfig is the P2P layer (SDD §14, DR-7: HTTP gossip first).
type NetworkConfig struct {
	ListenAddr string
	Bootstrap  []string
}

// EconConfig carries the fee base and the immutable Fund share.
type EconConfig struct {
	BaseFee int64
	FundPct int // default 5 — immutable
}

// Config is the full node configuration, read by every mode.
type Config struct {
	Mode    Mode
	Storage StorageConfig
	SCP     SCPConfig
	Cache   CacheConfig
	Network NetworkConfig
	Econ    EconConfig
}

// Default returns the default configuration (the tunable defaults the SDD
// marks `default:`).
func Default() Config {
	return Config{
		Mode: ModeNode,
		Storage: StorageConfig{
			Backend: "memory",
		},
		SCP: SCPConfig{
			FallbackTimeout:  30 * time.Second,
			SnapshotInterval: 10_000,
			PruneGrace:       7 * 24 * time.Hour,
		},
		Cache: CacheConfig{
			MaxSizeMB: 50,
			TTL:       10 * time.Second,
		},
		Econ: EconConfig{
			BaseFee: 1_000_000,
			FundPct: 5,
		},
	}
}

// Genesis is the chain's immutable origin (SDD §16, I-GEN-1): validator and
// signer sets plus the fixed fee/fund rules. Changes require a hard fork.
type Genesis struct {
	// Validators are the initial full nodes (21–50 in a sovereign
	// deployment; the vertical slice uses a small mesh).
	Validators []string
	// TrustedSigners are the 3-of-5 snapshot signers (future snapshots).
	TrustedSigners []string
	// FundRules are the Self-Reliance Fund's immutable rules (5% of every
	// fee), anchored to the genesis block (I-GEN-1).
	FundRules FundRules
	// FundPct is the Self-Reliance Fund's immutable share (always 5).
	FundPct int
	// FeeBase is the protocol base fee at genesis.
	FeeBase int64
}
