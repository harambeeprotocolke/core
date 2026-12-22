package scp

import (
	"encoding/json"
	"fmt"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/merkle"
	"github.com/harambeeprotocolke/core/types"
)

// Signer signs execution logs and identifies the executor. Implemented by the
// secp256k1 ECDSA keypair wrapper; the interface keeps the SCP core decoupled from
// the concrete crypto (a migration seam if the scheme ever changes).
type Signer interface {
	// Address returns the executor's on-chain address.
	Address() hash.H256
	// PublicKeyBytes returns the raw secp256k1 ECDSA public key, embedded in every
	// log so it is self-verifying by any node.
	PublicKeyBytes() []byte
	// Sign produces an secp256k1 ECDSA signature over the given bytes.
	Sign(message []byte) ([]byte, error)
}

// signLog hashes the log body into TxID and signs it with the executor key.
// The body is computed ONCE: BodyBytes serializes the log, and computing it
// twice per commit was pure waste on the hot path.
func signLog(log *types.ExecutionLog, signer Signer) error {
	body := log.BodyBytes()
	log.TxID = hash.Sum256(body)
	sig, err := signer.Sign(body)
	if err != nil {
		return fmt.Errorf("scp: sign log: %w", err)
	}
	log.Signature = sig
	return nil
}

// applyDiff serializes the state diff onto the log.
func applyDiff(log *types.ExecutionLog, diff map[string][]byte) error {
	if len(diff) == 0 {
		log.StateDiff = []byte("{}")
		return nil
	}
	raw, err := json.Marshal(diff)
	if err != nil {
		return fmt.Errorf("scp: marshal state diff: %w", err)
	}
	log.StateDiff = raw
	return nil
}

// merkleRoot is the internal Merkle root helper used by StateRoot.
func merkleRoot(leaves []hash.H256) hash.H256 {
	return merkle.New(leaves).Root()
}
