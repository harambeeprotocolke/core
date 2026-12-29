package types

import "github.com/harambeeprotocolke/core/crypto/hash"

// ReadReceipt is one locally-served read, recorded by the mother that served
// it. It is node-local audit evidence, not replicated state. The receipt is
// append-only per (process, epoch, mother) and chained by ReceiptRoot.
type ReadReceipt struct {
	Process      string    `json:"process"`
	Epoch        uint64    `json:"epoch"`
	Mother       string    `json:"mother"`
	Seq          uint64    `json:"seq"`
	Fee          uint64    `json:"fee"`
	KeyHash      hash.H256 `json:"key_hash"`
	ProofHash    hash.H256 `json:"proof_hash"`
	ResponseHash hash.H256 `json:"response_hash"`
	Timestamp    int64     `json:"timestamp"`
}

// ReadStatement is a mother's signed accounting statement for one epoch.
// Peers can pull it (and its receipts) to audit a settlement. Missing or
// late statements are charged the mother's full share.
type ReadStatement struct {
	Process           string    `json:"process"`
	Epoch             uint64    `json:"epoch"`
	Mother            string    `json:"mother"`
	Share             uint64    `json:"share"`
	Refill            uint64    `json:"refill"`
	Cap               uint64    `json:"cap"`
	Used              uint64    `json:"used"`
	ReadCount         uint64    `json:"read_count"`
	MaxSeq            uint64    `json:"max_seq"`
	ReceiptRoot       hash.H256 `json:"receipt_root"`
	PrevStatementHash hash.H256 `json:"prev_statement_hash"`
	PubKey            []byte    `json:"pub_key,omitempty"`
	Signature         []byte    `json:"signature,omitempty"`
}

// ReadRefillGrant is the primary mother's signed grant of additional read
// allowance to one mother for one epoch. It is a node-local record between
// mothers, not a consensus log.
type ReadRefillGrant struct {
	Process   string `json:"process"`
	Epoch     uint64 `json:"epoch"`
	Mother    string `json:"mother"`
	Amount    uint64 `json:"amount"`
	Total     uint64 `json:"total"`
	GrantedAt int64  `json:"granted_at"`
	Signature []byte `json:"signature,omitempty"`
}
