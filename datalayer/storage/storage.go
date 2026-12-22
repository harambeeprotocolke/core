// Package storage fuses the irys storage layer into the SCP layer (Phase 4):
// every published execution log is persisted as XOR-entropy-packed chunks —
// the same 256 KB chunking + packing the irys layer uses — with StorageTerm
// enforcement and time-based pruning. Chunk data roots are a deterministic
// function of the log, so any node can re-derive a blob by content address.
package storage

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/merkle"
	"github.com/harambeeprotocolke/core/datalayer/backend"
	"github.com/harambeeprotocolke/core/datalayer/chunk"
	"github.com/harambeeprotocolke/core/types"
)

// ChainID identifies this chain in the packing entropy. A future multi-chain
// deployment gives each chain its own id so blobs never share an XOR mask.
const ChainID = 1

// ChunkStore persists execution logs as packed chunks over a backend store.
type ChunkStore struct {
	store backend.Store

	// idxMu serializes the blob-index read-modify-write (index → append →
	// write back). Archive calls are already serialized by the SCP write lock
	// during normal operation, but Prune and Blobs run outside consensus and
	// must not race an in-flight archive into a lost index update.
	idxMu sync.Mutex
}

// New creates a ChunkStore over the given backend.
func New(store backend.Store) *ChunkStore {
	return &ChunkStore{store: store}
}

// blobMeta is the per-blob index record.
type blobMeta struct {
	DataRoot     hash.H256         `json:"dataRoot"`
	DataSize     uint64            `json:"dataSize"`
	Chunks       int               `json:"chunks"`
	StorageTerm  types.StorageTerm `json:"storageTerm"`
	MotherTarget int               `json:"mother_target"`
	Owner        hash.H256         `json:"owner"`
	PublishedAt  int64             `json:"publishedAt"`
	ChainID      uint64            `json:"chainId"`
}

// BlobInfo is a summary of an archived blob, for stats and demos.
type BlobInfo struct {
	DataRoot     hash.H256
	DataSize     uint64
	Chunks       int
	StorageTerm  types.StorageTerm
	MotherTarget int
	Owner        hash.H256
}

func (s *ChunkStore) metaKey(root hash.H256) []byte {
	return []byte("blobmeta/" + hex.EncodeToString(root[:]))
}

func (s *ChunkStore) chunkKey(root hash.H256, offset uint64) []byte {
	return []byte("blob/" + hex.EncodeToString(root[:]) + "/" + strconv.FormatUint(offset, 10))
}

const blobIndexKey = "blobidx"

// Archive serializes the log, splits it into 256 KB chunks, XOR-packs each
// with entropy over (executor, data root, chunk offset, chain id), and stores
// the packed chunks plus a metadata record. Returns the deterministic data
// root. Idempotent: archiving an already-stored data root is a no-op.
func (s *ChunkStore) Archive(log *types.ExecutionLog) (hash.H256, error) {
	raw, err := json.Marshal(log)
	if err != nil {
		return hash.H256{}, fmt.Errorf("storage: marshal log: %w", err)
	}
	chunks, root, err := chunk.Split(raw)
	if err != nil {
		return hash.H256{}, fmt.Errorf("storage: split: %w", err)
	}

	// Idempotence: if this blob already exists, nothing to do.
	if _, err := s.store.Get(s.metaKey(root)); err == nil {
		return root, nil
	} else if err != backend.ErrNotFound {
		return hash.H256{}, err
	}

	// P3 parallelization: pack and write chunks concurrently.
	owner := log.ExecutorID
	var storeWg sync.WaitGroup
	var storeErr error
	var storeErrOnce sync.Once
	for i := range chunks {
		storeWg.Add(1)
		go func(idx int) {
			defer storeWg.Done()
			ch := &chunks[idx]
			chunk.Pack(ch, owner, root, uint64(ch.TxOffset), ChainID)
			if err := s.store.Put(s.chunkKey(root, uint64(ch.TxOffset)), ch.Bytes); err != nil {
				storeErrOnce.Do(func() { storeErr = fmt.Errorf("storage: store chunk %d: %w", idx, err) })
			}
		}(i)
	}
	storeWg.Wait()
	if storeErr != nil {
		return hash.H256{}, storeErr
	}

	meta := blobMeta{
		DataRoot:     root,
		DataSize:     uint64(len(raw)),
		Chunks:       len(chunks),
		StorageTerm:  log.StorageTerm,
		MotherTarget: int(log.MotherTarget),
		Owner:        owner,
		PublishedAt:  log.Timestamp,
		ChainID:      ChainID,
	}
	metaRaw, err := json.Marshal(meta)
	if err != nil {
		return hash.H256{}, err
	}
	if err := s.store.Put(s.metaKey(root), metaRaw); err != nil {
		return hash.H256{}, err
	}
	if err := s.appendIndex(root); err != nil {
		return hash.H256{}, err
	}
	return root, nil
}

// Retrieve unpacks the stored chunks for a data root and reassembles the
// original execution log.
func (s *ChunkStore) Retrieve(root hash.H256) (*types.ExecutionLog, error) {
	metaRaw, err := s.store.Get(s.metaKey(root))
	if err != nil {
		return nil, err
	}
	var meta blobMeta
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return nil, fmt.Errorf("storage: decode blob meta: %w", err)
	}
	raw := make([]byte, 0, meta.DataSize)
	for i := 0; i < meta.Chunks; i++ {
		off := uint64(i)
		packed, err := s.store.Get(s.chunkKey(root, off))
		if err != nil {
			return nil, fmt.Errorf("storage: chunk %d of %x: %w", i, root, err)
		}
		ch := types.Chunk{Bytes: append([]byte(nil), packed...), TxOffset: uint32(i)}
		chunk.Unpack(&ch, meta.Owner, root, off, meta.ChainID)
		raw = append(raw, ch.Bytes...)
	}
	var log types.ExecutionLog
	if err := json.Unmarshal(raw, &log); err != nil {
		return nil, fmt.Errorf("storage: decode log from chunks: %w", err)
	}
	return &log, nil
}

// Archived reports whether a blob for the given data root exists in the
// store. The backfill path uses it to find committed logs whose best-effort
// archival attempt failed.
func (s *ChunkStore) Archived(root hash.H256) (bool, error) {
	_, err := s.store.Get(s.metaKey(root))
	if err == nil {
		return true, nil
	}
	if err == backend.ErrNotFound {
		return false, nil
	}
	return false, err
}

// DataRoot derives the deterministic content address of a log's archive: the
// Merkle root of its chunked JSON. Archive stores blobs under this address,
// so the root is a pure function of the log.
func (s *ChunkStore) DataRoot(log *types.ExecutionLog) (hash.H256, error) {
	raw, err := json.Marshal(log)
	if err != nil {
		return hash.H256{}, fmt.Errorf("storage: marshal log: %w", err)
	}
	_, root, err := chunk.Split(raw)
	if err != nil {
		return hash.H256{}, fmt.Errorf("storage: split: %w", err)
	}
	return root, nil
}

// Derive reconstructs the blob for a data root from the committed log stream
// on demand: it finds the log whose deterministic data root matches (the
// root is a pure function of the log), re-archives it, and returns the
// stored log. This is the lazy re-derive path for nodes that pruned a blob
// as a non-holder — the archive is derived state, so any missing blob is
// always reconstructible from the log stream. Returns ErrNotFound when no
// committed log has the requested data root.
func (s *ChunkStore) Derive(root hash.H256, logs []*types.ExecutionLog) (*types.ExecutionLog, error) {
	for _, l := range logs {
		r, err := s.DataRoot(l)
		if err != nil {
			return nil, err
		}
		if r == root {
			if _, err := s.Archive(l); err != nil {
				return nil, fmt.Errorf("storage: derive %x: %w", root, err)
			}
			return s.Retrieve(root)
		}
	}
	return nil, backend.ErrNotFound
}

// Backfill reconciles the archive with a committed log stream: every log
// whose blob is missing (an earlier best-effort archival failed, the store
// was pruned, or the node was offline when the log committed) is re-archived
// from the log itself. Returns the number of blobs (re)archived. Idempotent:
// already-archived logs are skipped.
func (s *ChunkStore) Backfill(logs []*types.ExecutionLog) (int, error) {
	archived := 0
	for _, l := range logs {
		root, err := s.DataRoot(l)
		if err != nil {
			return archived, err
		}
		ok, err := s.Archived(root)
		if err != nil {
			return archived, err
		}
		if ok {
			continue
		}
		if _, err := s.Archive(l); err != nil {
			return archived, fmt.Errorf("storage: backfill %x: %w", root, err)
		}
		archived++
	}
	return archived, nil
}

// Blobs lists every archived blob in archive order.
func (s *ChunkStore) Blobs() ([]BlobInfo, error) {
	roots, err := s.index()
	if err != nil {
		return nil, err
	}
	out := make([]BlobInfo, 0, len(roots))
	for _, r := range roots {
		metaRaw, err := s.store.Get(s.metaKey(r))
		if err != nil {
			return nil, err
		}
		var meta blobMeta
		if err := json.Unmarshal(metaRaw, &meta); err != nil {
			return nil, err
		}
		out = append(out, BlobInfo{
			DataRoot:     meta.DataRoot,
			DataSize:     meta.DataSize,
			Chunks:       meta.Chunks,
			StorageTerm:  meta.StorageTerm,
			MotherTarget: meta.MotherTarget,
			Owner:        meta.Owner,
		})
	}
	return out, nil
}

// Challenge is a proof-of-retrievability request for a blob: prove knowledge
// of a random chunk of the blob with the given data root (SDD §6.6). The
// challenge index is a deterministic function of (root, nonce), so a
// challenger and holder always agree on which chunk is being probed.
type Challenge struct {
	Root  hash.H256 `json:"root"`
	Nonce uint64    `json:"nonce"`
}

// MerkleProof is the verification path proving a challenged chunk belongs to
// a blob's data root: the sibling hashes leaf-to-root over the padded Merkle
// tree (merkle.Verify).
type MerkleProof struct {
	Index    int         `json:"index"`
	Siblings []hash.H256 `json:"siblings"`
	Leaf     hash.H256   `json:"leaf"`
	Chunks   int         `json:"chunks"`
}

// ChallengeIndex deterministically picks the chunk a challenge probes: the
// first 8 bytes of hash(root ‖ nonce), taken modulo the blob's chunk count.
func ChallengeIndex(root hash.H256, nonce uint64, chunks int) int {
	if chunks <= 0 {
		return 0
	}
	src := make([]byte, 40)
	copy(src[:32], root[:])
	var nb [8]byte
	for i := 0; i < 8; i++ {
		nb[i] = byte(nonce >> (56 - 8*i))
	}
	copy(src[32:], nb[:])
	h := hash.Sum256(src)
	var v uint64
	for i := 0; i < 8; i++ {
		v = v<<8 | uint64(h[i])
	}
	return int(v % uint64(chunks))
}

// Prove answers a storage challenge (SDD §6.6): it returns the Merkle proof
// that the challenged chunk belongs to the blob with the given data root.
// Holders serve these; the proof verifies against the data root on any node
// without re-downloading the blob.
func (s *ChunkStore) Prove(ch Challenge) (MerkleProof, error) {
	metaRaw, err := s.store.Get(s.metaKey(ch.Root))
	if err != nil {
		return MerkleProof{}, err
	}
	var meta blobMeta
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return MerkleProof{}, fmt.Errorf("storage: decode blob meta: %w", err)
	}
	idx := ChallengeIndex(ch.Root, ch.Nonce, meta.Chunks)
	leaves, err := s.chunkLeaves(ch.Root, meta)
	if err != nil {
		return MerkleProof{}, err
	}
	tree := merkle.New(leaves)
	proof, err := tree.Proof(idx)
	if err != nil {
		return MerkleProof{}, err
	}
	return MerkleProof{
		Index:    proof.Index,
		Siblings: proof.Siblings,
		Leaf:     leaves[idx],
		Chunks:   meta.Chunks,
	}, nil
}

// VerifyChallenge checks a Merkle proof against a blob's data root: the leaf
// must hash up to the root via the proof siblings. This is the exact tree
// chunk.Split built the root from, so a proof from a holder verifies on any
// challenger without re-downloading the blob.
func VerifyChallenge(root hash.H256, proof MerkleProof) bool {
	if proof.Chunks <= 0 || proof.Index < 0 || proof.Index >= proof.Chunks {
		return false
	}
	return merkle.Verify(root, proof.Leaf, merkle.Proof{Index: proof.Index, Siblings: proof.Siblings})
}

// chunkLeaves returns the BLAKE3 hash of each stored (unpacked) chunk of a
// blob — the leaves the data-root Merkle tree was built over.
func (s *ChunkStore) chunkLeaves(root hash.H256, meta blobMeta) ([]hash.H256, error) {
	leaves := make([]hash.H256, 0, meta.Chunks)
	for i := 0; i < meta.Chunks; i++ {
		off := uint64(i)
		packed, err := s.store.Get(s.chunkKey(root, off))
		if err != nil {
			return nil, fmt.Errorf("storage: chunk %d of %x: %w", i, root, err)
		}
		ch := types.Chunk{Bytes: append([]byte(nil), packed...), TxOffset: uint32(i)}
		chunk.Unpack(&ch, meta.Owner, root, off, meta.ChainID)
		leaves = append(leaves, hash.Sum256(ch.Bytes))
	}
	return leaves, nil
}

// PruneNonHolders removes every blob this node is not a designated mother
// holder for. The archive is derived state: a non-holder can always re-derive
// a pruned blob from the committed log stream via backfill, so it only pays
// storage for the blobs the mother assignment says it must hold. amHolder is
// called with the blob's data root and its declared durability (motherTarget);
// the holder set must be derived deterministically from those. Returns the
// number of blobs pruned.
func (s *ChunkStore) PruneNonHolders(amHolder func(root hash.H256, motherTarget int) bool) (int, error) {
	s.idxMu.Lock()
	defer s.idxMu.Unlock()
	roots, err := s.indexLocked()
	if err != nil {
		return 0, err
	}
	pruned := 0
	kept := make([]hash.H256, 0, len(roots))
	for _, r := range roots {
		metaRaw, err := s.store.Get(s.metaKey(r))
		if err != nil {
			return 0, err
		}
		var meta blobMeta
		if err := json.Unmarshal(metaRaw, &meta); err != nil {
			return 0, err
		}
		if amHolder(r, int(meta.MotherTarget)) {
			kept = append(kept, r)
			continue
		}
		for i := 0; i < meta.Chunks; i++ {
			if err := s.store.Delete(s.chunkKey(r, uint64(i))); err != nil {
				return 0, err
			}
		}
		if err := s.store.Delete(s.metaKey(r)); err != nil {
			return 0, err
		}
		pruned++
	}
	if pruned > 0 {
		if err := s.writeIndexLocked(kept); err != nil {
			return 0, err
		}
	}
	return pruned, nil
}

// Prune deletes blobs whose age exceeds the retention window of their storage
// term. Permanent blobs are never pruned. Returns the number of blobs removed.
//
// The index read→rewrite is one atomic critical section under idxMu, so a
// concurrent Archive can never be silently dropped from the index by a stale
// kept-list (the lost-update the mutex guards against).
func (s *ChunkStore) Prune(now time.Time) (int, error) {
	s.idxMu.Lock()
	defer s.idxMu.Unlock()
	roots, err := s.indexLocked()
	if err != nil {
		return 0, err
	}
	removed := 0
	kept := make([]hash.H256, 0, len(roots))
	for _, r := range roots {
		metaRaw, err := s.store.Get(s.metaKey(r))
		if err != nil {
			return 0, err
		}
		var meta blobMeta
		if err := json.Unmarshal(metaRaw, &meta); err != nil {
			return 0, err
		}
		ret := retention(meta.StorageTerm)
		if ret > 0 && now.Unix()-meta.PublishedAt > int64(ret.Seconds()) {
			for i := 0; i < meta.Chunks; i++ {
				if err := s.store.Delete(s.chunkKey(r, uint64(i))); err != nil {
					return 0, err
				}
			}
			if err := s.store.Delete(s.metaKey(r)); err != nil {
				return 0, err
			}
			removed++
			continue
		}
		kept = append(kept, r)
	}
	if removed > 0 {
		if err := s.writeIndexLocked(kept); err != nil {
			return 0, err
		}
	}
	return removed, nil
}

// retention returns how long a storage term's data must be kept (0 = forever).
func retention(term types.StorageTerm) time.Duration {
	switch term {
	case types.TermEphemeral:
		return 7 * 24 * time.Hour
	case types.TermStandard:
		return 2 * 365 * 24 * time.Hour
	case types.TermExtended:
		return 10 * 365 * 24 * time.Hour
	case types.TermLongTerm:
		return 100 * 365 * 24 * time.Hour
	default:
		return 0 // TermPermanent: never pruned
	}
}

// index returns the blob roots in archive order, taking the index lock. Used
// by read-only callers (Blobs) where a stale-but-consistent snapshot is fine.
func (s *ChunkStore) index() ([]hash.H256, error) {
	s.idxMu.Lock()
	defer s.idxMu.Unlock()
	return s.indexLocked()
}

// indexLocked reads the index; the caller must hold idxMu.
func (s *ChunkStore) indexLocked() ([]hash.H256, error) {
	raw, err := s.store.Get([]byte(blobIndexKey))
	if err == backend.ErrNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []hash.H256
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// appendIndex atomically appends a root to the index (read→write under one
// lock, so concurrent Prune/Blobs cannot interleave a stale rewrite).
func (s *ChunkStore) appendIndex(root hash.H256) error {
	s.idxMu.Lock()
	defer s.idxMu.Unlock()
	roots, err := s.indexLocked()
	if err != nil {
		return err
	}
	return s.writeIndexLocked(append(roots, root))
}

func (s *ChunkStore) writeIndexLocked(roots []hash.H256) error {
	raw, err := json.Marshal(roots)
	if err != nil {
		return err
	}
	return s.store.Put([]byte(blobIndexKey), raw)
}
