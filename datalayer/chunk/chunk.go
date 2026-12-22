// Package chunk implements Harambee's data chunking and XOR entropy packing,
// ported from the irys storage concepts to Go (SDD §6.1).
package chunk

import (
	"encoding/binary"
	"fmt"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/merkle"
	"github.com/harambeeprotocolke/core/types"
)

// Size is the fixed chunk size: 256 KB (irys ConsensusConfig::CHUNK_SIZE).
const Size = 256 * 1024

// Split divides data into 256 KB chunks. Only the last chunk may be smaller.
// The data root is the Merkle root over the BLAKE3 hash of each chunk.
func Split(data []byte) ([]types.Chunk, hash.H256, error) {
	if len(data) == 0 {
		return nil, hash.H256{}, fmt.Errorf("chunk: cannot split empty data")
	}
	chunks := make([]types.Chunk, 0, (len(data)+Size-1)/Size)
	leaves := make([]hash.H256, 0, len(chunks))

	for off := 0; off < len(data); off += Size {
		end := off + Size
		if end > len(data) {
			end = len(data)
		}
		raw := data[off:end]
		ch := types.Chunk{
			DataSize: uint64(len(data)),
			Bytes:    append([]byte(nil), raw...),
			TxOffset: uint32(off / Size),
		}
		leaves = append(leaves, hash.Sum256(raw))
		chunks = append(chunks, ch)
	}

	root := merkle.New(leaves).Root()
	// DataPath (the per-chunk Merkle proof bytes) is deferred in the vertical
	// slice: every chunk carries the data root, and the proof machinery itself
	// is exercised in the merkle package. All chunks share the same data root.
	for i := range chunks {
		chunks[i].DataRoot = root
	}
	return chunks, root, nil
}

// Entropy derives the deterministic XOR mask for a chunk position, following
// the irys heritage: entropy is a function of (owner_address, partition_hash,
// chunk_offset, chain_id) — see SDD §6.1. We use BLAKE3 as the expander;
// irys's C capacity kernel is not ported (packing is retained for entropy
// hygiene and cheap verifiability, not for PoA mining).
func Entropy(owner hash.H256, partitionHash hash.H256, offset uint64, chainID uint64, size int) []byte {
	// seed = owner(32) || partitionHash(32) || offset(8) || chainID(8)
	seed := make([]byte, 32+32+8+8)
	copy(seed[0:32], owner[:])
	copy(seed[32:64], partitionHash[:])
	binary.BigEndian.PutUint64(seed[64:72], offset)
	binary.BigEndian.PutUint64(seed[72:80], chainID)

	ent := make([]byte, size)
	// BLAKE3 counter-mode expansion: 32-byte blocks of hash(seed || blockIdx).
	// The whole 80-byte seed (including offset and chain id) feeds every block,
	// so distinct positions always produce distinct entropy.
	for i := 0; i < size; i += 32 {
		var blk [80 + 8]byte
		copy(blk[:80], seed)
		binary.BigEndian.PutUint64(blk[80:], uint64(i/32))
		h := hash.Sum256(blk[:])
		copy(ent[i:], h[:])
	}
	return ent
}

// Pack XORs a chunk with its entropy mask in place. Packing is an involution:
// Pack(Pack(x)) == x.
func Pack(ch *types.Chunk, owner hash.H256, partitionHash hash.H256, offset uint64, chainID uint64) {
	ent := Entropy(owner, partitionHash, offset, chainID, len(ch.Bytes))
	for i := range ch.Bytes {
		ch.Bytes[i] ^= ent[i]
	}
}

// Unpack reverses Pack (XOR with the same entropy). Mutates ch.Bytes in place.
func Unpack(ch *types.Chunk, owner hash.H256, partitionHash hash.H256, offset uint64, chainID uint64) {
	Pack(ch, owner, partitionHash, offset, chainID)
}
