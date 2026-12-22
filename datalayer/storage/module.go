package storage

import (
	"encoding/hex"
	"fmt"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/datalayer/backend"
)

// ModuleStore persists module artifacts content-addressed (SDD §20): the
// storage key IS the artifact's hash, so storing a module returns its
// content address (moduleID) and fetching by that address returns the exact
// bytes — anyone who holds the artifact recomputes the id and matches the
// registry record (I-PKG-2). Artifacts are raw bytes (e.g. a compiled WASM
// module); the record about them lives in the registry process.
type ModuleStore struct {
	store backend.Store
}

// NewModuleStore creates a module store over a backend.
func NewModuleStore(store backend.Store) *ModuleStore {
	return &ModuleStore{store: store}
}

func moduleKey(id hash.H256) []byte {
	return []byte("module/" + hex.EncodeToString(id[:]))
}

// Store persists an artifact under its own hash and returns the content
// address. Idempotent: storing identical bytes again is a no-op that returns
// the same id.
func (m *ModuleStore) Store(bytes []byte) (hash.H256, error) {
	id := hash.Sum256(bytes)
	if err := m.store.Put(moduleKey(id), bytes); err != nil {
		return hash.H256{}, fmt.Errorf("storage: store module: %w", err)
	}
	return id, nil
}

// Fetch retrieves the artifact stored under a content address. Returns
// backend.ErrNotFound when this node does not hold it.
func (m *ModuleStore) Fetch(id hash.H256) ([]byte, error) {
	raw, err := m.store.Get(moduleKey(id))
	if err != nil {
		return nil, err
	}
	// A stored artifact must hash back to its key — the store is
	// content-addressed, so a corrupt record is detected on read.
	if got := hash.Sum256(raw); got != id {
		return nil, fmt.Errorf("storage: module %x corrupt (rehashes to %x)", id, got)
	}
	return raw, nil
}

// Has reports whether this node holds the artifact.
func (m *ModuleStore) Has(id hash.H256) bool {
	_, err := m.store.Get(moduleKey(id))
	return err == nil
}
