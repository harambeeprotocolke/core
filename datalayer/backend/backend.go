// Package backend defines the Harambee storage backend interface and its
// implementations. BadgerDB is the primary backend (SDD DR-8); memory is used
// for tests and ephemeral nodes. RocksDB is deferred as a non-port alternate.
package backend

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	badger "github.com/dgraph-io/badger/v4"

	"github.com/harambeeprotocolke/core/sysres"
)

// ErrNotFound is returned when a key is absent from the store.
var ErrNotFound = errors.New("backend: key not found")

// Store is the key-value interface all Harambee persistence rides on:
// chunks, ledger records, and state.
type Store interface {
	// Put stores value under key (atomic per key).
	Put(key, value []byte) error
	// Get returns the value for key or ErrNotFound.
	Get(key []byte) ([]byte, error)
	// Delete removes key (no error if absent).
	Delete(key []byte) error
	// Scan iterates every key with the given byte prefix, in key order,
	// calling fn for each. It stops early when fn returns an error (which
	// is propagated). Used to rehydrate derived stores (e.g. the mempool)
	// after a restart.
	Scan(prefix []byte, fn func(key, value []byte) error) error
	// Close releases any resources.
	Close() error
}

// Memory is an in-memory Store for tests and ephemeral nodes.
type Memory struct {
	mu sync.RWMutex
	m  map[string][]byte
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{m: map[string][]byte{}}
}

// Put implements Store.
func (s *Memory) Put(key, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[string(key)] = append([]byte(nil), value...)
	return nil
}

// Get implements Store.
func (s *Memory) Get(key []byte) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.m[string(key)]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]byte(nil), v...), nil
}

// Delete implements Store.
func (s *Memory) Delete(key []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, string(key))
	return nil
}

// Scan implements Store: every key with the prefix, in sorted order.
func (s *Memory) Scan(prefix []byte, fn func(key, value []byte) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	keys := make([]string, 0, len(s.m))
	for k := range s.m {
		if strings.HasPrefix(k, string(prefix)) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := fn([]byte(k), s.m[k]); err != nil {
			return err
		}
	}
	return nil
}

// Close implements Store.
func (s *Memory) Close() error { return nil }

// Badger is the primary on-disk backend (SDD DR-8).
type Badger struct {
	db *badger.DB
}

// NewBadger opens (or creates) a BadgerDB store at dir, sized to the
// process's detected resource budget.
func NewBadger(dir string) (*Badger, error) {
	return NewBadgerWithBudget(dir, sysres.Detect().MemBytes)
}

// NewBadgerWithBudget opens (or creates) a BadgerDB store at dir, sizing its
// caches, memtables, value-log files, and compactor count from memBudget.
// Hardcoded constants would either throttle a big server or thrash (and OOM)
// a small container: budget-derived sizing does neither. On a large host the
// derived values are >= the Badger defaults; on a small one they shrink the
// cache/memtable footprint and shorten IO bursts (the 7-20s compaction
// stalls observed live on a 4-core box).
func NewBadgerWithBudget(dir string, memBudget int64) (*Badger, error) {
	if memBudget <= 0 {
		memBudget = 512 << 20
	}
	b := sysres.Budget{MemBytes: memBudget}
	opts := badger.DefaultOptions(dir)
	// Not a test; keep default compression/mmap behavior.
	opts.BlockCacheSize = b.Share(1.0/16, 16<<20, 1<<30)  // 16 MiB..1 GiB
	opts.IndexCacheSize = b.Share(1.0/64, 0, 256<<20)     // 0..256 MiB
	opts.MemTableSize = b.Share(1.0/64, 8<<20, 128<<20)   // 8..128 MiB
	opts.ValueLogFileSize = 64 << 20 // 64 MiB max vlog file
	if memBudget < 2<<30 {
		// Small boxes: fewer background compactors and memtables keep IO
		// bursts short; large hosts keep Badger's defaults.
		opts.NumCompactors = 2
		opts.NumMemtables = 2
	}
	type result struct {
		db  *badger.DB
		err error
	}
	ch := make(chan result, 1)
	go func() {
		db, err := badger.Open(opts)
		ch <- result{db: db, err: err}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	select {
	case res := <-ch:
		if res.err != nil {
			return nil, res.err
		}
		return &Badger{db: res.db}, nil
	case <-ctx.Done():
		return nil, errors.New("backend: badger open timed out")
	}
}

// Put implements Store.
func (b *Badger) Put(key, value []byte) error {
	return b.db.Update(func(txn *badger.Txn) error {
		return txn.Set(key, value)
	})
}

// Get implements Store.
func (b *Badger) Get(key []byte) ([]byte, error) {
	var val []byte
	err := b.db.View(func(txn *badger.Txn) error {
		item, err := txn.Get(key)
		if err != nil {
			if errors.Is(err, badger.ErrKeyNotFound) {
				return ErrNotFound
			}
			return err
		}
		val, err = item.ValueCopy(nil)
		return err
	})
	if err != nil {
		return nil, err
	}
	return val, nil
}

// Delete implements Store.
func (b *Badger) Delete(key []byte) error {
	return b.db.Update(func(txn *badger.Txn) error {
		return txn.Delete(key)
	})
}

// Scan implements Store: every key with the prefix, in key order.
func (b *Badger) Scan(prefix []byte, fn func(key, value []byte) error) error {
	return b.db.View(func(txn *badger.Txn) error {
		it := txn.NewIterator(badger.IteratorOptions{Prefix: prefix})
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			item := it.Item()
			if err := item.Value(func(v []byte) error {
				return fn(item.KeyCopy(nil), append([]byte(nil), v...))
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// Close implements Store.
func (b *Badger) Close() error {
	return b.db.Close()
}
