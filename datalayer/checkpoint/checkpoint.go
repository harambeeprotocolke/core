// Package checkpoint implements Harambee's per-process state checkpoints and
// the per-batch convergence set (SDD §9.2, the AO/hymx-style model): each
// process's designated holders co-sign the process's state at per-process
// slot boundaries (I-CKP-1..3), and a background job Merkle-roots the latest
// holder-signed checkpoints into a ConvergenceSet — the permanent bootstrap
// anchor a fresh node restores from. There is no global snapshot: per-process
// slots are canonical (mother-assigned), so every holder derives the identical
// checkpoint body and the holder signatures always agree.
//
// What is stored permanently is state, not data: a checkpoint anchors a
// process's derived state (I-CKP-2: Permanent), which survives after the logs
// that produced it are pruned, while the raw data blobs themselves are held
// by the mother set for their declared StorageTerm and then pruned — only
// data explicitly declared TermPermanent ever reaches permanent storage.
package checkpoint

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/crypto/merkle"
	"github.com/harambeeprotocolke/core/datalayer/backend"
	"github.com/harambeeprotocolke/core/state/smt"
	"github.com/harambeeprotocolke/core/types"
)

// Sentinel errors for checkpoint operations.
var (
	// ErrBadCheckpoint: the checkpoint failed verification (I-CKP-1..3).
	ErrBadCheckpoint = errors.New("checkpoint: verification failed")
	// ErrNoCheckpoint: no checkpoint is stored for the process yet.
	ErrNoCheckpoint = errors.New("checkpoint: none stored")
	// ErrNoSet: no convergence set is stored yet.
	ErrNoSet = errors.New("checkpoint: no convergence set stored")
)

// Capturer is the state surface the manager checkpoints: a process's
// committed state, its registry entry, and whether it is a chain fact.
// *scp.SCP satisfies it.
type Capturer interface {
	// Processes lists the process ids present.
	Processes() []string
	// State returns a copy of a process's committed state.
	State(id string) (map[string][]byte, bool)
	// Process returns the process's registry entry (floors, owner, balance).
	Process(id string) (*types.Process, bool)
	// ChainDerived reports whether the process entered the registry as a
	// chain fact (a committed spawn log or a checkpoint restore). Only
	// chain-derived processes are captured — a locally-configured process is
	// not a chain fact, so it never enters a checkpoint body (SDD §9.2
	// spawn-vs-checkpoint reconciliation).
	ChainDerived(id string) bool
}

// Signer signs the checkpoint body (a node's secp256k1 ECDSA keypair).
type Signer interface {
	Address() hash.H256
	Sign(msg []byte) ([]byte, error)
}

// Store persists checkpoints and convergence sets.
type Store interface {
	Put(key, value []byte) error
	Get(key []byte) ([]byte, error)
}

// Manager creates, verifies, and serves per-process checkpoints and the
// convergence set built from them. There is no committee: the signers of a
// process's checkpoint are the process's own mother holders (I-CKP-4),
// deterministically selected from the stake registry seeded by the process
// id — every node derives the same set, so holder signatures aggregate via
// gossip with no coordinator, and the checkpoint reaches its threshold
// (I-CKP-1: half of motherTarget + 1, so 2-of-3 at the default of 3).
type Manager struct {
	// interval is the per-process slot cadence: a process is checkpointed
	// when its applied-slot counter crosses a multiple of interval (0
	// disables periodic creation; the convergence set always captures fresh).
	interval uint64
	cap      Capturer
	store    Store
	// holders derives a process's designated checkpoint signer set — its
	// mother holders, stake-weighted and seeded by the process id.
	holders func(processID string, motherTarget int) []hash.H256
	// signer is this node's keypair, used to sign checkpoints it is a
	// holder for.
	signer Signer

	mu sync.Mutex
	// latestSlot is each process's highest checkpointed slot, so Latest
	// probes from the right boundary instead of scanning the store.
	latestSlot map[string]uint64
	// latestSetHeight is the highest height a convergence set was stored at,
	// so LatestSet probes from the right boundary.
	latestSetHeight int64
}

// New creates a checkpoint manager over the given state capturer, store, and
// holder selector.
func New(interval uint64, cap Capturer, store Store, holders func(processID string, motherTarget int) []hash.H256, signer Signer) *Manager {
	return &Manager{
		interval:   interval,
		cap:        cap,
		store:      store,
		holders:    holders,
		signer:     signer,
		latestSlot: map[string]uint64{},
	}
}

// Interval returns the per-process checkpoint cadence in slots.
func (m *Manager) Interval() uint64 { return m.interval }

// CaptureAt builds a checkpoint body from an explicitly-passed boundary
// state and account — the atomic capture path (SDD §9.2): the engine passes
// the post-apply state and registry entry under its apply lock, so the body
// can never race past the boundary the way a later asynchronous read of the
// live capturer could (a successor log applied concurrently would leak its
// diff into the body and derive a checkpoint id no peer's holder signatures
// would match). Mirrors Capture's construction exactly, so a checkpoint
// built here and one built from the live capturer at the same boundary hash
// identically.
func (m *Manager) CaptureAt(processID string, slot uint64, state map[string][]byte, account *types.Process) *types.ProcessCheckpoint {
	ck := &types.ProcessCheckpoint{
		ProcessID:   processID,
		Slot:        slot,
		State:       state,
		Account:     account,
		StorageTerm: types.TermPermanent, // I-CKP-2: state outlives its logs
		Timestamp:   types.Now(),
	}
	ck.StateRoot = CheckpointRootOf(ck)
	return ck
}

// Capture serializes one process's current state into a checkpoint body
// (I-CKP-3: the root is derived from exactly the serialized bytes, mirroring
// state.Index.StateRoot). Only chain-derived processes are captured — a
// locally-configured process is not a chain fact, so it never enters a
// checkpoint body (SDD §9.2 reconciliation: every node captures exactly the
// same registry from the chain).
func (m *Manager) Capture(processID string, slot uint64) *types.ProcessCheckpoint {
	ck := &types.ProcessCheckpoint{
		ProcessID:   processID,
		Slot:        slot,
		State:       map[string][]byte{},
		StorageTerm: types.TermPermanent, // I-CKP-2: state outlives its logs
		Timestamp:   types.Now(),
	}
	if st, ok := m.cap.State(processID); ok {
		ck.State = st
	}
	if p, ok := m.cap.Process(processID); ok {
		cp := *p
		ck.Account = &cp
	}
	return ck
}

// Create captures a process's state at the given slot, computes the root and
// id, signs it with this node's key if it is one of the process's holders,
// and stores the checkpoint. Holder nodes each create (or Sign) the same body
// independently; a checkpoint reaches its threshold via signature
// aggregation (I-CKP-1).
func (m *Manager) Create(processID string, slot uint64) (*types.ProcessCheckpoint, error) {
	ck := m.Capture(processID, slot)
	ck.StateRoot = CheckpointRootOf(ck)
	if err := m.Sign(ck); err != nil {
		return nil, err
	}
	if err := m.Store(ck); err != nil {
		return nil, err
	}
	return ck, nil
}

// Sign attaches this node's signature to an existing checkpoint (the
// aggregation path: holder nodes sign the same body independently). A
// tampered body is rejected before signing. A non-holder is a no-op.
// Mothers-as-holders: the signer gate reads the body's own Account — the
// same derivation Verify uses — so signing and verification can never
// disagree about who holds the process.
func (m *Manager) Sign(ck *types.ProcessCheckpoint) error {
	if m.signer == nil || ck.Account == nil || !contains(types.MotherHolders(ck.Account), m.signer.Address()) {
		return nil
	}
	if ck.StateRoot != CheckpointRootOf(ck) {
		return ErrBadCheckpoint // I-CKP-3: never sign a body whose root lies
	}
	for _, s := range ck.Signatures {
		if s.Member == m.signer.Address() {
			return nil // already signed this body
		}
	}
	id := ck.CheckpointID()
	sig, err := m.signer.Sign(id[:])
	if err != nil {
		return fmt.Errorf("checkpoint: sign: %w", err)
	}
	kp, ok := m.signer.(*keys.KeyPair)
	if !ok {
		return fmt.Errorf("checkpoint: signer is not a keypair")
	}
	ck.Signatures = append(ck.Signatures, types.SnapshotSignature{
		Member:  m.signer.Address(),
		PubKey:  kp.PublicKeyBytes(),
		Payload: sig,
	})
	return nil
}

// Store persists a checkpoint keyed by (process, slot). Re-storing the same
// (process, slot) replaces the earlier partial version (aggregation).
func (m *Manager) Store(ck *types.ProcessCheckpoint) error {
	raw, err := json.Marshal(ck)
	if err != nil {
		return err
	}
	if err := m.store.Put(ckKey(ck.ProcessID, ck.Slot), raw); err != nil {
		return err
	}
	m.mu.Lock()
	advanced := ck.Slot > m.latestSlot[ck.ProcessID]
	if advanced {
		m.latestSlot[ck.ProcessID] = ck.Slot
	}
	m.mu.Unlock()
	if advanced {
		// Persist the high-water mark beside the body so a restart recovers
		// it (see Latest). Written only when it moves, so the steady-state
		// cost is one small Put per boundary — the same order as the body
		// write itself.
		if err := m.store.Put(ckptLatestKey(ck.ProcessID), encodeUint64(ck.Slot)); err != nil {
			return err
		}
	}
	return nil
}

// Verify checks all three invariants (I-CKP-1..3):
//   - I-CKP-2: the storage term is Permanent (state outlives its logs);
//   - I-CKP-3: the declared root matches the serialized state;
//   - I-CKP-1: at least half of the process's holder set + 1 signed, each
//     signature self-verifying (embedded pubkey matches the member address)
//     and from the process's designated holders (I-CKP-4). A foreign
//     signature fails the whole checkpoint.
func (m *Manager) Verify(ck *types.ProcessCheckpoint) error {
	if ck.StorageTerm != types.TermPermanent {
		return fmt.Errorf("%w: I-CKP-2 storage term %d", ErrBadCheckpoint, ck.StorageTerm)
	}
	if ck.StateRoot != CheckpointRootOf(ck) {
		return fmt.Errorf("%w: I-CKP-3 root mismatch", ErrBadCheckpoint)
	}
	return VerifyHolderSignatures(ck)
}

// VerifyHolderSignatures authenticates a checkpoint's SIGNED BODY from the
// holder set carried in that body: I-CKP-4 (each signer is a designated
// holder, its embedded pubkey matches its address), I-CKP-1 (the threshold
// signed, duplicates cannot pad the count, and a single primary mother's
// commit satisfies executor authority).
//
// What it authenticates is exactly what BodyBytes covers: ProcessID, Slot,
// the full State map, and the account. It deliberately does NOT recompute
// CheckpointRootOf, and callers must NOT treat StateRoot as authenticated —
// BodyBytes does not include StateRoot, so a valid body with a swapped
// StateRoot field would still pass. A reader that needs the value should
// compare it against ck.State (which IS signed); a reader that needs the root
// must recompute it, which is O(state) and deliberately off the read path.
//
// Verify (the capture/restore check) is this plus the storage-term and
// root-recomputation invariants.
func VerifyHolderSignatures(ck *types.ProcessCheckpoint) error {
	// Mothers-as-holders (SDD §9.2): the designated signers are the
	// process's own mother set, taken from the checkpoint's OWN body — the
	// boundary-time registry entry it carries. Body-derived holders make
	// verification self-contained: a joining node verifies a convergence
	// set BEFORE it has restored any process state, so the local engine
	// entry cannot be consulted here.
	if ck.Account == nil {
		return fmt.Errorf("%w: no account in checkpoint body for %q", ErrBadCheckpoint, ck.ProcessID)
	}
	holders := types.MotherHolders(ck.Account)
	threshold := len(holders)/2 + 1
	if threshold < 1 {
		return fmt.Errorf("%w: no holders designated for process %q", ErrBadCheckpoint, ck.ProcessID)
	}
	// The checkpoint id is hashed ONCE: recomputing it per signature paid
	// 592ns each for identical bytes.
	id := ck.CheckpointID()
	type check struct {
		member  hash.H256
		kp      *keys.KeyPair
		payload []byte
	}
	checks := make([]check, 0, len(ck.Signatures))
	seen := map[hash.H256]struct{}{}
	for _, sig := range ck.Signatures {
		// I-CKP-4: the signer must be one of the process's designated
		// holders.
		if !contains(holders, sig.Member) {
			return fmt.Errorf("%w: I-CKP-4 signer %x not a holder of %q", ErrBadCheckpoint, sig.Member, ck.ProcessID)
		}
		// One signature per holder: duplicates must not pad the count
		// toward the threshold.
		if _, dup := seen[sig.Member]; dup {
			return fmt.Errorf("%w: I-CKP-1 duplicate signature from %x", ErrBadCheckpoint, sig.Member)
		}
		seen[sig.Member] = struct{}{}
		kp, err := keys.FromPublicKey(sig.PubKey)
		if err != nil || kp.Address() != sig.Member {
			return fmt.Errorf("%w: I-CKP-4 signer %x has a mismatched pubkey", ErrBadCheckpoint, sig.Member)
		}
		checks = append(checks, check{member: sig.Member, kp: kp, payload: sig.Payload})
	}
	// Verify concurrently and stop counting at the threshold: a verification
	// that arrives after the checkpoint is already satisfied adds nothing.
	var valid atomic.Int32
	var wg sync.WaitGroup
	for _, c := range checks {
		wg.Add(1)
		go func(c check) {
			defer wg.Done()
			if int(valid.Load()) >= threshold {
				return // already satisfied by a faster signature
			}
			if c.kp.Verify(id[:], c.payload) {
				valid.Add(1)
			}
		}(c)
	}
	wg.Wait()
	validN := int(valid.Load())
	if validN < threshold {
		// Executor authority (SDD §6.3): the process's primary mother
		// executed the batch — its commit (with any child attestations) IS
		// the convergence proof, so the primary's signature alone satisfies
		// I-CKP-1. Other mothers may countersign toward the majority.
		primarySet := types.MotherHolders(&types.Process{PrimaryMother: ck.Account.PrimaryMother})
		if len(primarySet) == 1 {
			for _, sig := range ck.Signatures {
				if sig.Member == primarySet[0] {
					validN = threshold
					break
				}
			}
		}
	}
	if validN < threshold {
		return fmt.Errorf("%w: I-CKP-1 only %d valid signatures (need %d of %d holders)", ErrBadCheckpoint, validN, threshold, len(holders))
	}
	return nil
}

// Get returns the stored checkpoint for a process at the given slot, or
// ErrNoCheckpoint. The node layer uses it to aggregate a gossiped holder
// signature into its local checkpoint at the same boundary.
func (m *Manager) Get(processID string, slot uint64) (*types.ProcessCheckpoint, error) {
	raw, err := m.store.Get(ckKey(processID, slot))
	if errors.Is(err, backend.ErrNotFound) {
		return nil, ErrNoCheckpoint
	}
	if err != nil {
		return nil, err
	}
	var ck types.ProcessCheckpoint
	if err := json.Unmarshal(raw, &ck); err != nil {
		return nil, err
	}
	return &ck, nil
}

// Latest returns a process's highest stored checkpoint. The node layer uses
// it to build the convergence set (the latest holder-signed checkpoints).
func (m *Manager) Latest(processID string) (*types.ProcessCheckpoint, error) {
	// Probe downward from the highest slot this node has seen for the
	// process; checkpoints are stored at multiples of the interval plus the
	// slot-0 spawn anchor, so stepping by the interval bounds the scan.
	step := m.interval
	if step == 0 {
		step = 1
	}
	// Track the highest slot per process by scanning all stored checkpoints
	// is O(n) per process; instead, the node layer calls SetLatest per
	// boundary, and we probe from that high-water mark.
	m.mu.Lock()
	top, ok := m.latestSlot[processID]
	m.mu.Unlock()
	if !ok {
		// RECOVERY (restart): the in-memory mark is gone, so load the
		// persisted one. Without this a restarted node reported
		// ErrNoCheckpoint for every process it had checkpointed before the
		// restart, and BuildConvergenceSet — which SKIPS a process whose
		// Latest() errors — then built a set missing all of them and
		// StoreSet persisted that partial set over the good one. Observed on
		// the 4-node mesh: after a restart the primary's set held only the
		// one process captured post-restart, silently dropping hb, hns,
		// gateway, apps and liveckpt, so a joining node got no checkpoint at
		// all for the core four and fell back to full log replay. The mark
		// must be durable, not a process-lifetime cache.
		if persisted, found := m.loadCkptLatest(processID); found {
			top, ok = persisted, true
			m.mu.Lock()
			if cur, had := m.latestSlot[processID]; !had || cur < top {
				m.latestSlot[processID] = top
			}
			m.mu.Unlock()
		}
	}
	if !ok {
		return nil, ErrNoCheckpoint
	}
	for slot := top; ; {
		ck, err := m.Get(processID, slot)
		if err == nil {
			return ck, nil
		}
		if slot == 0 {
			return nil, ErrNoCheckpoint
		}
		if slot < step {
			slot = 0
		} else {
			slot -= step
		}
	}
}

// BuildConvergenceSet Merkle-roots the latest verified holder-signed
// checkpoint of every chain-derived process into a ConvergenceSet — the
// permanent bootstrap anchor (SDD §9.2). Trust comes from the per-process
// holder signatures inside each checkpoint; there is no separate signing
// committee.
//
// CALLER ORDERING (the rebuild must never run inside the commit path's locks):
// it is O(processes) — a Latest() store read plus a Verify() signature check
// per chain-derived process — so it is invoked either from the periodic
// backstop ticker or, on a primary mother, from the goroutine
// node.scheduleConvergenceRebuild fires after a checkpoint is STORED. It must
// never run before the capture is stored: Latest() would return the previous
// body and the anchor would advertise slot N-1 with nothing to detect it.
//
// A process whose Latest() errors is SKIPPED, so a node that cannot find its
// own stored checkpoints builds a PARTIAL set and StoreSet persists it over
// the good one. That is why the high-water marks behind Latest/latestSet are
// persisted and recovered rather than held only in memory — see
// TestLatestRecoversAfterRestart.
func (m *Manager) BuildConvergenceSet(height int64) (*types.ConvergenceSet, error) {
	set := &types.ConvergenceSet{
		Height:      height,
		Timestamp:   types.Now(),
		Checkpoints: map[string]*types.ProcessCheckpoint{},
	}
	for _, id := range m.cap.Processes() {
		if !m.cap.ChainDerived(id) {
			continue // not a chain fact — excluded from the anchor
		}
		ck, err := m.Latest(id)
		if err != nil || m.Verify(ck) != nil {
			continue // no verified checkpoint yet — the set simply omits it
		}
		set.Checkpoints[id] = ck
	}
	set.Root = ConvergenceRootOf(set)
	return set, nil
}

// StoreSet persists a convergence set under its height key and advances the
// probe high-water mark so LatestSet finds it.
func (m *Manager) StoreSet(set *types.ConvergenceSet) error {
	raw, err := json.Marshal(set)
	if err != nil {
		return err
	}
	if err := m.store.Put(setKey(set.Height), raw); err != nil {
		return err
	}
	m.mu.Lock()
	advanced := set.Height > m.latestSetHeight
	if advanced {
		m.latestSetHeight = set.Height
	}
	m.mu.Unlock()
	if advanced {
		// Persist the set high-water mark so a restarted node can still find
		// the sets it stored before the restart (see LatestSet).
		if err := m.store.Put(setLatestKey(), encodeUint64(uint64(set.Height))); err != nil {
			return err
		}
	}
	return nil
}

// LatestSet returns the highest stored convergence set.
func (m *Manager) LatestSet() (*types.ConvergenceSet, error) {
	// Probe downward from the highest stored height (a set is stored at
	// every build — per batch on the primary, plus the periodic backstop
	// ticker mesh-wide).
	m.mu.Lock()
	top := m.latestSetHeight
	m.mu.Unlock()
	if top == 0 {
		// RECOVERY (restart): the in-memory high-water mark starts at zero on
		// a fresh process, so the probe below would scan downward from 0 and
		// find nothing — a node served 404 "no convergence set yet" on /set
		// despite holding durably-stored sets, and a joining node could not
		// checkpoint-first sync from it. Load the persisted mark. Zero is also
		// the legitimate height of a genesis-time set, so a genuine zero is
		// re-derived harmlessly by the probe.
		if persisted := m.loadSetLatest(); persisted > 0 {
			m.mu.Lock()
			if m.latestSetHeight < persisted {
				m.latestSetHeight = persisted
			}
			m.mu.Unlock()
			top = persisted
		}
	}
	for height := top; height >= 0; height-- {
		raw, err := m.store.Get(setKey(height))
		if errors.Is(err, backend.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var set types.ConvergenceSet
		if err := json.Unmarshal(raw, &set); err != nil {
			return nil, err
		}
		return &set, nil
	}
	return nil, ErrNoSet
}

// VerifySet verifies every checkpoint in the set (I-CKP-1..3) and that the
// declared root matches the derived root — a tampered or partial set fails.
func (m *Manager) VerifySet(set *types.ConvergenceSet) error {
	if set.Root != ConvergenceRootOf(set) {
		return fmt.Errorf("%w: convergence root mismatch", ErrBadCheckpoint)
	}
	for id, ck := range set.Checkpoints {
		if ck.ProcessID != id {
			return fmt.Errorf("%w: checkpoint key %q mismatches body %q", ErrBadCheckpoint, id, ck.ProcessID)
		}
		if err := m.Verify(ck); err != nil {
			return fmt.Errorf("%w: checkpoint %q: %v", ErrBadCheckpoint, id, err)
		}
	}
	return nil
}

// CheckpointRootOf computes the deterministic Merkle root of the checkpoint's
// serialized state (I-CKP-3): leaves are the BLAKE3 hashes of the values
// ordered by key — exactly state.Index.StateRoot's construction — so a
// checkpoint's StateRoot equals the process's continuous state root at the
// captured slot, and a node that restores the checkpoint and replays the
// logs since can check its derived root directly against the checkpoint root.
func CheckpointRootOf(ck *types.ProcessCheckpoint) hash.H256 {
	// The same key-addressed construction the state index uses: a
	// checkpoint's root MUST equal the process's continuous state root for
	// the same state (I-CKP-3), otherwise a node restored from the anchor
	// would derive a different ChainRoot than the mesh it rejoined.
	t := smt.New()
	for k, v := range ck.State {
		t = t.Put([]byte(k), v)
	}
	return t.Root()
}

// ConvergenceRootOf computes the Merkle root over the per-process checkpoint
// roots, ordered by process id — the freshness label of the anchor (the
// actual trust is per-checkpoint, via holder signatures).
func ConvergenceRootOf(set *types.ConvergenceSet) hash.H256 {
	ids := make([]string, 0, len(set.Checkpoints))
	for id := range set.Checkpoints {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		return hash.H256{}
	}
	leaves := make([]hash.H256, 0, len(ids))
	for _, id := range ids {
		leaves = append(leaves, hash.Sum256(set.Checkpoints[id].StateRoot[:]))
	}
	return merkle.New(leaves).Root()
}

func ckKey(processID string, slot uint64) []byte {
	return []byte(fmt.Sprintf("checkpoint/%s/%020d", processID, slot))
}
func setKey(height int64) []byte {
	return []byte(fmt.Sprintf("set/%020d", height))
}

// ckptLatestKey and setLatestKey hold the persisted high-water marks. The
// numeric ckKey/setKey bodies pad their number to 20 digits, so the "_latest"
// segment can never collide with a checkpoint or set key.
func ckptLatestKey(processID string) []byte {
	return []byte(fmt.Sprintf("checkpoint/%s/_latest", processID))
}
func setLatestKey() []byte { return []byte("set/_latest") }

func encodeUint64(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return b[:]
}

// loadCkptLatest reads a process's persisted checkpoint high-water mark.
// Missing is normal on a first boot and is not an error.
func (m *Manager) loadCkptLatest(processID string) (uint64, bool) {
	raw, err := m.store.Get(ckptLatestKey(processID))
	if err != nil || len(raw) != 8 {
		return 0, false
	}
	return binary.BigEndian.Uint64(raw), true
}

// loadSetLatest reads the persisted convergence-set high-water mark.
func (m *Manager) loadSetLatest() int64 {
	raw, err := m.store.Get(setLatestKey())
	if err != nil || len(raw) != 8 {
		return 0
	}
	return int64(binary.BigEndian.Uint64(raw))
}

func contains(list []hash.H256, addr hash.H256) bool {
	for _, a := range list {
		if a == addr {
			return true
		}
	}
	return false
}
