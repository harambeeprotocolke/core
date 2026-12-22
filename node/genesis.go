// HB token genesis boot logic (SDD §22, hymx spawnToken pattern).
//
// The HB token is NOT a deployable process: it is a protocol-level
// singleton that exists in every mesh from its first chain fact. Any node
// that boots with zero peers founds a new mesh and publishes the genesis
// spawn; nodes that join later receive the identical ledger by replaying
// the chain (spawn logs carry their StateDiff, so the mint converges
// deterministically with zero trust).
//
// Core genesis set (I-GEN-2): a mesh is founded with THREE core processes —
//   hb          the native token ledger (fees settle against it from log 1)
//   hns         the name registry (every node's routing depends on it)
//   stakevault  node bonds and escrow
//
// The set is deliberately small: it is exactly the state that must be
// replicated AND is nobody's to administer. Everything else is a module
// compiled into every node, or a process a product deploys on demand.
//
// `gateway` and `apps` used to be founded here too. `apps` is gone: an app
// keeps its manifest in its own process and the hns name record points at
// it (`process:<id>`), so a second registry only duplicated state that hns
// already replicates. Meshes founded before the fold still carry the spawn
// (the VM remains registered for replay), and the read path still falls
// back to it — nothing on an existing chain changes.
//
// Any node whose chain lacks the core spawn logs cannot rebuild (rebuild:
// process "hns" not registered) and is not a valid Harambee node. Founding
// them at genesis guarantees every node — first or joining — replays the
// identical infrastructure.

package node

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/scp"
	"github.com/harambeeprotocolke/core/types"
	"github.com/harambeeprotocolke/core/wasmvm"
)

// GenesisTokenState builds the initial ledger state for a new mesh: the
// full 19.64B HB supply minted to the founding owner. Deterministic —
// the same founder always yields the same bytes, so the StateDiff carried
// in the spawn log replays identically on every node.
func GenesisTokenState(founder [32]byte) map[string][]byte {
	return scp.GenesisTokenState(founder)
}

// ── Genesis allocations (token economics) ───────────────────────────────────

// genesisAllocEntry is one entry of deploy/seeddata/genesis-allocations.json.
// Address supports special tokens: "read_pool" (the protocol Read Pool wallet
// constant) and "node" (the founding node's key — it cannot be hardcoded
// because node keys rotate per fresh chain). One entry must set
// "treasury": true; it absorbs the integer remainder so Σ balances == supply.
type genesisAllocEntry struct {
	Name     string `json:"name"`
	Address  string `json:"address"`
	BP       uint64 `json:"bp"` // basis points: 10000 = 100%, 1 = 0.01%
	Treasury bool   `json:"treasury"`
}

type genesisAllocFile struct {
	Allocations []genesisAllocEntry `json:"allocations"`
}

// loadGenesisAllocations reads the allocation config from (in order):
// HB_GENESIS_ALLOCATIONS, /apps/seeddata/genesis-allocations.json (image),
// deploy/seeddata/genesis-allocations.json (host binary). Returns ok=false
// when no config exists — callers then mint 100% to the founder (the
// historical default; keeps unit tests and bare meshes working).
func loadGenesisAllocations(founder hash.H256) ([]scp.GenesisAllocation, bool) {
	// Only an EXPLICIT operator file is used. The image ships an example
	// template, never a live allocation: a committed file would pin the same
	// founder/dex/airdrop/treasury addresses into every deployment, so
	// whoever generated those keys would control the supply by default.
	// Without HB_GENESIS_ALLOCATIONS the founding node receives 100%.
	paths := []string{}
	if p := os.Getenv("HB_GENESIS_ALLOCATIONS"); p != "" {
		paths = append(paths, p)
	}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var f genesisAllocFile
		if err := json.Unmarshal(raw, &f); err != nil || len(f.Allocations) == 0 {
			log.Printf("node: genesis allocations %s invalid: %v", p, err)
			continue
		}
		out := make([]scp.GenesisAllocation, 0, len(f.Allocations))
		ok := true
		for _, a := range f.Allocations {
			var addr hash.H256
			switch strings.ToLower(a.Address) {
			case "read_pool":
				addr = scp.ReadPoolWallet
			case "node":
				addr = founder
			default:
				b, err := hex.DecodeString(a.Address)
				if err != nil || len(b) != 32 {
					log.Printf("node: genesis allocations %s: bad address %q", p, a.Address)
					ok = false
					break
				}
				copy(addr[:], b)
			}
			if !ok {
				break
			}
			out = append(out, scp.GenesisAllocation{Address: addr, BasisPoints: a.BP, Treasury: a.Treasury})
		}
		if ok {
			log.Printf("node: genesis allocations loaded from %s (%d entries)", p, len(out))
			return out, true
		}
	}
	return nil, false
}

// coreProcessIDs and coreModuleArtifacts are derived from the genesis
// contract in genesis_contract.go — see that file for the single declaration
// of what is core.

// coreModuleFormat returns the module format a core process runs on: the
// shared wasm runtime for artifact-backed core processes, otherwise the
// caller's native format.
func coreModuleFormat(id, native string) string {
	if _, ok := coreModuleArtifacts[id]; ok {
		return wasmvm.ModuleFormatWasm
	}
	return native
}

// embeddedByHash indexes the embedded core artifacts by content hash, built
// once.
//
// Genesis pins a core spawn's ModuleID to hash(embedded bytes), but those
// bytes are never PUSHED to the content-addressed module store — they ship
// inside this binary. Without this index the resolver would look the hash up
// in a store that never received it and report "module unavailable", so the
// registry's own messages would admit and then die at exec. A process founded
// from an embed is therefore served from the embed; only artifacts a peer
// actually uploaded go to the store.
var (
	embeddedByHashOnce sync.Once
	embeddedByHash     map[hash.H256][]byte
)

// embeddedArtifact returns the embedded bytes whose hash is id, or nil.
func embeddedArtifact(id hash.H256) []byte {
	embeddedByHashOnce.Do(func() {
		embeddedByHash = make(map[hash.H256][]byte, len(coreModuleArtifacts)+1)
		for _, artifact := range coreModuleArtifacts {
			b := artifact()
			embeddedByHash[hash.Sum256(b)] = b
		}
		// The KV default ships too, and a process MAY have its hash
		// published rather than left zero.
		if kv := wasmvm.KVModuleBytes(); len(kv) > 0 {
			embeddedByHash[hash.Sum256(kv)] = kv
		}
	})
	return embeddedByHash[id]
}

// EnsureCoreGenesis boot-straps the core process set exactly once per mesh
// (idempotent per process):
//
//   - Process present (this node founded earlier, or pulled it via sync):
//     no-op for that process.
//   - No peers and process missing: this node FOUNDS a new mesh — it
//     publishes the spawn through the normal chain path. The token mints
//     19.64B HB to the founder; every core process is then renounced
//     ("setowner nil") so no one can ever mint or administrate it.
//
// Peers but process missing: the chain has not delivered genesis yet
// (sync in flight). We wait briefly; if it still has not arrived the
// node ABORTS — a joining node must not fork a new chain.
//
// The core processes auto-scale like any other (Min 3 / Max 32 mothers).
// Fee settlement itself is never queued anywhere — it is a deterministic
// rule applied when any log commits.
func (n *Node) EnsureCoreGenesis() error {
	for _, e := range coreGenesisContract {
		if err := n.ensureCoreProcess(e.ID, e.NativeFormat, e.WithMint); err != nil {
			return err
		}
	}
	// Boot assertion: the chain must actually carry the set this build
	// declares. Without it a node happily serves a mesh it cannot rebuild.
	return n.VerifyCoreContract()
}

// EnsureGenesisToken is the legacy entry point (kept for callers/tests that
// only care about the token): it founds the full core set — the token alone
// is not a valid mesh, since rebuild requires the hns/gateway spawn logs.
func (n *Node) EnsureGenesisToken() error {
	return n.EnsureCoreGenesis()
}

// ensureCoreProcess founds one core process if the chain lacks it. withMint
// applies the deterministic 19.64B HB genesis state (token only). After the
// spawn, ownership is renounced so the process is immutable infrastructure.
func (n *Node) ensureCoreProcess(id, format string, withMint bool) error {
	if _, ok := n.Engine.GetProcess(id); ok {
		return nil // already present — idempotent
	}

	// Operator gate: on a strict-genesis deployment a node may not found. It
	// must join the existing mesh, so a partition cannot mint a second hns.
	if err := genesisFoundingAllowed(); err != nil {
		return err
	}

	// Joining node: give pull-sync a window to deliver the chain (the
	// core spawns are the mesh's first logs, so they arrive first).
	if len(n.Peers()) > 0 {
		for i := 0; i < 30; i++ {
			if _, ok := n.Engine.GetProcess(id); ok {
				log.Printf("node %s: core process %q received from chain — ledger synced", n.ID, id)
				return nil
			}
			select {
			case <-time.After(time.Second):
			}
		}
		log.Printf("node %s: core process %q not delivered by peers after 30s — aborting (sync failed)", n.ID, id)
		return fmt.Errorf("node %s: core process %q not delivered by peers after 30s — sync failed", n.ID, id)
	}
	return n.foundCoreProcess(id, format, withMint)
}

// FoundCoreProcesses publishes the core processes (hb, hns, gateway,
// stakevault) through the normal chain path — as an EXPLICIT deployment, not an
// implicit boot side-effect (no-genesis mesh, SDD §9.2 equal peers). The
// caller is the designated founder for this boot; after the spawn logs
// gossip out, no node has a privileged role. Idempotent: a process already
// registered (or already delivered from the chain) is skipped.
func (n *Node) FoundCoreProcesses() error {
	for _, e := range coreGenesisContract {
		if err := n.foundCoreProcess(e.ID, e.NativeFormat, e.WithMint); err != nil {
			return err
		}
	}
	return n.VerifyCoreContract()
}

// foundCoreProcess unconditionally deploys one core process (the spawn is
// the chain fact; ownership is renounced immediately after). Caller is the
// designated founder — no peer-wait, no peer-branching.
func (n *Node) foundCoreProcess(id, format string, withMint bool) error {
	if _, ok := n.Engine.GetProcess(id); ok {
		return nil // already present — idempotent
	}
	founder := n.Keys.Address()
	proc := &types.Process{
		ID:            id,
		Name:          id,
		Owner:         founder,
		ModuleFormat:  coreModuleFormat(id, format),
		Children:      0,
		StorageTerm:   types.TermStandard,
		MotherTarget:  1, // corrected by DeployProcess to len(Mothers); n=1 at founding
		Mothers:       []string{n.motherKey()},
		PrimaryMother: n.motherKey(),
		// Auto-scale core infrastructure like any process: growth is
		// demand-driven, 1s check cadence / 3s cooldown (protocol defaults).
		// Founding a mesh needs ONE mother — the founder — and every one
		// beyond that is added when use justifies it, by a node that has
		// bonded.
		//
		// DefaultCoreMinMothers (3) is the declared MINIMUM: the autoscaler
		// grows a core process to three as soon as two more bonded, live
		// nodes are online — no mempool demand needed — and never shrinks
		// it below three. An app declares DefaultMinMothers (1), so its set
		// is already at its minimum and growth stays purely demand-driven,
		// which is what keeps an unused app cheap.
		AutoScale:          true,
		MinMothers:         types.DefaultCoreMinMothers,
		MaxMothers:         32,
		ScaleUpThreshold:   50,
		ScaleDownThreshold: 5,
		ScaleCooldownSec:   3,
		ScaleCost:          1_000_000_000_000_000, // 0.001 HB per scale event
	}
	// Pin the artifact: the spawn commits the hash of the bytes THIS build
	// embeds, so every founding node names the identical module and the
	// registry's behavior is a chain fact, not a local build detail
	// (I-PKG-2). The resolver serves these same bytes at exec.
	if artifact, ok := coreModuleArtifacts[id]; ok {
		bytes := artifact()
		h := hash.Sum256(bytes)
		proc.ModuleID = h
		// Also publish the bytes to the content-addressed store. They ship
		// in the binary, so every node can already execute them — but a node
		// running a DIFFERENT build has no matching embed and can only get
		// them from a peer. Storing them here is what makes the pinned module
		// id resolvable mesh-wide across builds instead of an exec-time
		// "module unavailable" after an upgrade.
		if stored, err := n.StoreModule(bytes); err != nil {
			log.Printf("node %s: WARNING could not store embedded module for %q: %v", n.ID, id, err)
		} else if stored != h {
			log.Printf("node %s: WARNING stored module for %q hashes to %x, embed hashes to %x", n.ID, id, stored[:8], h[:8])
		}
		log.Printf("node %s: founding core process %q on embedded module %x", n.ID, id, h[:8])
	}

	var init stateFn
	if withMint {
		if id == scp.GenesisTokenID {
			if allocs, ok := loadGenesisAllocations(founder); ok {
				init = func(_ [32]byte) map[string][]byte {
					st, err := scp.GenesisTokenStateWithAllocations(allocs)
					if err != nil {
						log.Printf("node %s: genesis allocations invalid (%v) — minting 100%% to founder", n.ID, err)
						return scp.GenesisTokenState(founder)
					}
					return st
				}
				log.Printf("node %s: ⛓️ founding new mesh — publishing HB genesis with %d-way allocation split", n.ID, len(allocs))
			} else {
				init = func(founder [32]byte) map[string][]byte { return scp.GenesisTokenState(founder) }
				log.Printf("node %s: ⛓️ founding new mesh — publishing HB genesis (19.64B HB minted to founder %x)", n.ID, founder[:8])
			}
		} else {
			init = func(founder [32]byte) map[string][]byte { return scp.GenesisTokenState(founder) }
			log.Printf("node %s: ⛓️ founding core process %q", n.ID, id)
		}
	} else {
		log.Printf("node %s: ⛓️ founding core process %q", n.ID, id)
	}
	if _, err := n.DeployProcess(proc, genesisStateOrNil(init, founder)); err != nil {
		return fmt.Errorf("genesis spawn %s: %w", id, err)
	}

	// Management messages (fee-free chain facts, signed by the founder who
	// is still the owner at this point): pin the fee policy FIRST, then
	// renounce the admin forever.
	mgmt := func(data string, nonce uint64) error {
		msg := types.Message{
			ProcessID: id,
			From:      founder,
			Action:    "kv",
			Data:      []byte(data),
			Nonce:     nonce,
			Priority:  types.PriorityNormal,
			Timestamp: types.Now(),
		}
		msg.DeclaredKeys = n.Engine.DeclareKeys(msg)
		msg.ID = types.NewMessageIDFull(msg.From, id, "kv", msg.Data, msg.Nonce, msg.Priority, msg.USSD, nil, msg.DeclaredKeys, msg.Children)
		sig, err := n.Keys.Sign(msg.MessageBodyBytes())
		if err != nil {
			return fmt.Errorf("genesis sign %s %s: %w", data, id, err)
		}
		msg.Signature = sig
		if _, err := n.Engine.SendMessage(context.Background(), msg, n.Keys); err != nil {
			return fmt.Errorf("genesis %s %s: %w", data, id, err)
		}
		return nil
	}

	// D6: pin each core process's fee policy before renouncing. hb charges
	// its SENDERS — OwnerPays would drain the token process's 10 HB float
	// and freeze every transfer once it hit zero. The other core processes
	// reverse-gas from their own wallets (the default; pinned explicitly so
	// core economics cannot drift if the default ever flips).
	// SenderPays for hb and for the stake vault. For the vault it is not
	// cosmetic: its wallet is the escrow backing Σ bal + Σ bond + Σ
	// reward, so an OwnerPays debit would drain exactly the balance the
	// bonds stand on — and those node-local debits race the replicated
	// transfer diffs, so no assertion could pin the drift. Whichever
	// model, the honest rule is that whoever submits pays.
	if id == scp.GenesisTokenID || id == scp.StakeVaultID {
		if err := mgmt("setfeepolicy sender", 1); err != nil {
			return err
		}
	} else if err := mgmt("setfeepolicy owner", 1); err != nil {
		return err
	}

	// Renounce ownership immediately: core infrastructure is frozen forever
	// (the token can never mint; hns/gateway can never be administrated).
	// This is a management command (fee-free, registry write) committed
	// through the normal chain path.
	if err := mgmt("setowner nil", 2); err != nil {
		return err
	}
	if id == scp.GenesisTokenID {
		log.Printf("node %s: HB genesis complete — owner renounced, 19.64B HB supply frozen", n.ID)
	} else {
		log.Printf("node %s: core process %q founded — owner renounced", n.ID, id)
	}
	return nil
}

// stateFn builds a process's deterministic genesis state.
type stateFn func(founder [32]byte) map[string][]byte

// genesisStateOrNil adapts a stateFn to DeployProcess's nil-or-state
// argument (most core processes spawn with empty state; only the token
// mints).
func genesisStateOrNil(fn stateFn, founder [32]byte) map[string][]byte {
	if fn == nil {
		return nil
	}
	return fn(founder)
}
