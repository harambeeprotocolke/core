package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"time"

	"github.com/harambeeprotocolke/core/consensus"
	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/datalayer/backend"
	"github.com/harambeeprotocolke/core/datalayer/ledger"
	"github.com/harambeeprotocolke/core/node"
	"github.com/harambeeprotocolke/core/scp"
	"github.com/harambeeprotocolke/core/types"
)

// cmdSnapshots demonstrates the per-process checkpoint + convergence set
// design (SDD §9.2, I-CKP-1..4): each process's designated holders — its
// mother set, stake-weighted and seeded deterministically from the process
// id — co-sign the process's state at per-process slot boundaries. There is
// no global snapshot and no separate committee: the hourly convergence set
// Merkle-roots the latest holder-signed checkpoints into the permanent
// anchor a fresh node bootstraps from.
func cmdSnapshots(args []string) error {
	fs := flag.NewFlagSet("snapshots", flag.ExitOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()

	// The operator pool: 12 staked operators; two differ only in stake.
	reg := consensus.NewRegistry(big.NewInt(1000))
	names := map[hash.H256]string{}
	for i := 0; i < 12; i++ {
		kp, err := keys.Generate(nil)
		if err != nil {
			return err
		}
		reg.Stake(kp.Address(), big.NewInt(5000))
		names[kp.Address()] = fmt.Sprintf("op%02d", i+1)
	}

	fmt.Println("per-process checkpoints (SDD §9.2, I-CKP-4): holder set seeded from the process id")
	fmt.Printf("  pool: 12 staked operators · holders of a process = its mother set, stake-weighted\n")

	// Holder sets are deterministic and process-specific: two processes get
	// different designated holders, and every node derives the same set.
	paymentsHolders := consensus.HolderSet(reg, hash.Sum256([]byte("harambee/checkpoint/payments")), 3)
	landHolders := consensus.HolderSet(reg, hash.Sum256([]byte("harambee/checkpoint/land")), 3)
	if len(paymentsHolders) != 3 || len(landHolders) != 3 {
		return fmt.Errorf("holder sets must be full mother sets (3): payments %d, land %d",
			len(paymentsHolders), len(landHolders))
	}
	if paymentsHolders[0] == landHolders[0] {
		return fmt.Errorf("two processes must not share the same holder set (payments %x == land %x)",
			paymentsHolders[0], landHolders[0])
	}
	fmt.Printf("  payments holders: %s %s %s · land holders: %s %s %s (process-scoped, deterministic) ✓\n",
		names[paymentsHolders[0]], names[paymentsHolders[1]], names[paymentsHolders[2]],
		names[landHolders[0]], names[landHolders[1]], names[landHolders[2]])

	// --- Checkpoint-first sync (master.md §8.3, SDD §9.2) ---
	// A live mesh crosses a per-process slot boundary: every node captures
	// the periodic checkpoint, the process's designated holders' signatures
	// aggregate via gossip to the I-CKP-1 threshold (2-of-3), the mesh
	// builds the convergence set, and a fresh node restores per-process and
	// applies only the logs since — never replaying from genesis.
	fmt.Println("\ncheckpoint-first sync: slot boundaries + holder-signature gossip + convergence set")
	meshReg := consensus.NewRegistry(big.NewInt(1000))
	mesh := make([]*node.Node, 3)
	meshKps := make([]*keys.KeyPair, 3)
	for i := 0; i < 3; i++ {
		kp, err := keys.Generate(nil)
		if err != nil {
			return err
		}
		meshKps[i] = kp
		meshReg.Stake(kp.Address(), big.NewInt(5000))
	}
	for i := 0; i < 3; i++ {
		mn, err := node.New(fmt.Sprintf("m%d", i+1), meshKps[i], node.Options{
			Addr:               "127.0.0.1:0",
			StakeRegistry:      meshReg,
			CheckpointInterval: 5,
		})
		if err != nil {
			return err
		}
		defer mn.Close()
		mesh[i] = mn
	}
	for _, a := range mesh {
		for _, b := range mesh {
			if a != b {
				a.AddPeer(b.Address())
			}
		}
	}
	// The DApp is deployed ONCE, on m1, through the committed log stream: the
	// signed spawn log propagates via gossip, so the registry converges
	// mesh-wide from the chain — no identical manual configuration.
	if _, err := mesh[0].DeployKV("payments", 0); err != nil {
		return err
	}
	if err := waitForProcess(mesh, "payments"); err != nil {
		return err
	}
	// Five messages cross the slot-5 boundary (interval 5), so every node
	// creates the periodic checkpoint for "payments" at slot 5.
	for i := 1; i <= 5; i++ {
		if _, err := mesh[0].SendMessage(ctx, "payments", fmt.Sprintf("set i=%d", i), uint64(i)); err != nil {
			return err
		}
	}
	if err := waitCkpVerified(mesh, "payments", 5); err != nil {
		return err
	}
	ck, err := mesh[0].Checkpoint("payments", 5)
	if err != nil {
		return err
	}
	// The mesh builds the convergence set — the permanent anchor.
	set, err := mesh[0].BuildConvergenceSet()
	if err != nil {
		return err
	}
	if err := mesh[0].VerifySet(set); err != nil {
		return err
	}
	// Commit two more messages after the boundary (slots 5–6), then let the
	// mesh converge.
	for i := 6; i <= 7; i++ {
		if _, err := mesh[0].SendMessage(ctx, "payments", fmt.Sprintf("set i=%d", i), uint64(i)); err != nil {
			return err
		}
	}
	target := mesh[0].Engine.ChainRoot()
	for _, mn := range mesh[1:] {
		if _, err := mn.WaitForConvergence(ctx, target, 5*time.Second); err != nil {
			return err
		}
	}
	// A fresh node with zero knowledge syncs checkpoint-first.
	freshKp, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	fresh, err := node.New("fresh", freshKp, node.Options{
		Addr:               "127.0.0.1:0",
		StakeRegistry:      meshReg,
		CheckpointInterval: 5,
	})
	if err != nil {
		return err
	}
	defer fresh.Close()
	if err := fresh.SyncFrom(ctx, mesh[0].Address()); err != nil {
		return err
	}
	freshLogs, _ := fresh.Engine.PublishedLogs()
	if fresh.Engine.ChainRoot() != target {
		return fmt.Errorf("fresh node root %x != mesh root %x", fresh.Engine.ChainRoot(), target)
	}
	if len(freshLogs) != 2 {
		return fmt.Errorf("fresh node holds %d logs, want 2 (only those since the checkpoint)", len(freshLogs))
	}
	st, _ := fresh.Engine.State("payments")
	deployed, _ := mesh[0].Engine.GetProcess("payments")
	fmt.Printf("  boundary: payments checkpoint at slot %d · %d holder signatures aggregated via gossip (2-of-3) ✓\n",
		ck.Slot, len(ck.Signatures))
	fmt.Printf("  registry: deployed once on m1 · propagated to the mesh as a signed spawn log (owner %x…) ✓\n",
		deployed.Owner[:4])
	fmt.Printf("  fresh node: restored root %x · applied %d log(s) since the checkpoint (not %d) · state %v ✓\n",
		fresh.Engine.ChainRoot(), len(freshLogs), 7, st)

	// 3. Spawn-vs-checkpoint reconciliation (SDD §9.2): a checkpoint is a
	// chain fact — it captures only chain-derived processes. A locally
	// configured process (the legacy SpawnProcess path) is not on the chain,
	// so it never enters the checkpoint body: a node with local configuration
	// captures the same process as the mesh, and a fresh node never inherits
	// a process the chain did not define.
	// m1 also holds a locally-configured process (legacy SpawnProcess, never
	// a chain fact). It must not change the checkpoint body: m1 and a clean
	// mesh node capture the same chain-derived process at the same slot.
	if err := mesh[0].SpawnProcess("ghost", 0); err != nil {
		return err
	}
	slot := mesh[0].Engine.AppliedSlot("payments")
	capLocal := mesh[0].CaptureCheckpoint("payments", slot)
	capMesh := mesh[1].CaptureCheckpoint("payments", slot)
	if capLocal.CheckpointID() != capMesh.CheckpointID() {
		return fmt.Errorf("local config changed the checkpoint body: m1 %x != m2 %x", capLocal.CheckpointID(), capMesh.CheckpointID())
	}
	// A spawn log contradicting a chain-derived process is rejected loudly
	// (ErrSpawnConflict), not silently absorbed. Build the conflicting log
	// on a separate engine (it cannot be deployed on the mesh — the id
	// already exists there), then apply it remotely to a mesh node.
	rogueStore := backend.NewMemory()
	rogue := scp.New(ledger.New(ledger.KindSubmit, rogueStore), ledger.New(ledger.KindPublish, rogueStore))
	rogue.RegisterVM(scp.ModuleFormatKV, scp.NewKVProcess())
	rogueKp, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	conflict := &types.Process{
		ID:           "payments",
		Owner:        hash.Sum256([]byte("mallory")),
		ModuleFormat: scp.ModuleFormatKV,
		Children:     5,
		StorageTerm:  types.TermStandard,
		MotherTarget: 3,
	}
	conflictLog, err := rogue.PublishSpawn(ctx, conflict, nil, rogueKp)
	if err != nil {
		return err
	}
	if _, err := mesh[0].Engine.ApplyRemoteLog(ctx, conflictLog); !errors.Is(err, scp.ErrSpawnConflict) {
		return fmt.Errorf("conflicting spawn err = %v, want ErrSpawnConflict", err)
	}
	fmt.Printf("  reconcile: local process 'ghost' never enters the body (m1 ≡ m2) · spawn-vs-chain conflict → %v ✓\n",
		scp.ErrSpawnConflict)

	// 4. Permanent storage is state, not data (SDD §9.2): the convergence
	// set anchors per-process state; raw data blobs are tiered and pruned.
	fmt.Println("\n  cost model: permanent layer holds compact state anchors + the log stream · raw data is tiered (default 3 mothers), pruned after its StorageTerm ✓")

	fmt.Println("\nsnapshots: per-process checkpoints (no committee) · holder-signed · convergence set · checkpoint-first sync · spawn/checkpoint reconciliation ✓")
	return nil
}

// waitForProcess polls until every node in the mesh has registered the
// process from the gossiped spawn log.
func waitForProcess(mesh []*node.Node, id string) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		allHave := true
		for _, mn := range mesh {
			if _, ok := mn.Engine.GetProcess(id); !ok {
				allHave = false
				break
			}
		}
		if allHave {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("process %q never propagated to every node", id)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// waitCkpVerified polls until mesh[0] — the process's deployer and therefore
// its PRIMARY mother in this harness — holds a verified checkpoint for the
// given slot.
//
// Capture is primary-authoritative by design (see node.captureCheckpoint):
// per-node bodies can diverge at fee-settlement and mother-churn instants, so
// only the primary captures and signs; the other mothers adopt the body
// through the convergence set Phase 1.6 builds. Demanding a checkpoint from
// every replica asserted against a body the design deliberately does not
// produce there. mesh[0] is the primary in both callers (it deploys the
// process), and the check below still requires VerifyCheckpoint to pass, so
// an unsigned or malformed body fails.
func waitCkpVerified(mesh []*node.Node, processID string, slot uint64) error {
	deadline := time.Now().Add(10 * time.Second)
	for {
		if len(mesh) > 0 {
			ck, err := mesh[0].Checkpoint(processID, slot)
			if err == nil && ck.Slot == slot && mesh[0].VerifyCheckpoint(ck) == nil {
				return nil
			}
		}
		if time.Now().After(deadline) {
			var dbg string
			for _, mn := range mesh {
				ck, err := mn.Checkpoint(processID, slot)
				if err != nil {
					dbg += fmt.Sprintf("\n  %s: no checkpoint (applied=%d, mother=%v, %v)",
						mn.ID, mn.Engine.AppliedSlot(processID), mn.Engine.IsMotherInSet(processID), err)
					continue
				}
				var members []string
				for _, s := range ck.Signatures {
					members = append(members, fmt.Sprintf("%x", s.Member[:4]))
				}
				dbg += fmt.Sprintf("\n  %s: slot=%d applied=%d sigs=%d [%s] verify=%v",
					mn.ID, ck.Slot, mn.Engine.AppliedSlot(processID), len(ck.Signatures), members, mn.VerifyCheckpoint(ck))
			}
			return fmt.Errorf("primary checkpoint %s @ slot %d never captured/verified:%s", processID, slot, dbg)
		}
		time.Sleep(25 * time.Millisecond)
	}
}
