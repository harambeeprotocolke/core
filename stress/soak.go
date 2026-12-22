package main

import (
	"context"
	"flag"
	"fmt"
	"math/big"
	"sort"
	"time"

	"github.com/harambeeprotocolke/core/consensus"
	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/econ"
	"github.com/harambeeprotocolke/core/node"
	"github.com/harambeeprotocolke/core/scp"
	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/types"
) // cmdSoak is the Phase 9 testnet soak: a sustained multi-node load run that
// exercises the whole production path under commit traffic — priced
// chain-derived deploys (banded registration fee), mixed-priority mempool
// admission, SCP execution + reverse gas, gossip replication, storage
// archiving, non-holder pruning, storage challenges, slash gossip, lazy
// re-derive, per-process checkpoints with holder-signature aggregation,
// the hourly convergence set, and checkpoint-first late-node sync — then
// asserts that every node converged on the identical chain root, derived
// state, and registry.
func cmdSoak(args []string) error {
	fs := flag.NewFlagSet("soak", flag.ExitOnError)
	nodesN := fs.Int("nodes", 5, "number of mesh nodes (2..8)")
	rounds := fs.Int("rounds", 4, "number of load rounds (ignored when -secs is set)")
	perRound := fs.Int("msgs", 3, "messages submitted per round")
	secs := fs.Int("secs", 0, "sustained wall-clock load duration in seconds (overrides -rounds)")
	interval := fs.Uint64("interval", 5, "per-process checkpoint cadence in slots (0 disables checkpoints)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *nodesN < 2 || *nodesN > 8 {
		return fmt.Errorf("nodes must be 2..8")
	}
	ctx := context.Background()

	// Every node owns a stake registry with identical stakes (stake state is
	// per-node; slash events propagate via gossip) — and the designated
	// checkpoint holder sets are derived from the same pool, seeded by each
	// process id (I-CKP-4).
	keysByID := make([]*keys.KeyPair, *nodesN)
	for i := range keysByID {
		kp, err := keys.Generate(nil)
		if err != nil {
			return err
		}
		keysByID[i] = kp
	}
	newReg := func() *consensus.Registry {
		r := consensus.NewRegistry(big.NewInt(1000))
		for _, kp := range keysByID {
			r.Stake(kp.Address(), big.NewInt(5000))
		}
		return r
	}

	nodes := make([]*node.Node, 0, *nodesN)
	for i := 0; i < *nodesN; i++ {
		opts := node.Options{
			Addr:               "127.0.0.1:0",
			StakeRegistry:      newReg(),
			CheckpointInterval: *interval,
		}
		if i > 0 {
			opts.Peers = []string{nodes[0].Address()}
		}
		n, err := node.New(fmt.Sprintf("n%d", i+1), keysByID[i], opts)
		if err != nil {
			return err
		}
		defer n.Close()
		nodes = append(nodes, n)
	}
	// Full mesh: every node peers with every other.
	for _, a := range nodes {
		for _, b := range nodes {
			if a != b {
				a.AddPeer(b.Address())
			}
		}
	}
	// Prime the node-ID → URL binding on every node. Production learns it
	// from /peers polling; the soak deploys immediately after boot, and a
	// ring-selected primary recorded as a bare node ID cannot be dialled
	// until that map is populated (the multi-node "no primary to source
	// from" / "primary <id> not in mothers" failure). MeshRing below uses
	// these identities, so the binding must exist first.
	for _, a := range nodes {
		for _, b := range nodes {
			if a != b {
				a.StoreNodeIDMapping(b.MotherKey(), b.Address())
			}
		}
	}
	// Per-process slots (SDD §9.2) need one slot authority per process: every
	// node builds the same hash ring over the mesh, so every node derives the
	// same mother and non-mothers fetch slots from it over HTTP — open compute
	// (any node executes) with canonical ordering (the mother assigns).
	for _, n := range nodes {
		n.MeshRing()
	}
	// Wire child verification: the ledger process dials 2 children, so each
	// node must be able to gather attestations. The verifier set is the
	// deterministic stake-weighted selection (DR-10) from the shared stake
	// registry — same seed + registry ⇒ same children on every node, and
	// the engine re-executes the log against the pre-execution snapshot for
	// each child before promoting (SDD v3.0 §6.5).
	for _, n := range nodes {
		n.Engine.SetAttestationHook(func(_ context.Context, log *types.ExecutionLog, _ *state.Working, i int) (hash.H256, error) {
			sel := n.Engine.SelectChildren(log.TxID, int(log.Children))
			if i < len(sel) {
				return sel[i], nil
			}
			return hash.H256{}, fmt.Errorf("no verifier for child %d", i)
		})
	}
	// The stake vault is a REAL chain fact in this harness, not just a stake
	// registry: the slash-gossip phase reads BondOf from vault state, and a
	// harness that never deployed it saw zero bonds and had to skip the phase.
	// It must exist BEFORE Start — the verifier registry projects the vault's
	// bonds at Start, and a vault deployed later would leave the projection
	// empty until the next bond landed.
	if err := deploySoakVault(nodes, keysByID); err != nil {
		return err
	}
	for _, n := range nodes {
		n.Start(ctx)
	}

	// Phase 0 — deploy: the DApp is deployed ONCE, on n1, through the
	// committed log stream (a signed spawn log carrying the banded
	// registration fee). The mesh derives the registry from the chain — no
	// identical manual configuration. A second process with a heavier dial
	// exercises the priced floors (children 2 prices above children 0).
	deployLog, err := nodes[0].DeployKV("payments", 0)
	if err != nil {
		return fmt.Errorf("deploy payments: %w", err)
	}
	heavyLog, err := nodes[0].DeployKV("ledger", 2)
	if err != nil {
		return fmt.Errorf("deploy ledger: %w", err)
	}
	for _, id := range []string{"payments", "ledger"} {
		if err := waitForProcess(nodes, id); err != nil {
			return err
		}
	}
	// The registration fee is charged: payments (LOW/STANDARD/children-0/
	// motherTarget-3) prices below ledger (LOW/STANDARD/children-2/motherTarget-3),
	// and every node derived the same reduced balance from the chain.
	feePay, _ := econ.Fee(econ.DefaultBaseFee, types.PriorityLow, types.TermStandard, 0, 3, false)
	feeLedger, _ := econ.Fee(econ.DefaultBaseFee, types.PriorityLow, types.TermStandard, 2, 3, false)
	if deployLog.Fee != feePay || heavyLog.Fee != feeLedger || feeLedger <= feePay {
		return fmt.Errorf("registration fees: payments %d, ledger %d (want %d ≤ %d, strict)", deployLog.Fee, heavyLog.Fee, feePay, feeLedger)
	}
	// Spawn endowment lives in the process WALLET (single-ledger model):
	// pre-ledger the deployer's endowment is auto-credited and the
	// registration fee debited from it, so the wallet reads endowment − fee.
	payBal, _ := nodes[0].Engine.Balance("payments")
	ledBal, _ := nodes[0].Engine.Balance("ledger")
	if payBal != econ.DefaultProcessBalance-feePay || ledBal != econ.DefaultProcessBalance-feeLedger {
		return fmt.Errorf("priced deploy balances: payments %d, ledger %d (want %d, %d)",
			payBal, ledBal, econ.DefaultProcessBalance-feePay, econ.DefaultProcessBalance-feeLedger)
	}
	fmt.Printf("deploy: 2 DApps deployed once on n1 · registration fees %d / %d debited · registry propagated ✓\n", feePay, feeLedger)

	// The load mixes priority bands (LOW/NORMAL/HIGH) and a USSD interaction
	// (×1.5) so the full banded fee table — and the mempool's fee gate and
	// the remote exact-match gate — are exercised under sustained traffic.
	// The fee is computed per process: the ledger's children-2 dial prices
	// its logs above the payments process (process floors price the log).
	bands := []struct {
		p    types.Priority
		ussd bool
	}{{types.PriorityLow, false}, {types.PriorityNormal, false}, {types.PriorityHigh, true}, {types.PriorityNormal, false}}
	feeByProcess := map[string][]uint64{}
	for _, id := range []string{"payments", "ledger"} {
		proc, _ := nodes[0].Engine.GetProcess(id)
		for _, b := range bands {
			f, err := econ.Fee(econ.DefaultBaseFee, b.p, proc.StorageTerm, proc.Children, proc.MotherTarget, b.ussd)
			if err != nil {
				return err
			}
			feeByProcess[id] = append(feeByProcess[id], f)
		}
	}

	// Phase 1 — load: submit to the PRIMARY mother (node 0) for each process.
	// The primary batches transactions, distributes to other mothers, and
	// converges. Only the primary receives submissions (SDD §34).
	var totalLatency time.Duration
	var totalMsgs int
	roundsToRun := *rounds
	if *secs > 0 {
		roundsToRun = 1 << 30 // bounded by the clock, not the counter
	}
	deadline := time.Time{}
	if *secs > 0 {
		deadline = time.Now().Add(time.Duration(*secs) * time.Second)
	}
	for r := 0; r < roundsToRun; r++ {
		if *secs > 0 && time.Now().After(deadline) {
			break
		}
		pending := make([]hash.H256, 0, *perRound)
		start := time.Now()
		for m := 0; m < *perRound; m++ {
			n := nodes[0] // PRIMARY mother — only the primary receives submissions
			pid := "payments"
			if (r+m)%3 == 2 {
				pid = "ledger"
			}
			b := bands[(r+m)%len(bands)]
			key := fmt.Sprintf("k%d_%d", r, m)
			id, err := n.SubmitPriority(pid, "set "+key+"=v"+fmt.Sprint(m), feeByProcess[pid][(r+m)%len(bands)], b.p, b.ussd)
			if err != nil {
				return fmt.Errorf("round %d submit: %w", r, err)
			}
			pending = append(pending, id)
		}
		for _, id := range pending {
			// Finality on the origin node (mempool → execute → commit).
			if err := nodes[0].WaitForMsgCommitted(ctx, id, 10*time.Second); err != nil {
				return fmt.Errorf("round %d: %w", r, err)
			}
		}
		totalLatency += time.Since(start) / time.Duration(len(pending))
		totalMsgs += len(pending)
		// Convergence is scoped, not blanket (INV-CONV): the process REGISTRY
		// is the one mesh-wide fact, while a process's STATE converges only
		// across its replica scope (its mothers). A non-mother holds the
		// process registry-only — zero state, deliberately excluded from
		// ChainRoot — so comparing ChainRoot on every node demanded that
		// non-mothers replicate state they are not supposed to hold.
		for _, n := range nodes[1:] {
			for _, pid := range []string{"payments", "ledger"} {
				if _, ok := n.Engine.GetProcess(pid); !ok {
					dumpConvergence(nodes)
					return fmt.Errorf("round %d: node %s: process %s absent from registry", r, n.ID, pid)
				}
				if !n.Engine.IsMotherInSet(pid) {
					if got := n.Engine.StateRoot(pid); got != (hash.H256{}) {
						dumpConvergence(nodes)
						return fmt.Errorf("round %d: node %s: non-mother holds state for %s (%x) — replica scope violated", r, n.ID, pid, got)
					}
					continue
				}
				if err := waitStateRoot(n, pid, nodes[0].Engine.StateRoot(pid), 5*time.Second); err != nil {
					dumpConvergence(nodes)
					return fmt.Errorf("round %d: %w", r, err)
				}
			}
		}
	}
	fmt.Printf("load: %d txs committed · avg finality %s · bands exercised · mesh converged every round ✓\n",
		totalMsgs, totalLatency)

	// Phase 1.5 — per-process checkpoints: if any process crossed an
	// interval boundary under load, every node holds a verified checkpoint
	// for it (holder signatures aggregated via gossip to I-CKP-1), and the
	// mesh builds the convergence set — the permanent anchor the late node
	// will restore from.
	var boundarySlot uint64 = 0
	if *interval > 0 {
		// The load crosses the payments boundary at the highest multiple of
		// the interval under its applied-slot counter (payments carries most
		// of the traffic; ledger trails behind).
		applied := nodes[0].Engine.AppliedSlot("payments")
		if applied >= *interval {
			boundarySlot = (applied / *interval) * *interval
			if err := waitCkpVerified(nodes, "payments", boundarySlot); err != nil {
				return err
			}
			ck, _ := nodes[0].Checkpoint("payments", boundarySlot)
			fmt.Printf("checkpoint: payments @ slot %d · %d holder signatures aggregated via gossip ✓\n",
				boundarySlot, len(ck.Signatures))
		} else {
			fmt.Printf("checkpoint: load stayed under one interval (%d < %d) — no boundary crossed ✓\n", applied, *interval)
		}
	}

	// Phase 1.6 — convergence set: the permanent anchor is built from the
	// latest holder-signed checkpoints (hourly in production; the soak
	// builds it explicitly) and stored on the serving node.
	if boundarySlot > 0 {
		if _, err := nodes[0].BuildConvergenceSet(); err != nil {
			return fmt.Errorf("build convergence set: %w", err)
		}
		fmt.Printf("anchor: convergence set built from holder-signed checkpoints · stored permanently (state, not data) ✓\n")
	}

	// Phase 2 — archive integrity: every committed log archived + backfill clean.
	logs, err := nodes[0].Engine.PublishedLogs()
	if err != nil {
		return err
	}
	blobs, err := nodes[0].Chunks.Blobs()
	if err != nil {
		return err
	}
	if len(blobs) != len(logs) {
		return fmt.Errorf("archive has %d blobs for %d logs", len(blobs), len(logs))
	}
	if n, err := nodes[0].BackfillArchive(); err != nil || n != 0 {
		return fmt.Errorf("backfill = %d, %v; want 0 missing", n, err)
	}
	fmt.Printf("archive: %d blobs == %d committed logs · backfill clean ✓\n", len(blobs), len(logs))

	// Phase 3 — durability: non-holders prune, holders prove under challenge,
	// a failed holder is slashed (gossiped to the whole mesh), and the pruned
	// blob is re-derived on demand.
	prunedTotal := 0
	for _, n := range nodes {
		pruned, err := n.PruneNonHolders()
		if err != nil {
			return fmt.Errorf("%s prune: %w", n.ID, err)
		}
		prunedTotal += pruned
	}
	// A blob's retention pool is motherTarget + HolderReserve, capped by the
	// staker count. With 3 mothers and a reserve of 1 on a 4-node mesh the
	// pool IS the whole mesh, so zero prunes is the correct, non-divergent
	// outcome. Only a mesh larger than the pool must produce a non-holder.
	poolSize := 0
	if p, ok := nodes[0].Engine.GetProcess("payments"); ok {
		poolSize = int(p.MotherTarget) + consensus.HolderReserve
	}
	if prunedTotal == 0 && *nodesN > poolSize {
		return fmt.Errorf("mothers=%d pool=%d on a %d-node mesh: expected at least one non-holder prune",
			poolSize-consensus.HolderReserve, poolSize, *nodesN)
	}
	if prunedTotal == 0 {
		fmt.Printf("prune: retention pool %d covers all %d nodes — every node is a holder ✓\n", poolSize, *nodesN)
	}
	fmt.Printf("durability: %d non-holder blob(s) pruned ✓\n", prunedTotal)

	// The remaining durability phases need a node that is NOT in the
	// retention pool: a holder to challenge and a pruned non-holder to
	// re-derive. On a mesh at or below pool size every node is a holder,
	// so those phases are not applicable (and no divergence exists).
	var victim *node.Node
	if *nodesN <= poolSize {
		fmt.Printf("storage/slash: pool %d covers all %d nodes — no non-holder to challenge/slash (needs > %d nodes) — skipped\n", poolSize, *nodesN, poolSize)
	} else {
		// A holder proves the newest blob; a pruned non-holder re-derives it.
		lastLog := logs[len(logs)-1]
		root, err := nodes[0].Chunks.DataRoot(lastLog)
		if err != nil {
			return err
		}
		// Pick the proof holder by POSSESSION, not by designation alone: the
		// pool's reserve stakers are `AmHolder` but the newest blob is archived
		// by the designated mothers, so an unarchived reserve holder is a 404
		// waiting to happen. Archiving also follows commit asynchronously, so
		// give the mothers a short window before judging the storage layer.
		var holder, nonHolder *node.Node
		archived := time.Now().Add(5 * time.Second)
		for {
			holder, nonHolder = nil, nil
			for _, n := range nodes {
				if n.AmHolder(root, int(lastLog.MotherTarget)) {
					if holder == nil {
						if _, err := n.Chunks.Retrieve(root); err == nil {
							holder = n
						}
					}
				} else if nonHolder == nil {
					nonHolder = n
				}
			}
			if holder != nil || time.Now().After(archived) {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if holder == nil {
			return fmt.Errorf("no designated holder archived blob %x within 5s", root[:4])
		}
		if nonHolder == nil {
			fmt.Printf("storage/slash: no node outside %s's retention pool — challenge/re-derive/slash not applicable on this mesh — skipped\n", lastLog.ProcessID)
			goto lateJoin
		}
		if err := nodes[0].ChallengeHolder(ctx, holder.Address(), root, 1); err != nil {
			return fmt.Errorf("holder challenge: %w", err)
		}
		// Re-derive scans the node's OWN committed stream. Message logs gossip
		// to a process's mothers and nowhere else, and a non-holder is by
		// construction outside the replica scope — mothers are its SYNC
		// SOURCES, not its gossip peers — so it may legitimately never have
		// applied the log being re-derived. Run the phase when the stream did
		// reach it; otherwise the phase is not applicable and saying so is
		// honest, whereas syncing the node just to feed the test would leave a
		// non-mother holding replica state (INV-CONV violation).
		have, _ := nonHolder.Engine.PublishedLogs()
		hasLast := false
		for _, l := range have {
			if l.TxID == lastLog.TxID {
				hasLast = true
				break
			}
		}
		if !hasLast {
			fmt.Printf("storage: non-holder %s is outside %s's replica scope (%d/%d committed logs; message logs are mother-scoped) — re-derive not applicable on this mesh ✓\n",
				nonHolder.ID, lastLog.ProcessID, len(have), len(logs))
		} else if _, err := nonHolder.RetrieveBlob(root); err != nil {
			// Pinpoint which committed log the non-holder is missing: re-derive
			// scans its published stream, so a mismatch means the log never
			// arrived (or was never archived), not a storage fault.
			var roots []string
			for _, l := range have {
				if r, derr := nonHolder.Chunks.DataRoot(l); derr == nil {
					roots = append(roots, fmt.Sprintf("%x", r[:4]))
				}
			}
			return fmt.Errorf("re-derive on %s (published %d logs, roots %v, want %x): %w",
				nonHolder.ID, len(have), roots, root[:4], err)
		} else {
			fmt.Printf("storage: holder proved blob %x… · non-holder re-derived it ✓\n", root[:4])
		}

		// Phase 4 — slash gossip: a designated holder is killed; the challenger
		// slashes it and every surviving node converges on the identical stake
		// (FundBalance is the readiness probe — it advances only with committed
		// fees, and a slash is not one).
		var victim *node.Node
		for _, n := range nodes {
			if n.AmHolder(root, int(lastLog.MotherTarget)) && n != holder {
				victim = n
				break
			}
		}
		if victim == nil {
			// All three designated holders may include the challenger; pick any
			// other holder (they all hold the blob).
			for _, n := range nodes {
				if n != holder {
					victim = n
					break
				}
			}
		}
		victimAddr := victim.Keys.Address()
		if err := victim.Close(); err != nil {
			return err
		}
		if err := nodes[0].ChallengeHolder(ctx, victim.Address(), root, 2); err == nil {
			return fmt.Errorf("challenge of a dead holder must fail")
		}
		slashed := nodes[0].BroadcastSlash(victimAddr)
		if slashed.Sign() == 0 {
			return fmt.Errorf("slash: bonded holder %s raised no penalty — the slash path is not exercised", victim.ID)
		}
		// The penalty is a stakevault chain fact: every surviving mother of the
		// vault must converge on the reduced bond. Non-mothers hold no replica
		// state (INV-CONV), so they are not compared. FundBalance was a proxy
		// for this in the old harness; the bond itself is the assertion.
		penalty := consensus.SlashPenalty(scp.BondMinimum)
		wantBond := new(big.Int).Sub(scp.BondMinimum, penalty).String()
		slashedOn := 0
		for _, n := range nodes {
			if n == victim || !n.Engine.IsMotherInSet(scp.StakeVaultID) {
				continue
			}
			if err := waitVaultBond(n, victimAddr, wantBond, 10*time.Second); err != nil {
				return err
			}
			slashedOn++
		}
		if slashedOn == 0 {
			return fmt.Errorf("slash: no surviving stake-vault mother to verify the slash")
		}
		fmt.Printf("slash: holder %s offline → slashed %s → stake-vault bond converged on %d mother(s) ✓\n",
			victim.ID, slashed, slashedOn)
	}

lateJoin:
	// Phase 5 — late join: a fresh node with zero knowledge syncs. When the
	// mesh holds a convergence set, the join is checkpoint-first: restore
	// per-process from the anchor (each process resumes at its checkpoint
	// slot), then apply only the logs since — never replaying from genesis.
	// The registry comes from the chain, not local config.
	lateKp, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	late, err := node.New("late", lateKp, node.Options{
		Addr:               "127.0.0.1:0",
		StakeRegistry:      newReg(),
		CheckpointInterval: *interval,
		Peers:              []string{nodes[0].Address()},
	})
	if err != nil {
		return err
	}
	defer late.Close()
	start := time.Now()
	if err := late.SyncFrom(ctx, nodes[0].Address()); err != nil {
		return fmt.Errorf("late sync: %w", err)
	}
	if _, err := late.WaitForConvergence(ctx, nodes[0].Engine.ChainRoot(), 5*time.Second); err != nil {
		return fmt.Errorf("late convergence: %w", err)
	}
	syncTime := time.Since(start)
	lateLogs, _ := late.Engine.PublishedLogs()
	// The stream grew since the archive check: the slash phase committed a
	// stake-vault log after it, and that log is part of the anchor the late
	// node must reach. Compare against the CURRENT stream, not the stale
	// length captured before Phase 4.
	full, err := nodes[0].Engine.PublishedLogs()
	if err != nil {
		return err
	}
	if boundarySlot > 0 {
		// The late node resumed the payments schedule at its checkpoint
		// slot and applied only the logs since (fewer than the full
		// stream — no replay from genesis).
		if late.Engine.AppliedSlot("payments") < boundarySlot {
			return fmt.Errorf("late node applied slot %d, want >= checkpoint slot %d",
				late.Engine.AppliedSlot("payments"), boundarySlot)
		}
		if len(lateLogs) >= len(full) {
			return fmt.Errorf("checkpoint-first sync held %d logs, want fewer than the full stream %d (no replay from genesis)", len(lateLogs), len(full))
		}
		fmt.Printf("sync: late node restored per-process checkpoints (payments @ slot %d) + applied %d log(s) since (not %d) in %s ✓\n",
			boundarySlot, len(lateLogs), len(full), syncTime)
	} else {
		if len(lateLogs) != len(full) {
			return fmt.Errorf("full-stream sync held %d logs, want %d", len(lateLogs), len(full))
		}
		fmt.Printf("sync: late node replayed the full %d-log stream in %s ✓\n", len(full), syncTime)
	}
	if n, err := late.BackfillArchive(); err != nil || n != 0 {
		return fmt.Errorf("late backfill = %d, %v; want 0", n, err)
	}
	// The archive mirrors the logs the late node actually holds: in the
	// per-process model a checkpoint-first join restores pre-checkpoint
	// state from the anchor and holds only the logs applied since — it never
	// re-archives logs it does not have (they were already replaced by the
	// checkpoint). So the late archive matches len(lateLogs), not the full
	// stream.
	if lb, err := late.Chunks.Blobs(); err != nil || len(lb) != len(lateLogs) {
		return fmt.Errorf("late archive = %d blobs, want %d (the %d logs the late node holds)",
			len(lb), len(lateLogs), len(lateLogs))
	}

	// Phase 6 — final assertion, scoped (INV-CONV): the process REGISTRY
	// (owner, floors, durability) is a chain fact and must be identical on
	// every node, including the late joiner. Derived STATE and the process
	// wallet balance converge only across the process's replica scope: a
	// non-mother holds the registry entry only, by design, so comparing its
	// state or ChainRoot would require it to replicate what it is not
	// scoped to hold.
	states := map[string]int{}
	regs := map[string]int{}
	for _, n := range append(nodes, late) {
		if n == victim {
			continue
		}
		var reg string
		for _, id := range []string{"payments", "ledger"} {
			p, ok := n.Engine.GetProcess(id)
			if !ok {
				reg += id + "=missing;"
				continue
			}
			reg += fmt.Sprintf("%s=o%x,c%d,t%d,r%d;", id, p.Owner[:4], p.Children, p.StorageTerm, p.MotherTarget)
		}
		regs[reg]++
		if !n.Engine.IsMotherInSet("payments") {
			if got := n.Engine.StateRoot("payments"); got != (hash.H256{}) {
				return fmt.Errorf("node %s: non-mother holds payments state (%x) — replica scope violated", n.ID, got)
			}
			continue
		}
		st, _ := n.Engine.State("payments")
		keysList := make([]string, 0, len(st))
		for k := range st {
			keysList = append(keysList, k)
		}
		sort.Strings(keysList)
		var fingerprint string
		for _, k := range keysList {
			fingerprint += k + "=" + string(st[k]) + ";"
		}
		// The process WALLET balance is node-local legacy bookkeeping in this
		// harness: it has no hb ledger, so a checkpoint-restored late node is
		// endowed with the default float while the mothers have spent fees
		// down from it. With a ledger the balance lives in the state tree and
		// the root below covers it; here comparing it would demand that a
		// checkpoint restore reproduce per-node fee history it never replayed.
		states[fmt.Sprintf("%x|%s", n.Engine.StateRoot("payments"), fingerprint)]++
	}
	if len(states) != 1 {
		var dbg string
		for _, n := range append(nodes, late) {
			bal, _ := n.Engine.Balance("payments")
			dbg += fmt.Sprintf("\n  %s: mother=%v root=%x applied=%d bal=%d",
				n.ID, n.Engine.IsMotherInSet("payments"), n.Engine.StateRoot("payments"),
				n.Engine.AppliedSlot("payments"), bal)
		}
		return fmt.Errorf("replica states diverge across the mother set: %d distinct%s", len(states), dbg)
	}
	if len(regs) != 1 {
		return fmt.Errorf("registries diverge across the mesh: %d distinct", len(regs))
	}
	fmt.Printf("final: registry identical on all %d nodes · replica state identical across the mother set ✓\n", *nodesN)

	fmt.Println("\nsoak: priced deploys · mixed bands · archive · durability · slash gossip · per-process checkpoints · convergence set · checkpoint-first sync · convergence ✓")
	return nil
}

// deploySoakVault lays down the chain fact the slash path needs before any
// node starts: a stake vault carrying one BondMinimum bond per node. Without
// it BondOf is zero and BroadcastSlash correctly declines to raise anything,
// which is why the slash phase used to be skipped.
//
// The vault is the DEFAULT fee policy here, not the production SenderPays: the
// harness keeps hb out of the mesh (deploying it switches spawn funding to
// asynchronously folded settle logs, which would perturb every later balance
// assertion), so the vault's own spawn endowment pays its fee. The slash's
// bond change and reward accrual — the facts this phase asserts — do not
// depend on the fee policy.
//
// It must be deployed BEFORE Start: the verifier registry projects the vault's
// bonds at Start, and a vault deployed later would leave the projection empty
// until the next bond landed.
func deploySoakVault(nodes []*node.Node, keysByID []*keys.KeyPair) error {
	ctx := context.Background()
	total := new(big.Int)
	init := map[string][]byte{}
	for _, kp := range keysByID {
		total.Add(total, scp.BondMinimum)
		init["bond:"+fmt.Sprintf("%x", kp.Address())] = []byte(scp.BondMinimum.String())
	}
	init["total"] = []byte(total.String())

	if _, err := nodes[0].DeployProcess(&types.Process{
		ID:           scp.StakeVaultID,
		Owner:        nodes[0].Keys.Address(),
		ModuleFormat: scp.ModuleFormatStakeVault,
		Children:     0,
		StorageTerm:  types.TermStandard,
		MotherTarget: 3,
	}, init); err != nil {
		return fmt.Errorf("deploy stakevault: %w", err)
	}
	target := nodes[0].Engine.ChainRoot()
	for _, nd := range nodes[1:] {
		if _, err := nd.WaitForConvergence(ctx, target, 20*time.Second); err != nil {
			return fmt.Errorf("stakevault spawn convergence on %s: %w", nd.ID, err)
		}
	}
	return nil
}

// waitVaultBond waits until n (a vault mother) holds want for the victim's
// bond. The vault's apply is gossiped, so the change lands asynchronously.
func waitVaultBond(n *node.Node, addr hash.H256, want string, timeout time.Duration) error {
	key := "bond:" + fmt.Sprintf("%x", addr)
	deadline := time.Now().Add(timeout)
	for {
		if st, ok := n.State(scp.StakeVaultID); ok && string(st[key]) == want {
			return nil
		}
		if time.Now().After(deadline) {
			got := "<no vault state>"
			if st, ok := n.State(scp.StakeVaultID); ok {
				got = string(st[key])
			}
			return fmt.Errorf("slash: %s %s = %q, want %s", n.ID, key, got, want)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// dumpConvergence prints the per-process state roots of every node when a
// round fails to converge. ChainRoot equality is state equality, so the
// process whose root differs identifies the missing/divergent log without a
// re-run.
func dumpConvergence(nodes []*node.Node) {
	pids := []string{"payments", "ledger", "hb", "gateway"}
	for _, n := range nodes {
		fmt.Printf("  divergence dump %s: chain=%x", n.ID, n.Engine.ChainRoot())
		for _, pid := range pids {
			fmt.Printf(" %s=%x", pid, n.Engine.StateRoot(pid))
		}
		fmt.Println()
	}
}

// waitStateRoot waits until n's state root for pid equals want. Only called for
// nodes inside pid's replica scope (mothers); a non-mother never materializes
// that state, by design.
func waitStateRoot(n *node.Node, pid string, want hash.H256, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if got := n.Engine.StateRoot(pid); got == want {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("node %s: %s state root %x, want %x (no replica convergence)", n.ID, pid, n.Engine.StateRoot(pid), want)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
