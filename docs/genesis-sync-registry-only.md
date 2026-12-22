# Genesis sync: registry-only

Status: **implemented** (2026-10-17; replica-scoped pull paths and the
running registry refresh added 2026-10-19). Supersedes the "pull the whole
stream, verify every process" boot path. Scope rule this is built on: **the
registry is the only mesh-wide thing; a process's logs and state are scoped
to that process's mothers** (`core/node/node.go`, `replicaScope`, INV-CONV).

## 1. What the boot path does today

| Step | Where | Behaviour |
| --- | --- | --- |
| Boot pull | `cli/node_cmd.go:624` | joining node calls `GenesisSync` (strict) or `GenesisSyncBestEffort` (`--no-genesis`) against `Peers()[0]` |
| Stream | `node.go:10462` `genesisSync` | `GET seed/sync` with **no process filter** — every log of every process |
| Apply | same | `ApplyCommittedLog` for every log → every node holds and executes every process's stream |
| Verify | same | `ProcessRoots` compared for all core processes except `hb`/`gateway`; a mismatch is **fatal even in best-effort** |

`handleSync` (`node.go:10737`) can already filter (`?process=`, `?resume=`,
`?after=`), and `genesisSync` deliberately ignores it. Two comments in the tree
still claim genesis sync does a filtered core-only pull (`node_cmd.go:628`,
`handleSync` body) — both are stale.

`SyncFrom` (`node.go:10949`) is the **bounded** path: fetch the peer's signed
convergence set, `VerifySet`, `Engine.Restore` (registry + per-process state from
checkpoints), then pull only logs after each checkpoint slot. It is used by
`cli/genesis.go:73/97`, `cli/deploy_hub.go:260`, `test/stressnode.go:137/157`,
`test/soak.go:371`, `test/snapshots.go:160` and the snapshot tests — but **not by
boot**.

## 2. Why it must change (live evidence, 2026-10-17 drill)

* n3/n4 are not mothers of `stakevault`; they still replayed its stream and
  aborted on `genesis sync: STATE ROOT MISMATCH for "stakevault": replayed
  b8010bca, seed has eb278073 — divergent log stream from https://172.21.0.11:8080,
  aborting`. n3 crash-looped (29 restarts) and never joined the verifier set.
* Join cost is O(mesh history), not O(1) — the 1000th node replays what every
  mother already holds.
* The divergence was never `stakevault`'s problem — it is a non-mother being
  asked to certify a state it has no authority over and no use for.

A node that mothers nothing still needs: who the processes are, who their
mothers are, and how to reach them. That is the registry. It does not need the
logs, and it must not assert a per-process root it cannot check.

## 3. Target behaviour

1. **Boot = registry sync only.** Adopt the process registry (spawn-derived
   configs + current mother sets) and the node/endpoint registry. No log replay,
   no state roots for processes this node does not mother.
2. **State = per-process, mothers only, checkpoint-first.** A node syncs state
   only for processes where it is a mother, from the existing convergence-set
   path; a full replay remains an explicit repair option.
3. **Convergence assertions are per-process.** Equality is asserted against
   *that process's* mothers, never as a whole-chain root over logs a node does
   not hold.
4. **Reads have an explicit contract** for processes the node does not mother
   (see decision D1).

## 4. Changes

1. **`GET /registry` (new; or `?registry=1` on `/sync`)** — serves the derived
   process registry: per entry `{id, module, owner, children, storage_term,
   mother_target, min_mothers, fee_policy, mothers, primary, epoch, cfg_hash}`,
   plus the chain `anchor` and a registry root. Registry facts are chain facts;
   spawn logs already flood mesh-wide (`node.go:8209`), so provenance is
   verified as they arrive rather than by replaying state.
2. **`genesisSync` → registry adoption.** Keep the anchor check; drop the log
   replay and the non-mothered `ProcessRoots` comparison. Keep the fatal check
   **only** for processes this node mothers (see 3).
3. **Mother provisioning.** For each registry process where this node is a
   mother: sync via `SyncFrom`'s checkpoint path (`fetchSet`/`VerifySet`/
   `Restore` + `?resume=<ckpt slot>`), i.e. bounded by checkpoint cadence.
   `pullProcessLogs` (`node.go:10633`) stays as the no-checkpoint fallback, but
   must resume from the node's applied slot instead of pulling the full stream
   (it currently fetches `/sync` in full and filters locally).
4. **Mother-scoped verification.** Replace the core-process `ProcessRoots`
   loop with: for each process where this node is a mother, compare its
   replayed root against the co-mothers' — the same check, scoped to the set
   that can actually disagree about it.
5. **Boot cost bound.** Assert in tests that the boot pull requests no process
   outside the mother set (see 8.2).
6. **Replica-scoped runtime pulls.** Every runtime pull is gated by
   `replicaScope` (locally configured, or named in the process's mother set;
   `core/node/node.go`): the gap healer (`gapHealTick`/`gapHealProcess`),
   the mother-notify catch-up (`pullProcessLogs`), and module artifact pulls
   (`pullMissingModules`). A registry-only placeholder or a chain-derived
   non-mother never pulls a tail — its reads forward one hop (D1). This fixes
   the live leak where the gap healer dragged every process's tail onto every
   node (all four nodes reported the same height; n2/n3/n4 healed the tails of
   processes they do not mother).
7. **Running registry refresh.** `registryRefreshLoop` pulls `/registry` from a
   peer every 60s — the registry is the one thing a non-replica may pull.
   Entries are adopted additively (a local replica always wins) and membership
   is re-asserted only for processes this node does NOT replicate: a
   placeholder's mother set is a forwarding address, not a write authority,
   while a replica's durable record and notify stream outrank any peer
   snapshot.
8. **Shared-app reads forward too.** The app-serving path
   (`appManifest` — `/apps/<name>/`, the `/hb/<name>/` app fallback, the
   root landing) reads the registry manifest key through the proof-carrying
   single-key read (`Backend.StateProof`), which on a non-replica forwards
   one hop to the apps registry's primary mother (D1); asset bytes are then
   pulled content-addressed from the registry's mothers
   (`pullAssetFromPeer`). Without this, only nodes that mother the registry
   could serve `/hb/<appname>/` — pre-scope they were served by leaked
   state.

## 5. What this does NOT change

* Process log/message/checkpoint topics stay mother-scoped (`otherMothers`,
  `node.go:8264`). Membership notifications stay addressed to the process's
  mothers; non-mothers do not converge on a process's state — their registry
  view (definitions, mother sets, reachability) refreshes via
  `registryRefreshLoop`.
* The `--full-sync` repair path and operator tooling (`SyncFrom` callers in
  `cli/genesis.go`, `cli/deploy_hub.go`, stress/soak harnesses) are unchanged:
  explicit repair can still pull whole streams; only the default boot and the
  runtime pull paths are scoped.
* The fee band stays the executing mothers' view of the floors. The hand-off
  now quotes the band it requires and the sender re-prices its own refused
  writes (`handleMempoolTransfer` / `MempoolTransfer`, test
  `node/handoff_reprice_test.go`), so a forwarder never needs the mother's
  config to complete a write.
* `hb`/`gateway` remain excluded from cross-write root checks for the same
  reason as today.
* The raw `/api/v1/state` dump stays LOCAL by design: it reports the node's
  own replica state. Cross-node reads use the forwarding surfaces —
  `/api/v1/key` (proof-carrying, O(1) with a `nodeID` hint), the URL
  pipeline, the computed `/readproc` relay, and now the shared-app manifest
  read — all of which answer from the process's mother on a non-replica.
  `/stateproof` and `/readproc` on the mesh transport are relay endpoints:
  they refuse callers that are not themselves replicas (loop prevention),
  while their client-side methods (`Node.StateProof`, `Node.ReadProcess`)
  do the forwarding.

## 6. Decisions (locked)

* **D1 — reads for non-mothered processes: (a), forward one hop.** A
  non-mothered node forwards the unsigned read to the process's primary
  mother and relays the answer — uniform client API, one extra hop, no
  client changes. Implemented: [`readIsLocal`/forward path].
* **D2 — registry snapshot trust: seed trust + spawn provenance.** Boot
  trusts the seed's registry snapshot and every entry stays backed by its
  spawn log's provenance; no registry-root signing path. Implemented:
  `registryOnly` placeholder adoption in `GenesisSync`.
* **D3 — full replay: kept, behind `--full-sync`.** Repair/debug only,
  never the default; the default boot provisions only the node's mother
  processes from their primaries. Implemented: primary-only pull
  (`settleProcessForPull`, `pullProcessStreamFrom`,
  `catchUpProcessFromNotify`).
* **D4 — checkpoint cadence: one slot.** `types.DefaultCheckpointInterval
  = 1` (`types/types.go:88`) is the default the join bound relies on;
  deployments raising `Node.Options.CheckpointInterval` lengthen a new
  mother's first sync accordingly.

## 7. Non-goals

* No new mesh-wide broadcast of process logs or membership.
* No change to the fee model, the ring, or `MotherTarget` semantics (it must
  stay `len(Mothers)`; the ring and exec-time fee checks depend on it).

## 8. Tests (RED→GREEN)

1. **`TestGenesisSyncIgnoresNonMotheredState`** — a seed whose non-mothered
   process stream is corrupt/divergent: the joiner boots and serves the
   registry. Today: fatal (`genesis_sync_test.go`
   `TestGenesisSyncVerifiesProcessRoots` pins the opposite; re-author it to the
   mother-only rule). `TestGenesisSyncRejectsCorruptSeed` stays, for a seed that
   corrupts a process the joiner does mother.
2. **`TestJoinerPullsOnlyMotherProcesses`** — the boot pull requests no process
   outside the node's mother set.
3. **`TestNewMotherSyncsFromCheckpoint`** — a node added as a mother requests
   logs from the checkpoint slot, not slot 0.
4. **`TestReadForNonMotheredProcess`** — pins D1's choice.
5. **`TestGapHealerReplicaScope`** — a non-mother node's healer sweep (and a
   direct `gapHealProcess` call) pulls nothing even when a peer is ahead; the
   same node, once in the mother set, pulls and converges.
6. **`TestRegistryRefreshKeepsNonReplicaViewFresh`** — new entries are adopted
   additively, a non-replica's membership follows the latest served registry,
   and a local replica's record is never overwritten by a peer snapshot.
7. **`TestAppManifestReadsViaProofWhenNotReplica`** (`core/access`) — a local
   state miss on the apps registry falls back to the proof-carrying
   single-key read, so `/hb/<appname>/` serves on a node that holds no
   registry state; unknown names still 404.
