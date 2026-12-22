package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"math/big"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/harambeeprotocolke/core/consensus"
	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/node"
	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/harambee-stress/stress"
	"github.com/harambeeprotocolke/core/types"
)

// cmdStressNode runs a single node as a long-lived daemon process — the
// unit the stress harness spawns, kills, and restarts. Unlike the
// production `node` command, identity (key) and state (DB) persist on disk,
// so a churn restart keeps the same address, stake, and chain history, and
// the stress control surface (/api/v1/*) is mounted on the node's gossip
// server. Spawned only by `hb-cli stress`.
func cmdStressNode(args []string) error {
	fs := flag.NewFlagSet("stress-node", flag.ExitOnError)
	id := fs.String("id", "n0", "node id")
	addr := fs.String("addr", "127.0.0.1:0", "bind address (port 0 picks a free port)")
	keyFile := fs.String("key", "", "path to the node's ML-DSA-44 private key (hex); REQUIRED")
	dbPath := fs.String("db", "", "Badger persistence dir; empty = in-memory")
	peers := fs.String("peers", "", "comma-separated peer URLs")
	stakeList := fs.String("stake", "", "comma-separated addresses to stake (the mesh's identical registry)")
	stakeAmt := fs.Uint64("stake-amt", 5000, "amount each listed address is staked")
	checkpoint := fs.Uint64("checkpoint", 0, "per-process checkpoint cadence in slots (0 = protocol default 100)")
	heal := fs.Duration("heal", 0, "self-healing cadence (e.g. 30s; 0 off)")
	_ = fs.Parse(args)

	if *keyFile == "" {
		return fmt.Errorf("node: -key is required")
	}
	privHex, err := os.ReadFile(*keyFile)
	if err != nil {
		return fmt.Errorf("node: read key: %w", err)
	}
	priv, err := hex.DecodeString(strings.TrimSpace(string(privHex)))
	if err != nil {
		return fmt.Errorf("node: decode key: %w", err)
	}
	kp, err := keys.FromPrivateKey(priv)
	if err != nil {
		return fmt.Errorf("node: key pair: %w", err)
	}

	// Shared stake registry: every daemon has the same set of staked
	// addresses so the ring and mother assignment are deterministic.
	var reg *consensus.Registry
	if *stakeList != "" {
		reg = consensus.NewRegistry(big.NewInt(0))
		for _, s := range strings.Split(*stakeList, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			raw, err := hex.DecodeString(s)
			if err != nil {
				return fmt.Errorf("node: decode stake %q: %w", s, err)
			}
			var a hash.H256
			copy(a[:], raw)
			reg.Stake(a, new(big.Int).SetUint64(*stakeAmt))
		}
	}

	n, err := node.New(*id, kp, node.Options{
		Addr:               *addr,
		DBPath:             *dbPath,
		StakeRegistry:      reg,
		CheckpointInterval: *checkpoint,
		HealInterval:       *heal,
	})
	if err != nil {
		return fmt.Errorf("node: %w", err)
	}
	defer n.Close()
	for _, p := range strings.Split(*peers, ",") {
		if p = strings.TrimSpace(p); p != "" {
			n.AddPeer(p)
		}
	}
	// Every node derives the same mothers/children from the same ring.
	n.MeshRing()
	// Child verification (SDD v3.0 §6.5): the deterministic stake-weighted
	// verifier set — same seed + registry ⇒ same children on every node.
	n.Engine.SetAttestationHook(func(_ context.Context, l *types.ExecutionLog, _ *state.Working, i int) (hash.H256, error) {
		sel := n.Engine.SelectChildren(l.TxID, int(l.Children))
		if i < len(sel) {
			return sel[i], nil
		}
		return hash.H256{}, fmt.Errorf("node: no verifier for child %d", i)
	})

	// Control surface for the stress harness.
	stress.MountNodeAPI(n)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Opt into the sync gate: drain loop pauses until SetSynced after
	// the background sync completes. This prevents forks from processing
	// against a stale state during catch-up.
	n.EnableSyncGate()
	n.Start(ctx)
	root := n.Engine.ChainRoot()
	log.Printf("node %s: up at %s (chain %x)", *id, n.Address(), root[:4])

	// Startup sync: sync from FRIENDS first (nodes that share our
	// processes on the hash ring), then fall back to all peers. Friends
	// have the exact data we need — random peers may not.
	go func() {
		if n.Engine.Height() == 0 {
			n.SetSynced()
			return
		}
		// Phase 1: sync from friends (fast — they have our process data).
		friends := n.Friends()
		if len(friends) > 0 {
			synced := make(chan struct{}, 1)
			var once sync.Once
			doSync := func(p string) {
				sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				if err := n.SyncFrom(sctx, p); err == nil {
					select {
					case synced <- struct{}{}:
					default:
					}
					once.Do(n.SetSynced)
				}
			}
			for _, p := range friends {
				go doSync(p)
			}
			select {
			case <-synced:
			case <-time.After(5 * time.Second):
			}
		}
		// Phase 2: try all peers to catch up any logs missed during
		// the friend-sync window (friends may also have been down).
		for _, p := range n.Peers() {
			sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			if err := n.SyncFrom(sctx, p); err == nil {
				cancel()
				break
			}
			cancel()
		}
		n.SetSynced()
	}()

	<-ctx.Done()
	log.Printf("node %s: shutting down", *id)
	return nil
}
