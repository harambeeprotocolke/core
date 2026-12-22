package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/harambeeprotocolke/harambee-stress/stress"
)

// cmdStress drives a full stress run against real node daemon processes:
// sustained multi-node load with latency percentiles, fault-injection churn
// (SIGKILL + restart), storage pressure via heal loops, memory tracking, and
// the strict zero-loss + full-convergence gate.
func cmdStress(args []string) error {
	fs := flag.NewFlagSet("stress", flag.ExitOnError)
	bin := fs.String("bin", "", "path to the hb-cli binary (default: this binary)")
	workdir := fs.String("workdir", filepath.Join(os.TempDir(), "hb-stress"), "directory for keys, DBs, and logs")
	nodesN := fs.Int("nodes", 4, "mesh size (daemon processes)")
	basePort := fs.Int("base-port", 18090, "first daemon HTTP port")
	stakeAmt := fs.Uint64("stake", 5000, "amount each node stakes")
	checkpoint := fs.Uint64("checkpoint", 20, "per-process checkpoint cadence in slots")
	heal := fs.Duration("heal", 30*time.Second, "self-healing cadence (0 off)")
	memEvery := fs.Duration("mem-every", 2*time.Second, "memory sampling cadence")
	procs := fs.Int("procs", 3, "processes to deploy (children cycle 0/1/2)")
	workers := fs.Int("workers", 8, "concurrent submitters")
	secs := fs.Int("secs", 600, "main load duration in seconds")
	rate := fs.Float64("rate", 0, "target submits/sec across all workers (0 = max)")
	sample := fs.Int("sample", 50, "measure finality latency every Nth tx")
	churn := fs.Bool("churn", true, "fault injection: kill + restart nodes mid-load")
	churnEvery := fs.Duration("churn-every", 60*time.Second, "cadence between churn kills")
	churnWindow := fs.Duration("churn-window", 0, "churn load window (default = main secs)")
	churnGrace := fs.Duration("churn-grace", 3*time.Second, "wait for the target node's mempool to drain before SIGKILL")
	churnBatch := fs.Int("churn-batch", 1, "nodes to kill simultaneously per churn cycle (1 = sequential)")
	churnMax := fs.Int("churn-max", 0, "max nodes to kill total during churn (0 = auto: min(3, N/2))")
	statsPath := fs.String("stats", "stats.md", "path to write the run's stats.md (default: ./stats.md)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *nodesN < 2 || *nodesN > 100 {
		return fmt.Errorf("nodes must be 2..100")
	}
	if *procs < 1 || *procs > 8 {
		return fmt.Errorf("procs must be 1..8")
	}
	if *bin == "" {
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("stress: resolve binary: %w", err)
		}
		*bin = exe
	}
	*bin, _ = filepath.Abs(*bin)
	if *churnWindow == 0 {
		*churnWindow = time.Duration(*secs) * time.Second
	}

	procSpecs := make([]stress.ProcSpec, *procs)
	for i := range procSpecs {
		procSpecs[i] = stress.ProcSpec{
			ID:       fmt.Sprintf("p%d", i),
			Children: uint8(i % 3), // 0/1/2 → attestation floors vary
		}
	}

	cfg := stress.Config{
		Bin:        *bin,
		WorkDir:    *workdir,
		Nodes:      *nodesN,
		BasePort:   *basePort,
		Stake:      *stakeAmt,
		Checkpoint: uint64(*checkpoint),
		Heal:       *heal,
		MemEvery:   *memEvery,
		Procs:      procSpecs,
		Load: stress.LoadConfig{
			Workers:       *workers,
			Duration:      time.Duration(*secs) * time.Second,
			Rate:          *rate,
			LatencySample: *sample,
			Processes:     procIDs(procSpecs),
		},
		Churn:       *churn,
		ChurnEvery:  *churnEvery,
		ChurnWindow: *churnWindow,
		ChurnGrace:  *churnGrace,
		ChurnBatch:  *churnBatch,
		ChurnMax:    *churnMax,
		StatsPath:   *statsPath,
	}

	logf := func(format string, a ...any) {
		fmt.Printf("[%s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, a...))
	}
	return stress.Run(context.Background(), cfg, logf)
}

func procIDs(procs []stress.ProcSpec) []string {
	out := make([]string, len(procs))
	for i, p := range procs {
		out[i] = p.ID
	}
	return out
}
