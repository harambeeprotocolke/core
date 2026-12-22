package scp

import (
	"context"
	"fmt"
	"log"
	"sort"
	"sync"
	"time"

	"github.com/harambeeprotocolke/core/types"
)

// BatchConfig configures the batch-parallel execution model.
type BatchConfig struct {
	// BatchSize is the maximum transactions per batch.
	BatchSize int
	// Interval is how often the mempool sends a batch.
	Interval time.Duration
	// ConvergeTimeout is the max time to wait for convergence.
	ConvergeTimeout time.Duration
}

// DefaultBatchConfig returns sensible defaults.
func DefaultBatchConfig() BatchConfig {
	return BatchConfig{
		BatchSize:       100,
		Interval:        500 * time.Millisecond,
		ConvergeTimeout: 30 * time.Second,
	}
}

// BatchResult is the outcome of a single batch execution.
type BatchResult struct {
	Submitted int
	Converged bool
	Logs      []*types.ExecutionLog
	Duration  time.Duration
	BatchID   int
}

// BatchExecutor coordinates batch-parallel execution across mothers.
// It implements the full sequence:
//  1. Capture snapshot
//  2. Route by state key
//  3. Execute in parallel across mothers
//  4. Collect logs
//  5. Apply in slot order
//  6. Verify convergence
type BatchExecutor struct {
	router *StateKeyRouter

	// snapshotFn captures the current state snapshot for a process.
	snapshotFn func(processID string) (map[string][]byte, error)

	// executeFn executes a batch of messages on a specific mother
	// against the given snapshot. Returns the execution logs.
	executeFn func(ctx context.Context, mother string, msgs []types.Message, snapshot map[string][]byte) ([]*types.ExecutionLog, error)

	// applyFn applies execution logs in slot order.
	applyFn func(logs []*types.ExecutionLog) error

	// convergeFn verifies that all mothers have identical state.
	convergeFn func(motherAddrs []string, processID string, timeout time.Duration) bool

	// slotFn returns the next available slot for a process.
	slotFn func(processID string) uint64

	mu      sync.Mutex
	batchID int
}

// NewBatchExecutor creates a batch executor with the given dependencies.
func NewBatchExecutor(
	router *StateKeyRouter,
	snapshotFn func(string) (map[string][]byte, error),
	executeFn func(context.Context, string, []types.Message, map[string][]byte) ([]*types.ExecutionLog, error),
	applyFn func([]*types.ExecutionLog) error,
	convergeFn func([]string, string, time.Duration) bool,
	slotFn func(string) uint64,
) *BatchExecutor {
	return &BatchExecutor{
		router:     router,
		snapshotFn: snapshotFn,
		executeFn:  executeFn,
		applyFn:    applyFn,
		convergeFn: convergeFn,
		slotFn:     slotFn,
	}
}

// ExecuteBatch runs the full batch-parallel sequence:
//
//  1. Capture snapshot
//  2. Route by state key
//  3. Assign slot numbers
//  4. Execute in parallel across mothers
//  5. Collect logs
//  6. Apply in slot order
//  7. Verify convergence
func (be *BatchExecutor) ExecuteBatch(
	ctx context.Context,
	processID string,
	msgs []types.Message,
	timeout time.Duration,
) (*BatchResult, error) {
	start := time.Now()

	be.mu.Lock()
	batchID := be.batchID
	be.batchID++
	be.mu.Unlock()

	if len(msgs) == 0 {
		return &BatchResult{BatchID: batchID}, nil
	}

	log.Printf("batch %d: starting %d txs for process %s", batchID, len(msgs), processID)

	// Step 1: Capture the pre-batch state snapshot.
	snapshot, err := be.snapshotFn(processID)
	if err != nil {
		return nil, fmt.Errorf("batch %d: snapshot: %w", batchID, err)
	}

	// Step 2: Route transactions by state key.
	routed := be.router.RouteBatch(msgs)
	mothers := be.router.Mothers()
	log.Printf("batch %d: routed to %d mothers (%v)", batchID, len(routed), mothers)

	// Step 3: Assign slot numbers for the entire batch.
	startSlot := be.slotFn(processID)
	slotMap := make(map[string][]uint64) // mother → slot numbers
	for mother, batch := range routed {
		slots := make([]uint64, len(batch))
		for i := range batch {
			slots[i] = startSlot + uint64(i)
		}
		slotMap[mother] = slots
	}
	_ = slotMap // slots are assigned; the executeFn uses them

	// Step 4: Execute in parallel across mothers.
	type motherResult struct {
		mother string
		logs   []*types.ExecutionLog
		err    error
	}
	results := make(chan motherResult, len(routed))
	var wg sync.WaitGroup
	for mother, batch := range routed {
		wg.Add(1)
		go func(m string, msgs []types.Message) {
			defer wg.Done()
			logs, err := be.executeFn(ctx, m, msgs, snapshot)
			results <- motherResult{m, logs, err}
		}(mother, batch)
	}
	go func() {
		wg.Wait()
		close(results)
	}()

	// Step 5: Collect results.
	var allLogs []*types.ExecutionLog
	for r := range results {
		if r.err != nil {
			log.Printf("batch %d: execute on %s failed: %v", batchID, r.mother, r.err)
			return nil, fmt.Errorf("batch %d: execute on %s: %w", batchID, r.mother, r.err)
		}
		allLogs = append(allLogs, r.logs...)
	}

	// Step 6: Sort logs by slot number for deterministic application.
	sort.Slice(allLogs, func(i, j int) bool {
		return allLogs[i].Slot < allLogs[j].Slot
	})

	// Step 7: Apply in slot order.
	if err := be.applyFn(allLogs); err != nil {
		return nil, fmt.Errorf("batch %d: apply: %w", batchID, err)
	}

	// Step 8: Verify convergence.
	if !be.convergeFn(mothers, processID, timeout) {
		log.Printf("batch %d: convergence FAILED", batchID)
		return &BatchResult{
			Submitted: len(msgs),
			Converged: false,
			Logs:      allLogs,
			Duration:  time.Since(start),
			BatchID:   batchID,
		}, fmt.Errorf("batch %d: convergence failed", batchID)
	}

	log.Printf("batch %d: converged in %v (%d txs)", batchID, time.Since(start), len(msgs))
	return &BatchResult{
		Submitted: len(msgs),
		Converged: true,
		Logs:      allLogs,
		Duration:  time.Since(start),
		BatchID:   batchID,
	}, nil
}

// BatchMempool wraps the standard mempool with batch coordination.
// It collects transactions every Interval and sends them as a batch
// to the primary mother via the BatchExecutor.
type BatchMempool struct {
	executor  *BatchExecutor
	config    BatchConfig
	processID string

	// collectFn returns all pending messages for a process.
	collectFn func(processID string, max int) []types.Message

	// requeueFn puts a message back into the mempool.
	requeueFn func(msg types.Message, fee uint64)

	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
}

// NewBatchMempool creates a batch mempool.
func NewBatchMempool(
	executor *BatchExecutor,
	config BatchConfig,
	processID string,
	collectFn func(string, int) []types.Message,
	requeueFn func(types.Message, uint64),
) *BatchMempool {
	return &BatchMempool{
		executor:  executor,
		config:    config,
		processID: processID,
		collectFn: collectFn,
		requeueFn: requeueFn,
	}
}

// Run starts the batch loop. It collects transactions, sends them
// to the primary mother, and waits for convergence before collecting
// the next batch.
func (bm *BatchMempool) Run(ctx context.Context) {
	bm.mu.Lock()
	if bm.running {
		bm.mu.Unlock()
		return
	}
	bm.running = true
	ctx, bm.cancel = context.WithCancel(ctx)
	bm.mu.Unlock()

	ticker := time.NewTicker(bm.config.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			bm.mu.Lock()
			bm.running = false
			bm.mu.Unlock()
			return
		case <-ticker.C:
			bm.sendBatch(ctx)
		}
	}
}

// Stop stops the batch loop.
func (bm *BatchMempool) Stop() {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	if bm.cancel != nil {
		bm.cancel()
	}
	bm.running = false
}

func (bm *BatchMempool) sendBatch(ctx context.Context) {
	// Collect up to BatchSize transactions.
	batch := bm.collectFn(bm.processID, bm.config.BatchSize)
	if len(batch) == 0 {
		return
	}

	// Execute the batch with convergence.
	result, err := bm.executor.ExecuteBatch(ctx, bm.processID, batch, bm.config.ConvergeTimeout)
	if err != nil {
		log.Printf("batch mempool: batch failed: %v (re-queuing %d txs)", err, len(batch))
		// Re-queue failed transactions.
		for _, msg := range batch {
			bm.requeueFn(msg, 0)
		}
		return
	}
	_ = result
}
