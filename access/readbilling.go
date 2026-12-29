package access

import (
	"net/http"
	"os"
	"strings"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/econ"
)

// readBudgetier is the optional backend surface that funds reads from the
// process OWNER's balance (decision C2/W3.4). Implemented by *node.Node over
// the same wallet that pays commit fees, which is why the reserve floor
// matters: reads must never drain a process into insolvency for its own
// commits.
type readBudgetier interface {
	// ReadBudget reports the process's spendable balance (mHB) and whether the
	// process is known to this node.
	ReadBudget(processID string) (uint64, bool)
	// DeductRead debits fee and returns the remaining balance. It must refuse
	// (error) rather than dip below econ.ReadReserveFloor.
	DeductRead(processID string, fee uint64) (uint64, error)
}

// readEpochBudgetier is the optional backend surface for parallel reads
// (parallel-reads-batch-fee-settlement): reports this node's read share and
// refill for a process so the access layer can refuse reads that exceed the
// per-mother cap.
type readEpochBudgetier interface {
	ReadShare(processID string) (uint64, bool)
	ReadRefill(processID string) uint64
	RecordReadUsed(processID string, amount uint64)
	ReadUsedEpoch(processID string) uint64
	ResetReadUsedEpoch(processID string)
	// RequestReadRefill asks the mothers for additional read allowance when
	// this node has exhausted its share (best-effort; the read is still
	// refused until the refill log applies).
	RequestReadRefill(processID string)
}

// readReserver is the atomic admission surface: ReserveRead reserves fee
// against the mother's local epoch cap and records an audit receipt in ONE
// step, so concurrent reads cannot exceed the cap and retries cannot double
// charge.
type readReserver interface {
	ReserveRead(processID string, fee uint64, keyHash, proofHash, responseHash hash.H256) (ok bool, needRefill bool)
}

// readPricingEnabled is the rollout flag (4.1). It defaults OFF: an upgraded
// node meters reads but moves no money until an operator opts in, which is
// rollout rung 1 -> 2 of the plan.
func readPricingEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("HB_READ_PRICING"))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// SetEpochFold installs the settlement hook: called at most once per epoch
// with one bill per process, never once per read (I2). Returning false leaves
// the epoch open, so a node that cannot settle yet retries later instead of
// dropping revenue or double-billing.
func (a *API) SetEpochFold(fn func(epoch uint64, bills []ReadBill) bool) {
	a.epochFold = fn
}

// FoldReads folds the current epoch's aggregate. It is safe to call on a
// timer: an empty epoch is a no-op.
func (a *API) FoldReads() (uint64, []ReadBill, bool) {
	if a.reads == nil {
		return 0, nil, false
	}
	return a.reads.FoldEpoch(a.epochFold)
}

// handleReadStats is the OPERATOR view (4.5): aggregate totals across callers,
// which is what the rollout ladder is steered by. It carries no per-caller
// identity beyond a count, so it is safe to scrape.
func (a *API) handleReadStats(w http.ResponseWriter, r *http.Request) {
	if a.reads == nil {
		writeJSON(w, http.StatusOK, map[string]any{"reads": 0, "billing": false})
		return
	}
	all := a.reads.Snapshot()
	var reads, fee uint64
	callers := map[string]struct{}{}
	for _, u := range all {
		reads += u.Reads
		fee += u.Fee
		callers[u.Caller] = struct{}{}
	}
	price := a.reads.Price()
	writeJSON(w, http.StatusOK, map[string]any{
		"priceVersion": price.Version,
		"reads":        reads,
		"feeMHB":       fee,
		"callers":      len(callers),
		"duplicates":   a.reads.Duplicates(),
		"billing":      a.billing,
		"reserveMHB":   econ.ReadReserveFloor,
	})
}

// handleReadUsage shows a caller its OWN usage: read introspection must not
// leak who else reads what. The whole-node aggregate is returned only via the
// operator's own surface.
func (a *API) handleReadUsage(w http.ResponseWriter, r *http.Request) {
	if a.reads == nil {
		writeJSON(w, http.StatusOK, map[string]any{"reads": []ReadUsage{}, "billing": false})
		return
	}
	caller, tier := ReadCaller(r)
	all := a.reads.Snapshot()
	mine := make([]ReadUsage, 0, len(all))
	var fee uint64
	for _, u := range all {
		if u.Caller != caller {
			continue
		}
		mine = append(mine, u)
		fee += u.Fee
	}
	price := a.reads.Price()
	writeJSON(w, http.StatusOK, map[string]any{
		"caller":       caller,
		"tier":         tier,
		"priceVersion": price.Version,
		"price": map[string]uint64{
			"hit": price.Hit, "miss": price.Miss, "computed": price.Computed,
			"pinned": price.Pinned, "perKB": price.PerKB,
		},
		"reads":      mine,
		"feeMHB":     fee,
		"duplicates": a.reads.Duplicates(),
		"billing":    a.billing,
		"reserveMHB": econ.ReadReserveFloor,
	})
}
