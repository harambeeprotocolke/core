package scp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/types"
)

// ModuleFormatExplorer is the module format for the native Go explorer
// process (SDD §20 / the explorer app): the chain index is a process like
// any other — the indexer hook submits `index` messages that commit as chain
// facts, so every node derives the identical index from the chain.
const ModuleFormatExplorer = "harambee.core.explorer.0.0.0"

// explorerRing is the bounded recent-log window: the index keeps the last
// explorerRing logs (ring keys log:<seq % ring>), so reads are bounded and
// the process never grows without limit from the log stream itself.
const explorerRing = 128

// ExplorerProcess is the chain explorer index (SDD §20): a native Go process
// whose state IS the index. The node's commit hook feeds it `index <log>`
// messages (parent-attested chain events), and its Reader handlers serve the
// index over the URL pipeline — `GET /explorer~process@1.0/call/height`.
//
// State keys:
//
//	seq            → uint64 (total indexed logs)
//	log:<seq%ring> → JSON LogSummary (bounded recent window)
//	proc:<id>      → JSON ProcessSummary
//	tx:<txid>      → JSON txRef (search map: txid → seq/process/slot)
//
// The full log bodies stay in the content-addressed chunk archive; the index
// keeps only metadata, so indexing one log is a handful of small keys.
type ExplorerProcess struct{}

// NewExplorerProcess returns an ExplorerProcess instance.
func NewExplorerProcess() *ExplorerProcess { return &ExplorerProcess{} }

// txRef is the search-map entry: where a txid sits in the index.
type txRef struct {
	Seq       uint64 `json:"seq"`
	ProcessID string `json:"process"`
	Slot      uint64 `json:"slot"`
}

// Declare implements scp.Declarer: an index message's write set depends on
// the sequence the state assigns at execution (ring key log:<seq%ring>), so
// it cannot be declared statically — returning nil means the explorer's
// messages are scheduled without a footprint (never falsely blocked, never
// falsely checked).
func (r *ExplorerProcess) Declare(msg types.Message) []string { return nil }

// ValidateMessage implements scp.Validator: an index message that could NEVER
// execute (data is not an `index <log-json>`) is refused at the admission
// door (SDD §9.2). Mirrors Exec's format rules exactly.
func (r *ExplorerProcess) ValidateMessage(msg types.Message) error {
	data := string(msg.Data)
	if !strings.HasPrefix(data, "index ") {
		return fmt.Errorf("explorer: unknown action %q", firstWord(data))
	}
	var log types.ExecutionLog
	if err := json.Unmarshal([]byte(strings.TrimPrefix(data, "index ")), &log); err != nil {
		return fmt.Errorf("explorer: index payload is not a log: %v", err)
	}
	return nil
}

func firstWord(s string) string {
	if i := strings.IndexByte(s, ' '); i >= 0 {
		return s[:i]
	}
	return s
}

// Exec implements VM. Supported action:
//
//	index <log-json>  — index a committed log (idempotent by txid)
//
// The index is derived from the chain: the same committed stream yields the
// same seq, ring, per-process summaries, and search map on every node. A log
// already indexed (its txid is in the search map) is a no-op, so a node that
// re-scans its published stream at startup never double-indexes.
func (r *ExplorerProcess) Exec(_ context.Context, msg types.Message, view *state.Working) (
	outputs []byte, diff map[string][]byte, readKeys, writeKeys []string, err error,
) {
	data := string(msg.Data)
	if !strings.HasPrefix(data, "index ") {
		return nil, nil, nil, nil, fmt.Errorf("explorer: unknown action %q", firstWord(data))
	}
	var log types.ExecutionLog
	if err := json.Unmarshal([]byte(strings.TrimPrefix(data, "index ")), &log); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("explorer: index payload is not a log: %v", err)
	}
	txKey := "tx:" + hex.EncodeToString(log.TxID[:])
	if _, exists := view.Lookup(txKey); exists {
		return []byte("ok dup"), nil, nil, nil, nil
	}
	seq := uint64(0)
	if raw, ok := view.Lookup("seq"); ok {
		seq, _ = strconv.ParseUint(string(raw), 10, 64)
	}
	seq++

	diff = map[string][]byte{}
	// The bounded recent-log window: log:<seq % ring> is overwritten in
	// place, so the process never grows from the log stream itself.
	summary := types.LogSummary{
		Seq:        seq,
		TxID:       log.TxID,
		MsgID:      log.MsgID,
		ProcessID:  log.ProcessID,
		Slot:       log.Slot,
		Timestamp:  log.Timestamp,
		ExecutorID: log.ExecutorID,
	}
	sumRaw, _ := json.Marshal(summary)
	ringKey := "log:" + strconv.FormatUint(seq%explorerRing, 10)
	diff[ringKey] = sumRaw
	diff[txKey], _ = json.Marshal(txRef{Seq: seq, ProcessID: log.ProcessID, Slot: log.Slot})
	diff["seq"] = []byte(strconv.FormatUint(seq, 10))

	// Per-process summary.
	pkey := "proc:" + log.ProcessID
	ps := types.ProcessSummary{ID: log.ProcessID, LastSlot: log.Slot, LastSeq: seq, LastTxID: log.TxID}
	if raw, ok := view.Lookup(pkey); ok {
		if err := json.Unmarshal(raw, &ps); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("explorer: unmarshal process %s: %w", log.ProcessID, err)
		}
		ps.LastSlot = log.Slot
		ps.LogCount++
		ps.LastSeq = seq
		ps.LastTxID = log.TxID
	} else {
		ps.LogCount = 1
	}
	psRaw, _ := json.Marshal(ps)
	diff[pkey] = psRaw

	writeKeys = []string{ringKey, txKey, "seq", pkey}
	return []byte("ok " + strconv.FormatUint(seq, 10)), diff, nil, writeKeys, nil
}

// Read implements scp.Reader (SDD §17.4): read-only index queries served over
// the URL pipeline. Never mutates state.
//
//	height            — the indexed height
//	summary           — {height, processes}
//	logs [n]          — the n (default 20, max 128) most recent logs
//	log <txid-hex>    — one log's summary by transaction id
//	process <id>      — one process's summary
//	processes         — every process summary
func (r *ExplorerProcess) Read(_ context.Context, fn string, args []string, view *state.Working) (outputs []byte, readKeys []string, err error) {
	switch fn {
	case "height":
		h := uint64(0)
		if raw, ok := view.Lookup("seq"); ok {
			h, _ = strconv.ParseUint(string(raw), 10, 64)
		}
		out, _ := json.Marshal(types.ExplorerStats{Height: h, Processes: len(procSummaries(view))})
		return out, nil, nil

	case "summary":
		out, _ := json.Marshal(types.ExplorerStats{Height: seqOf(view), Processes: len(procSummaries(view))})
		return out, nil, nil

	case "logs":
		n := 20
		if len(args) == 1 {
			if v, err := strconv.Atoi(args[0]); err == nil && v > 0 {
				n = v
			}
		}
		if n > explorerRing {
			n = explorerRing
		}
		all := recentLogs(view)
		if len(all) > n {
			all = all[:n]
		}
		out, _ := json.Marshal(all)
		keys := make([]string, 0, len(all))
		for i := range all {
			keys = append(keys, "log:"+strconv.FormatUint(all[i].Seq%explorerRing, 10))
		}
		return out, keys, nil

	case "log":
		if len(args) != 1 {
			return nil, nil, fmt.Errorf("explorer: log requires <txid-hex>")
		}
		raw, ok := view.Lookup("tx:" + args[0])
		if !ok {
			return nil, nil, fmt.Errorf("explorer: tx %s not indexed", args[0])
		}
		var ref txRef
		if err := json.Unmarshal(raw, &ref); err != nil {
			return nil, nil, err
		}
		sumRaw, ok := view.Lookup("log:" + strconv.FormatUint(ref.Seq%explorerRing, 10))
		if !ok {
			return nil, nil, fmt.Errorf("explorer: tx %s evicted from the recent window", args[0])
		}
		var sum types.LogSummary
		if err := json.Unmarshal(sumRaw, &sum); err != nil {
			return nil, nil, err
		}
		if hex.EncodeToString(sum.TxID[:]) != args[0] {
			return nil, nil, fmt.Errorf("explorer: tx %s evicted from the recent window", args[0])
		}
		return sumRaw, []string{"tx:" + args[0]}, nil

	case "process":
		if len(args) != 1 {
			return nil, nil, fmt.Errorf("explorer: process requires <id>")
		}
		raw, ok := view.Lookup("proc:" + args[0])
		if !ok {
			return nil, nil, fmt.Errorf("explorer: process %q not indexed", args[0])
		}
		return append([]byte(nil), raw...), []string{"proc:" + args[0]}, nil

	case "processes":
		ps := procSummaries(view)
		out, _ := json.Marshal(ps)
		keys := make([]string, 0, len(ps))
		for i := range ps {
			keys = append(keys, "proc:"+ps[i].ID)
		}
		return out, keys, nil

	default:
		return nil, nil, fmt.Errorf("explorer: unknown read handler %q", fn)
	}
}

func seqOf(view *state.Working) uint64 {
	if raw, ok := view.Lookup("seq"); ok {
		v, _ := strconv.ParseUint(string(raw), 10, 64)
		return v
	}
	return 0
}

// recentLogs returns the indexed log summaries, newest first.
func recentLogs(view *state.Working) []types.LogSummary {
	out := make([]types.LogSummary, 0, explorerRing)
	for i := 0; i < explorerRing; i++ {
		raw, ok := view.Lookup("log:" + strconv.Itoa(i))
		if !ok {
			continue
		}
		var s types.LogSummary
		if err := json.Unmarshal(raw, &s); err != nil {
			continue
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seq > out[j].Seq })
	return out
}

// procSummaries returns all process summaries sorted by id.
func procSummaries(view *state.Working) []types.ProcessSummary {
	out := []types.ProcessSummary{}
	view.Range(func(k string, raw []byte) bool {
		if !strings.HasPrefix(k, "proc:") {
			return true
		}
		var ps types.ProcessSummary
		if err := json.Unmarshal(raw, &ps); err != nil {
			return true
		}
		out = append(out, ps)
		return true
	})
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
