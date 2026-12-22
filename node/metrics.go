package node

import (
	"fmt"
	"net/http"
	"runtime"
	"time"
)

// metricsStart is the process start used by the uptime gauge. A scrape is a
// liveness/health signal for operators: height alone cannot distinguish "no
// new blocks" from "wedged".
var metricsStart = time.Now()

// handleMetrics serves the Prometheus text exposition format. It is
// deliberately node-local and cheap: O(processes) gauges, no proofs, no
// network. Operators alert on height stagnation, applied-slot lag between
// replicas, mempool depth and peer count.
func (n *Node) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, "# HELP harambee_height Committed chain height.\n# TYPE harambee_height gauge\nharambee_height %d\n", n.Height())
	fmt.Fprintf(w, "# HELP harambee_uptime_seconds Process uptime.\n# TYPE harambee_uptime_seconds gauge\nharambee_uptime_seconds %.0f\n", time.Since(metricsStart).Seconds())
	fmt.Fprintf(w, "# HELP harambee_goroutines Live goroutines.\n# TYPE harambee_goroutines gauge\nharambee_goroutines %d\n", runtime.NumGoroutine())
	fmt.Fprintf(w, "# HELP harambee_mempool_pending Locally admitted, uncommitted messages.\n# TYPE harambee_mempool_pending gauge\nharambee_mempool_pending %d\n", n.Mempool.Len())
	fmt.Fprintf(w, "# HELP harambee_peers Configured transport peers.\n# TYPE harambee_peers gauge\nharambee_peers %d\n", len(n.Peers()))
	if root := n.Engine.ChainRoot(); len(root) > 0 {
		fmt.Fprintf(w, "# HELP harambee_chain_root_info Current chain root as a label.\n# TYPE harambee_chain_root_info gauge\nharambee_chain_root_info{root=\"%x\"} 1\n", root)
	}

	fmt.Fprint(w, "# HELP harambee_process_applied_slot Last applied slot per process.\n# TYPE harambee_process_applied_slot gauge\n")
	fmt.Fprint(w, "# HELP harambee_process_mothers Actual mother count per process.\n# TYPE harambee_process_mothers gauge\n")
	fmt.Fprint(w, "# HELP harambee_process_balance Process wallet balance in base units.\n# TYPE harambee_process_balance gauge\n")
	for _, id := range n.Engine.Processes() {
		p, ok := n.Engine.GetProcess(id)
		if !ok {
			continue
		}
		fmt.Fprintf(w, "harambee_process_applied_slot{process=%q} %d\n", id, n.Engine.AppliedSlot(id))
		fmt.Fprintf(w, "harambee_process_mothers{process=%q} %d\n", id, len(p.Mothers))
		if b, ok := n.Engine.Balance(id); ok {
			fmt.Fprintf(w, "harambee_process_balance{process=%q} %d\n", id, b)
		}
	}
}
