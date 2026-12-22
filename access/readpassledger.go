package access

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sync"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/types"
)

// Read-pass admission and per-epoch reconciliation (plan 3.5.3, decision D2).
//
// A pass is a signed quota for ONE process. It lets an edge node admit a caller
// beyond the anonymous bucket without chain access: the signature, the process,
// the expiry slot and the quota are all in the body, and the edge verifies them
// locally. What the edge may NOT do is decide how much the pass is worth beyond
// the quota the issuer signed.
//
// Three rules make it safe:
//
//   - A bad or expired pass is never worse than no pass: verification failure
//     falls through to the anonymous bucket instead of refusing the read.
//   - Quota is consumed per PASS, not per caller. A pass handed to ten devices
//     still buys Quota reads in total — otherwise a quota is meaningless.
//   - Unused quota is never billed. Reconciliation reports what was consumed;
//     the remainder simply expires. A pass is a cap, not a debt.
type ReadPassUsage struct {
	PassID    string `json:"passId"`
	Holder    string `json:"holder"`
	Process   string `json:"process"`
	Quota     uint64 `json:"quota"`
	Consumed  uint64 `json:"consumed"`
	Remaining uint64 `json:"remaining"`
}

// ReadPassBill is the per-epoch reconciliation line for one pass. It carries
// consumption only: there is no field for unused quota, because unused quota is
// not owed to anyone.
type ReadPassBill struct {
	PassID   string `json:"passId"`
	Holder   string `json:"holder"`
	Process  string `json:"process"`
	Consumed uint64 `json:"consumed"`
}

type passLedger struct {
	mu    sync.Mutex
	used  map[hash.H256]uint64
	quota map[hash.H256]uint64
	meta  map[hash.H256]ReadPassUsage

	epoch      uint64
	epochBills map[hash.H256]uint64
}

func newPassLedger() *passLedger {
	return &passLedger{
		used:       map[hash.H256]uint64{},
		quota:      map[hash.H256]uint64{},
		meta:       map[hash.H256]ReadPassUsage{},
		epoch:      1,
		epochBills: map[hash.H256]uint64{},
	}
}

// consume admits one read against the pass if quota remains.
func (l *passLedger) consume(p *types.ReadPass) bool {
	if p == nil {
		return false
	}
	id := p.ID()
	l.mu.Lock()
	defer l.mu.Unlock()
	used := l.used[id]
	if used >= p.Quota {
		return false
	}
	l.used[id] = used + 1
	l.quota[id] = p.Quota
	l.meta[id] = ReadPassUsage{
		PassID:  hex.EncodeToString(id[:]),
		Holder:  hex.EncodeToString(p.Holder[:]),
		Process: p.Process,
		Quota:   p.Quota,
	}
	l.epochBills[id]++
	return true
}

// snapshot reports one row per pass seen, with its remaining quota.
func (l *passLedger) snapshot() []ReadPassUsage {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]ReadPassUsage, 0, len(l.used))
	for id, used := range l.used {
		row := l.meta[id]
		row.Consumed = used
		if q := l.quota[id]; q > used {
			row.Remaining = q - used
		}
		out = append(out, row)
	}
	return out
}

// FoldEpoch hands the epoch's per-pass consumption to fold exactly once. An
// epoch with no pass traffic folds nothing.
func (l *passLedger) FoldEpoch(fold func(epoch uint64, bills []ReadPassBill) bool) (uint64, []ReadPassBill, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.epochBills) == 0 {
		return l.epoch, nil, false
	}
	bills := make([]ReadPassBill, 0, len(l.epochBills))
	for id, n := range l.epochBills {
		m := l.meta[id]
		bills = append(bills, ReadPassBill{
			PassID:   m.PassID,
			Holder:   m.Holder,
			Process:  m.Process,
			Consumed: n,
		})
	}
	if fold != nil && !fold(l.epoch, bills) {
		return l.epoch, bills, false
	}
	epoch := l.epoch
	l.epoch++
	l.epochBills = map[hash.H256]uint64{}
	return epoch, bills, true
}

// readPass extracts and verifies a pass from the request. Any failure returns
// nil so the caller falls back to the anonymous bucket.
func (a *API) readPass(r *http.Request, process string) *types.ReadPass {
	if a.passes == nil {
		return nil
	}
	enc := r.Header.Get("X-HB-ReadPass")
	if enc == "" {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return nil
	}
	var p types.ReadPass
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil
	}
	var slot uint64
	if a.slotFn != nil {
		slot = a.slotFn(process)
	}
	if err := VerifyReadPass(&p, process, slot); err != nil {
		return nil
	}
	return &p
}

// handleReadPasses is the operator reconciliation view: what each pass consumed
// and what it never will. It is deliberately not per-caller — a pass is a cap.
func (a *API) handleReadPasses(w http.ResponseWriter, r *http.Request) {
	if a.passes == nil {
		writeJSON(w, http.StatusOK, map[string]any{"passes": []ReadPassUsage{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"passes": a.passes.snapshot()})
}
