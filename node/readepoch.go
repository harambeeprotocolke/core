package node

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/econ"
	"github.com/harambeeprotocolke/core/scp"
	"github.com/harambeeprotocolke/core/types"
)

// nodeReadState is this node's persisted accounting for one (process, epoch,
// mother). Read accounting is node-local: these records never enter consensus
// state. Only the aggregate result reaches consensus, through readsettle.
type nodeReadState struct {
	Process           string    `json:"process"`
	Epoch             uint64    `json:"epoch"`
	Mother            string    `json:"mother"`
	Refill            uint64    `json:"refill"`
	Used              uint64    `json:"used"`
	ReadCount         uint64    `json:"read_count"`
	MaxSeq            uint64    `json:"max_seq"`
	ReceiptRoot       hash.H256 `json:"receipt_root"`
	PrevStatementHash hash.H256 `json:"prev_statement_hash"`
	Settled           bool      `json:"settled,omitempty"`
	Reported          bool      `json:"reported,omitempty"`
	Corrupt           bool      `json:"corrupt,omitempty"`
}

const readStorePrefix = "readepoch/"

func readStateStoreKey(process, mother string, epoch uint64) []byte {
	return []byte(fmt.Sprintf("%sstate/%s/%d/%s", readStorePrefix, process, epoch, strings.ToLower(mother)))
}

func readReceiptStoreKey(process, mother string, epoch, seq uint64) []byte {
	return []byte(fmt.Sprintf("%sreceipt/%s/%d/%s/%020d", readStorePrefix, process, epoch, strings.ToLower(mother), seq))
}

func readStatementStoreKey(process, mother string, epoch uint64) []byte {
	return []byte(fmt.Sprintf("%sstatement/%s/%d/%s", readStorePrefix, process, epoch, strings.ToLower(mother)))
}

func readReportStoreKey(process, mother string, epoch uint64) []byte {
	return []byte(fmt.Sprintf("%sreport/%s/%d/%s", readStorePrefix, process, epoch, strings.ToLower(mother)))
}

func readGrantStoreKey(process, mother string, epoch uint64) []byte {
	return []byte(fmt.Sprintf("%sgrant/%s/%d/%s", readStorePrefix, process, epoch, strings.ToLower(mother)))
}

// readEpochNow derives the current read epoch from global committed height.
// Global height is a deterministic clock that also advances for read-only
// processes, unlike a per-process applied slot.
func (n *Node) readEpochNow() uint64 {
	h := n.Height()
	if h < 0 {
		h = 0
	}
	l := types.ReadEpochLength()
	if l == 0 {
		l = types.ReadEpochSlots
	}
	return uint64(h)/l + 1
}

func (n *Node) readEpochOffset() uint64 {
	h := n.Height()
	if h < 0 {
		h = 0
	}
	l := types.ReadEpochLength()
	if l == 0 {
		l = types.ReadEpochSlots
	}
	return uint64(h) % l
}

// readMotherKey resolves a process.Mothers entry to its canonical key form
// (lowercase hex of the node's 32-byte address).
func (n *Node) readMotherKey(entry string) string {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return ""
	}
	if n.isSelfMotherEntry(entry) {
		return strings.ToLower(n.motherKey())
	}
	if key, _ := n.canonicalMother(entry); key != "" {
		return strings.ToLower(key)
	}
	return strings.ToLower(entry)
}

func (n *Node) readCanonicalMothers(p *types.Process) ([]string, string) {
	if p == nil {
		return nil, ""
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(p.Mothers))
	for _, m := range p.Mothers {
		k := n.readMotherKey(m)
		if k == "" {
			continue
		}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, k)
	}
	primary := n.readMotherKey(p.PrimaryMother)
	if primary == "" && len(out) > 0 {
		primary = out[0]
	}
	if primary != "" {
		if _, ok := seen[primary]; !ok {
			out = append([]string{primary}, out...)
		}
	}
	return out, primary
}

// readIsMotherOf reports whether this node is a canonical mother of p and
// returns the canonical mother key when it is.
func (n *Node) readIsMotherOf(p *types.Process) (string, bool) {
	mothers, _ := n.readCanonicalMothers(p)
	self := strings.ToLower(n.motherKey())
	for _, m := range mothers {
		if m == self {
			return self, true
		}
	}
	return "", false
}

func clampBigToUint64(v *big.Int) uint64 {
	if v == nil || v.Sign() <= 0 {
		return 0
	}
	if v.BitLen() > 64 {
		return math.MaxUint64
	}
	return v.Uint64()
}

func hashFromHexKey(k string) (hash.H256, bool) {
	var out hash.H256
	raw, err := hex.DecodeString(k)
	if err != nil || len(raw) != 32 {
		return out, false
	}
	copy(out[:], raw)
	return out, true
}

// readEpochTerms derives the deterministic allowance and per-mother shares
// from replicated inputs at the current height. The arithmetic is shared with
// settlement validation (scp.ComputeReadShares).
func (n *Node) readEpochTerms(processID string, p *types.Process) (uint64, map[string]uint64, []string, string) {
	mothers, primary := n.readCanonicalMothers(p)
	bal := uint64(0)
	if b, ok := n.Engine.Balance(processID); ok {
		bal = b
	}
	allowance := econ.ReadEpochBudget(bal)
	bondOf := func(m string) uint64 {
		addr, ok := hashFromHexKey(m)
		if !ok {
			return 0
		}
		return clampBigToUint64(n.Engine.BondOf(addr))
	}
	paused := func(m string) bool {
		addr, ok := hashFromHexKey(m)
		if !ok {
			return false
		}
		return n.Engine.StakePaused(addr)
	}
	active := func(m string) bool { return !paused(m) }
	shares := scp.ComputeReadShares(mothers, primary, bondOf, paused, active, allowance)
	return allowance, shares, mothers, primary
}

func readCap(share, refill uint64) (uint64, bool) {
	if refill > math.MaxUint64-share {
		return math.MaxUint64, false
	}
	return share + refill, true
}

func mathMulCap(a, b uint64) uint64 {
	if a == 0 || b == 0 {
		return 0
	}
	if a > math.MaxUint64/b {
		return math.MaxUint64
	}
	return a * b
}

// ensureReadStateLocked loads or creates this node's state for one epoch.
// Caller must hold n.readMu.
func (n *Node) ensureReadStateLocked(processID, mother string, epoch uint64) *nodeReadState {
	if n.readStates == nil {
		n.readStates = map[string]map[uint64]*nodeReadState{}
	}
	if n.readStates[processID] == nil {
		n.readStates[processID] = map[uint64]*nodeReadState{}
	}
	if st, ok := n.readStates[processID][epoch]; ok {
		return st
	}
	st := &nodeReadState{Process: processID, Epoch: epoch, Mother: mother}
	if n.store != nil {
		if raw, err := n.store.Get(readStateStoreKey(processID, mother, epoch)); err == nil && len(raw) > 0 {
			if err := json.Unmarshal(raw, st); err != nil {
				st = &nodeReadState{Process: processID, Epoch: epoch, Mother: mother, Corrupt: true}
			}
		}
	}
	if st.Process == "" {
		st.Process = processID
	}
	if st.Epoch == 0 {
		st.Epoch = epoch
	}
	if st.Mother == "" {
		st.Mother = mother
	}
	n.readStates[processID][epoch] = st
	return st
}

// persistReadStateLocked writes a state record to the node store.
// Caller must hold n.readMu.
func (n *Node) persistReadStateLocked(st *nodeReadState) {
	if n.store == nil || st == nil {
		return
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return
	}
	_ = n.store.Put(readStateStoreKey(st.Process, st.Mother, st.Epoch), raw)
}

// ReadEpoch reports this node's current read epoch for processID.
func (n *Node) ReadEpoch(processID string) (uint64, bool) {
	if n.Engine == nil {
		return 0, false
	}
	if _, ok := n.Engine.GetProcess(processID); !ok {
		return 0, false
	}
	return n.readEpochNow(), true
}

// ReadShare reports this node's read share (mHB) for processID in the current
// read epoch. found is false when this node is not a canonical mother of the
// process. A paused or zero-allowance mother returns (0, true), so admission
// refuses instead of serving unbilled.
func (n *Node) ReadShare(processID string) (uint64, bool) {
	if n.Engine == nil {
		return 0, false
	}
	p, ok := n.Engine.GetProcess(processID)
	if !ok {
		return 0, false
	}
	self, ok := n.readIsMotherOf(p)
	if !ok {
		return 0, false
	}
	n.readMu.Lock()
	defer n.readMu.Unlock()
	_, shares, _, _ := n.readEpochTerms(processID, p)
	epoch := n.readEpochNow()
	st := n.ensureReadStateLocked(processID, self, epoch)
	share := shares[self]
	if st.Corrupt {
		st.Used = share
	}
	return share, true
}

// ReadRefill reports this node's granted refill (mHB) for processID in the
// current epoch.
func (n *Node) ReadRefill(processID string) uint64 {
	if n.Engine == nil {
		return 0
	}
	p, ok := n.Engine.GetProcess(processID)
	if !ok {
		return 0
	}
	self, ok := n.readIsMotherOf(p)
	if !ok {
		return 0
	}
	n.readMu.Lock()
	defer n.readMu.Unlock()
	st := n.ensureReadStateLocked(processID, self, n.readEpochNow())
	return st.Refill
}

// ReserveRead atomically checks this mother's epoch cap and records fee usage
// and an audit receipt. It returns ok=false when the read exceeds the cap;
// needRefill=true means the mother may still request additional allowance.
func (n *Node) ReserveRead(processID string, fee uint64, keyHash, proofHash, responseHash hash.H256) (ok bool, needRefill bool) {
	if n.Engine == nil {
		return false, false
	}
	p, exists := n.Engine.GetProcess(processID)
	if !exists {
		return false, false
	}
	self, isMother := n.readIsMotherOf(p)
	if !isMother {
		return false, false
	}
	n.readMu.Lock()
	defer n.readMu.Unlock()
	_, shares, _, _ := n.readEpochTerms(processID, p)
	share := shares[self]
	epoch := n.readEpochNow()
	st := n.ensureReadStateLocked(processID, self, epoch)
	if st.Corrupt {
		st.Used = share
		st.Corrupt = false
	}
	if share == 0 {
		// Zero share (paused/inactive/zero allowance) never serves unbilled.
		return false, false
	}
	maxRefill := mathMulCap(share, types.ReadRefillCapMultiple)
	capTotal, _ := readCap(share, st.Refill)
	if st.Used > capTotal || fee > capTotal-st.Used {
		return false, st.Refill < maxRefill
	}
	st.Used += fee
	st.ReadCount++
	st.MaxSeq++
	rec := types.ReadReceipt{
		Process:      processID,
		Epoch:        epoch,
		Mother:       self,
		Seq:          st.MaxSeq,
		Fee:          fee,
		KeyHash:      keyHash,
		ProofHash:    proofHash,
		ResponseHash: responseHash,
		Timestamp:    time.Now().Unix(),
	}
	rawRec, err := json.Marshal(rec)
	if err == nil {
		link := make([]byte, 0, len(st.ReceiptRoot)+len(rawRec))
		link = append(link, st.ReceiptRoot[:]...)
		link = append(link, rawRec...)
		st.ReceiptRoot = hash.Sum256(link)
		if n.store != nil {
			_ = n.store.Put(readReceiptStoreKey(processID, self, epoch, rec.Seq), rawRec)
		}
	}
	n.persistReadStateLocked(st)
	return true, false
}

// RecordReadUsed accumulates this node's in-memory read-fee usage for the
// current epoch. Prefer ReserveRead on the serving path; this exists for
// callers that only track usage.
func (n *Node) RecordReadUsed(processID string, amount uint64) {
	if n.Engine == nil {
		return
	}
	p, ok := n.Engine.GetProcess(processID)
	if !ok {
		return
	}
	self, ok := n.readIsMotherOf(p)
	if !ok {
		return
	}
	n.readMu.Lock()
	defer n.readMu.Unlock()
	st := n.ensureReadStateLocked(processID, self, n.readEpochNow())
	st.Used += amount
	st.ReadCount++
	st.MaxSeq++
	n.persistReadStateLocked(st)
}

// ReadUsedEpoch reports this node's read-fee usage for processID in the
// current epoch.
func (n *Node) ReadUsedEpoch(processID string) uint64 {
	if n.Engine == nil {
		return 0
	}
	p, ok := n.Engine.GetProcess(processID)
	if !ok {
		return 0
	}
	self, ok := n.readIsMotherOf(p)
	if !ok {
		return 0
	}
	n.readMu.Lock()
	defer n.readMu.Unlock()
	_, shares, _, _ := n.readEpochTerms(processID, p)
	st := n.ensureReadStateLocked(processID, self, n.readEpochNow())
	if st.Corrupt {
		return shares[self]
	}
	return st.Used
}

// ResetReadUsedEpoch clears this node's usage for processID in the current
// epoch. Called when a settlement for that epoch commits.
func (n *Node) ResetReadUsedEpoch(processID string) {
	if n.Engine == nil {
		return
	}
	p, ok := n.Engine.GetProcess(processID)
	if !ok {
		return
	}
	self, ok := n.readIsMotherOf(p)
	if !ok {
		return
	}
	n.readMu.Lock()
	defer n.readMu.Unlock()
	st := n.ensureReadStateLocked(processID, self, n.readEpochNow())
	st.Used = 0
	st.ReadCount = 0
	st.ReceiptRoot = hash.H256{}
	n.persistReadStateLocked(st)
}

func readStatementSignBytes(st *types.ReadStatement) ([]byte, error) {
	cp := *st
	cp.Signature = nil
	return json.Marshal(&cp)
}

func readStatementHash(st *types.ReadStatement) hash.H256 {
	raw, err := json.Marshal(st)
	if err != nil {
		return hash.H256{}
	}
	return hash.Sum256(raw)
}

func readMissingStatementHash(process string, epoch uint64, mother string) hash.H256 {
	return hash.Sum256([]byte(fmt.Sprintf("missing:%s:%d:%s", process, epoch, strings.ToLower(mother))))
}

// buildReadStatement builds and signs this mother's statement for an epoch.
func (n *Node) buildReadStatement(processID string, p *types.Process, self string, epoch uint64) (*types.ReadStatement, error) {
	_, shares, _, _ := n.readEpochTerms(processID, p)
	st := n.ensureReadStateLocked(processID, self, epoch)
	share := shares[self]
	capTotal, _ := readCap(share, st.Refill)
	prevHash := hash.H256{}
	if epoch > 1 {
		if n.store != nil {
			if raw, err := n.store.Get(readStatementStoreKey(processID, self, epoch-1)); err == nil {
				var prev types.ReadStatement
				if json.Unmarshal(raw, &prev) == nil {
					prevHash = readStatementHash(&prev)
				}
			}
		}
	}
	stmt := &types.ReadStatement{
		Process:           processID,
		Epoch:             epoch,
		Mother:            self,
		Share:             share,
		Refill:            st.Refill,
		Cap:               capTotal,
		Used:              st.Used,
		ReadCount:         st.ReadCount,
		MaxSeq:            st.MaxSeq,
		ReceiptRoot:       st.ReceiptRoot,
		PrevStatementHash: prevHash,
		PubKey:            n.Keys.PublicKeyBytes(),
	}
	signBytes, err := readStatementSignBytes(stmt)
	if err != nil {
		return nil, err
	}
	sig, err := n.Keys.Sign(signBytes)
	if err != nil {
		return nil, err
	}
	stmt.Signature = sig
	return stmt, nil
}

func verifyReadStatement(stmt *types.ReadStatement) bool {
	if stmt == nil || stmt.Mother == "" || len(stmt.PubKey) == 0 || len(stmt.Signature) == 0 {
		return false
	}
	kp, err := keys.FromPublicKey(stmt.PubKey)
	if err != nil {
		return false
	}
	if !strings.EqualFold(fmt.Sprintf("%x", kp.Address()), stmt.Mother) {
		return false
	}
	signBytes, err := readStatementSignBytes(stmt)
	if err != nil {
		return false
	}
	return kp.Verify(signBytes, stmt.Signature)
}

func (n *Node) storeReadStatement(stmt *types.ReadStatement) {
	if n.store == nil || stmt == nil {
		return
	}
	raw, err := json.Marshal(stmt)
	if err != nil {
		return
	}
	_ = n.store.Put(readStatementStoreKey(stmt.Process, stmt.Mother, stmt.Epoch), raw)
	_ = n.store.Put(readReportStoreKey(stmt.Process, stmt.Mother, stmt.Epoch), raw)
}

func (n *Node) loadReadReport(processID, mother string, epoch uint64) *types.ReadStatement {
	if n.store == nil {
		return nil
	}
	raw, err := n.store.Get(readReportStoreKey(processID, mother, epoch))
	if err != nil || len(raw) == 0 {
		return nil
	}
	var st types.ReadStatement
	if json.Unmarshal(raw, &st) != nil {
		return nil
	}
	if !verifyReadStatement(&st) {
		return nil
	}
	return &st
}

func (n *Node) storedReadGrant(processID, mother string, epoch uint64) uint64 {
	if n.store == nil {
		return 0
	}
	raw, err := n.store.Get(readGrantStoreKey(processID, mother, epoch))
	if err != nil || len(raw) == 0 {
		return 0
	}
	v, _ := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	return v
}

func (n *Node) storeReadGrant(processID, mother string, epoch, total uint64) {
	if n.store == nil {
		return
	}
	_ = n.store.Put(readGrantStoreKey(processID, mother, epoch), []byte(strconv.FormatUint(total, 10)))
}

func (n *Node) primaryMotherEntry(p *types.Process) string {
	if p == nil {
		return ""
	}
	if p.PrimaryMother != "" {
		return p.PrimaryMother
	}
	if len(p.Mothers) > 0 {
		return p.Mothers[0]
	}
	return ""
}

// RequestReadRefill asks the primary mother for additional read allowance.
// It is single-flight per (process, epoch) on this node.
func (n *Node) RequestReadRefill(processID string) {
	if n.Engine == nil {
		return
	}
	p, ok := n.Engine.GetProcess(processID)
	if !ok {
		return
	}
	self, ok := n.readIsMotherOf(p)
	if !ok {
		return
	}
	epoch := n.readEpochNow()
	flightKey := fmt.Sprintf("%s@%d@refill", processID, epoch)
	n.readMu.Lock()
	if n.readRefillFlight == nil {
		n.readRefillFlight = map[string]bool{}
	}
	if n.readRefillFlight[flightKey] {
		n.readMu.Unlock()
		return
	}
	n.readRefillFlight[flightKey] = true
	_, shares, _, primary := n.readEpochTerms(processID, p)
	share := shares[self]
	st := n.ensureReadStateLocked(processID, self, epoch)
	maxRefill := mathMulCap(share, types.ReadRefillCapMultiple)
	if share == 0 || st.Refill >= maxRefill {
		n.readMu.Unlock()
		return
	}
	want := maxRefill - st.Refill
	if primary == self {
		// Primary grants locally, capped by the epoch's outstanding allowance.
		total := n.grantReadRefillLocked(processID, self, epoch, want, share, p)
		st.Refill = total
		n.persistReadStateLocked(st)
		n.readMu.Unlock()
		return
	}
	n.readMu.Unlock()

	primaryEntry := n.primaryMotherEntry(p)
	base := n.motherURL(primaryEntry)
	if base == "" {
		n.readMu.Lock()
		delete(n.readRefillFlight, flightKey)
		n.readMu.Unlock()
		return
	}
	reqBody := struct {
		Process   string `json:"process"`
		Epoch     uint64 `json:"epoch"`
		Mother    string `json:"mother"`
		Requested uint64 `json:"requested"`
	}{processID, epoch, self, want}
	raw, _ := json.Marshal(reqBody)
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(base, "/")+"/read/refill", bytes.NewReader(raw))
	if err != nil {
		n.readMu.Lock()
		delete(n.readRefillFlight, flightKey)
		n.readMu.Unlock()
		return
	}
	req.Header.Set("Content-Type", "application/json")
	n.SignPeerRequest(req, raw)
	resp, err := fetchClient.Do(req)
	if err != nil {
		n.readMu.Lock()
		delete(n.readRefillFlight, flightKey)
		n.readMu.Unlock()
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		n.readMu.Lock()
		delete(n.readRefillFlight, flightKey)
		n.readMu.Unlock()
		return
	}
	var out struct {
		Total uint64 `json:"total"`
	}
	if json.NewDecoder(resp.Body).Decode(&out) != nil {
		n.readMu.Lock()
		delete(n.readRefillFlight, flightKey)
		n.readMu.Unlock()
		return
	}
	n.readMu.Lock()
	st = n.ensureReadStateLocked(processID, self, epoch)
	if out.Total > st.Refill {
		st.Refill = out.Total
		n.persistReadStateLocked(st)
	}
	n.readMu.Unlock()
}

// grantReadRefillLocked grants up to want additional refill to mother for
// epoch, respecting the per-mother 2x share cap and the aggregate epoch
// allowance. Caller must hold n.readMu.
func (n *Node) grantReadRefillLocked(processID, mother string, epoch, want, share uint64, p *types.Process) uint64 {
	existing := n.storedReadGrant(processID, mother, epoch)
	maxRefill := mathMulCap(share, types.ReadRefillCapMultiple)
	if existing >= maxRefill {
		return existing
	}
	add := maxRefill - existing
	if want > 0 && want < add {
		add = want
	}
	// Aggregate outstanding refills across mothers cannot exceed the epoch
	// allowance.
	allowance, shares, mothers, _ := n.readEpochTerms(processID, p)
	var outstanding uint64
	for _, m := range mothers {
		outstanding += n.storedReadGrant(processID, m, epoch)
	}
	if allowance <= outstanding {
		return existing
	}
	if add > allowance-outstanding {
		add = allowance - outstanding
	}
	total := existing + add
	n.storeReadGrant(processID, mother, epoch, total)
	if p != nil {
		_ = shares
	}
	return total
}

// maybeReportReadEpoch reports this mother's statement for prevEpoch to the
// primary during the grace window. Late/missing reports are ignored by the
// primary and charged the full share.
func (n *Node) maybeReportReadEpoch(processID string, p *types.Process, prevEpoch uint64) {
	if n.Engine == nil || p == nil || prevEpoch == 0 {
		return
	}
	self, ok := n.readIsMotherOf(p)
	if !ok {
		return
	}
	flightKey := fmt.Sprintf("%s@%d@report", processID, prevEpoch)
	n.readMu.Lock()
	if n.readReportFlight == nil {
		n.readReportFlight = map[string]bool{}
	}
	if n.readReportFlight[flightKey] {
		n.readMu.Unlock()
		return
	}
	n.readReportFlight[flightKey] = true
	stmt, err := n.buildReadStatement(processID, p, self, prevEpoch)
	if err != nil {
		delete(n.readReportFlight, flightKey)
		n.readMu.Unlock()
		return
	}
	// Mark local state reported.
	if st := n.ensureReadStateLocked(processID, self, prevEpoch); st != nil {
		st.Reported = true
		n.persistReadStateLocked(st)
	}
	_, _, _, primary := n.readEpochTerms(processID, p)
	n.readMu.Unlock()

	n.storeReadStatement(stmt)
	if primary == self {
		return
	}
	primaryEntry := n.primaryMotherEntry(p)
	base := n.motherURL(primaryEntry)
	if base == "" {
		n.readMu.Lock()
		delete(n.readReportFlight, flightKey)
		n.readMu.Unlock()
		return
	}
	raw, _ := json.Marshal(stmt)
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(base, "/")+"/read/report", bytes.NewReader(raw))
	if err != nil {
		n.readMu.Lock()
		delete(n.readReportFlight, flightKey)
		n.readMu.Unlock()
		return
	}
	req.Header.Set("Content-Type", "application/json")
	n.SignPeerRequest(req, raw)
	resp, err := fetchClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			resp.Body.Close()
		}
		n.readMu.Lock()
		delete(n.readReportFlight, flightKey)
		n.readMu.Unlock()
		return
	}
	resp.Body.Close()
}

// maybeSettleReadEpoch has the primary mother submit one readsettle for a
// closed epoch. Missing reports are charged the mother's full share. The
// aggregate total is capped at the epoch allowance so the settle is always
// conservation-safe.
func (n *Node) maybeSettleReadEpoch(processID string, p *types.Process, prevEpoch uint64) {
	if n.Engine == nil || p == nil || prevEpoch == 0 || processID == scp.GenesisTokenID {
		return
	}
	_, _, _, primary := n.readEpochTerms(processID, p)
	self := strings.ToLower(n.motherKey())
	if primary != self {
		return
	}
	key := fmt.Sprintf("%s@%d@settle", processID, prevEpoch)
	n.readMu.Lock()
	if n.readSettleFlight == nil {
		n.readSettleFlight = map[string]bool{}
	}
	if n.readSettleFlight[key] {
		n.readMu.Unlock()
		return
	}
	// Never settle twice (also guards across restarts via settled state).
	if st := n.ensureReadStateLocked(processID, self, prevEpoch); st != nil && st.Settled {
		n.readSettleFlight[key] = true
		n.readMu.Unlock()
		return
	}
	allowance, shares, mothers, _ := n.readEpochTerms(processID, p)
	type pair struct {
		mother string
		used   uint64
		hash   hash.H256
	}
	var pairs []pair
	var total uint64
	for _, m := range mothers {
		share := shares[m]
		refill := n.storedReadGrant(processID, m, prevEpoch)
		if m == self {
			if st := n.ensureReadStateLocked(processID, self, prevEpoch); st != nil && st.Refill > refill {
				refill = st.Refill
			}
		}
		capTotal, _ := readCap(share, refill)
		var used uint64
		var stmtHash hash.H256
		var report *types.ReadStatement
		if m == self {
			// Always load/build the local statement (including a zero-read
			// report) so restart does not lose usage or force a full-share charge.
			report, _ = n.buildReadStatement(processID, p, m, prevEpoch)
			if report != nil {
				used = report.Used
				stmtHash = readStatementHash(report)
			}
		}
		if report == nil {
			report = n.loadReadReport(processID, m, prevEpoch)
			if report != nil {
				used = report.Used
				stmtHash = readStatementHash(report)
			}
		}
		if report == nil {
			// Missing or late report: charge the full share.
			used = share
			stmtHash = readMissingStatementHash(processID, prevEpoch, m)
		} else if used > capTotal {
			used = capTotal
			stmtHash = readMissingStatementHash(processID, prevEpoch, m)
		}
		if used == 0 || stmtHash == (hash.H256{}) {
			continue
		}
		pairs = append(pairs, pair{mother: m, used: used, hash: stmtHash})
		total += used
	}
	// Cap aggregate at the epoch allowance (deterministically trim from the
	// end of the canonical mother order).
	if total > allowance {
		excess := total - allowance
		for i := len(pairs) - 1; i >= 0 && excess > 0; i-- {
			if pairs[i].used <= excess {
				excess -= pairs[i].used
				pairs[i].used = 0
			} else {
				pairs[i].used -= excess
				excess = 0
			}
		}
		kept := pairs[:0]
		total = 0
		for _, pr := range pairs {
			if pr.used > 0 {
				kept = append(kept, pr)
				total += pr.used
			}
		}
		pairs = kept
	}
	if len(pairs) == 0 || total == 0 {
		// Nothing to settle: mark settled locally so it is not retried.
		if st := n.ensureReadStateLocked(processID, self, prevEpoch); st != nil {
			st.Settled = true
			n.persistReadStateLocked(st)
		}
		n.readSettleFlight[key] = true
		n.readMu.Unlock()
		return
	}
	parts := []string{readSettleMsgAction, processID, strconv.FormatUint(prevEpoch, 10), strconv.FormatUint(total, 10)}
	for _, pr := range pairs {
		parts = append(parts, fmt.Sprintf("%s:%d:%x", pr.mother, pr.used, pr.hash))
	}
	data := strings.Join(parts, " ")
	n.readSettleFlight[key] = true
	n.readMu.Unlock()

	if _, err := n.SubmitPriority(scp.GenesisTokenID, data, 0, types.PriorityLow, false); err != nil {
		n.readMu.Lock()
		delete(n.readSettleFlight, key)
		n.readMu.Unlock()
	}
}

const readSettleMsgAction = "readsettle"

// tickReadEpochs drives node-local reporting and primary settlement for all
// processes this node mothers. It uses the global height clock, so a
// read-only process advances epochs too.
func (n *Node) tickReadEpochs() {
	if n.Engine == nil {
		return
	}
	cur := n.readEpochNow()
	off := n.readEpochOffset()
	if cur <= 1 {
		return
	}
	prev := cur - 1
	grace := types.ReadEpochGrace()
	for _, pid := range n.Engine.Processes() {
		if pid == scp.GenesisTokenID {
			continue
		}
		p, ok := n.Engine.GetProcess(pid)
		if !ok {
			continue
		}
		if _, isMother := n.readIsMotherOf(p); !isMother {
			continue
		}
		if off < grace {
			n.maybeReportReadEpoch(pid, p, prev)
		} else {
			n.maybeSettleReadEpoch(pid, p, prev)
		}
	}
}

// onReadEpochCommit updates local epoch state when a readsettle log commits.
func (n *Node) onReadEpochCommit(l *types.ExecutionLog) {
	if l == nil || l.Failed || l.ProcessID != scp.GenesisTokenID {
		return
	}
	fields := strings.Fields(string(l.Inputs))
	if len(fields) < 4 || fields[0] != "settle" || fields[1] != readSettleMsgAction {
		return
	}
	processID := fields[2]
	epoch, err := strconv.ParseUint(fields[3], 10, 64)
	if err != nil {
		return
	}
	self := strings.ToLower(n.motherKey())
	key := fmt.Sprintf("%s@%d@settle", processID, epoch)
	refillKey := fmt.Sprintf("%s@%d@refill", processID, epoch)
	n.readMu.Lock()
	if st := n.ensureReadStateLocked(processID, self, epoch); st != nil {
		st.Settled = true
		n.persistReadStateLocked(st)
	}
	if n.readSettleFlight != nil {
		n.readSettleFlight[key] = true
	}
	if n.readRefillFlight != nil {
		delete(n.readRefillFlight, refillKey)
	}
	n.readMu.Unlock()
}

// handleReadReportHTTP receives a signed epoch statement from a mother on the
// primary. It is gated by the signed peer auth wrapper at registration.
func (n *Node) handleReadReportHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var stmt types.ReadStatement
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&stmt); err != nil {
		http.Error(w, "bad statement", http.StatusBadRequest)
		return
	}
	if !verifyReadStatement(&stmt) {
		http.Error(w, "invalid statement signature", http.StatusForbidden)
		return
	}
	if addr, ok := r.Context().Value(peerAddrCtxKey{}).(hash.H256); ok {
		if !strings.EqualFold(fmt.Sprintf("%x", addr), stmt.Mother) {
			http.Error(w, "statement mother is not the caller", http.StatusForbidden)
			return
		}
	}
	p, ok := n.Engine.GetProcess(stmt.Process)
	if !ok {
		http.Error(w, "unknown process", http.StatusNotFound)
		return
	}
	mothers, _ := n.readCanonicalMothers(p)
	member := false
	for _, m := range mothers {
		if strings.EqualFold(m, stmt.Mother) {
			member = true
			break
		}
	}
	if !member {
		http.Error(w, "not a mother of this process", http.StatusForbidden)
		return
	}
	// Late reports (after the grace window) are ignored and charged full share.
	cur := n.readEpochNow()
	if stmt.Epoch == 0 || stmt.Epoch != cur-1 || n.readEpochOffset() >= types.ReadEpochGrace() {
		http.Error(w, "late report", http.StatusConflict)
		return
	}
	n.storeReadStatement(&stmt)
	w.WriteHeader(http.StatusOK)
}

// handleReadRefillHTTP grants a mother additional read allowance on the
// primary. Signed peer gated at registration; the caller must be the mother
// named in the request.
func (n *Node) handleReadRefillHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Process   string `json:"process"`
		Epoch     uint64 `json:"epoch"`
		Mother    string `json:"mother"`
		Requested uint64 `json:"requested"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	req.Mother = strings.ToLower(req.Mother)
	if addr, ok := r.Context().Value(peerAddrCtxKey{}).(hash.H256); ok {
		if !strings.EqualFold(fmt.Sprintf("%x", addr), req.Mother) {
			http.Error(w, "refill mother is not the caller", http.StatusForbidden)
			return
		}
	}
	p, ok := n.Engine.GetProcess(req.Process)
	if !ok {
		http.Error(w, "unknown process", http.StatusNotFound)
		return
	}
	_, _, _, primary := n.readEpochTerms(req.Process, p)
	if primary != strings.ToLower(n.motherKey()) {
		http.Error(w, "not the primary mother", http.StatusMisdirectedRequest)
		return
	}
	cur := n.readEpochNow()
	if req.Epoch != cur {
		http.Error(w, "stale epoch", http.StatusConflict)
		return
	}
	n.readMu.Lock()
	_, shares, _, _ := n.readEpochTerms(req.Process, p)
	total := n.grantReadRefillLocked(req.Process, req.Mother, req.Epoch, req.Requested, shares[req.Mother], p)
	n.readMu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]uint64{"total": total})
}

// handleAuditStatement serves a mother's signed statement for an epoch.
func (n *Node) handleAuditStatement(w http.ResponseWriter, r *http.Request) {
	processID := r.URL.Query().Get("process")
	mother := strings.ToLower(r.URL.Query().Get("mother"))
	epoch, err := strconv.ParseUint(r.URL.Query().Get("epoch"), 10, 64)
	if processID == "" || mother == "" || err != nil || epoch == 0 {
		http.Error(w, "missing process, mother or epoch", http.StatusBadRequest)
		return
	}
	var raw []byte
	if n.store != nil {
		raw, _ = n.store.Get(readStatementStoreKey(processID, mother, epoch))
	}
	if len(raw) == 0 {
		http.Error(w, "statement not found", http.StatusNotFound)
		return
	}
	var stmt types.ReadStatement
	if json.Unmarshal(raw, &stmt) != nil || !verifyReadStatement(&stmt) {
		http.Error(w, "invalid statement", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(&stmt)
}

// handleAuditReceipts serves a page of a mother's receipt hash chain. Page
// size is bounded so a peer cannot force unbounded work.
func (n *Node) handleAuditReceipts(w http.ResponseWriter, r *http.Request) {
	processID := r.URL.Query().Get("process")
	mother := strings.ToLower(r.URL.Query().Get("mother"))
	epoch, err := strconv.ParseUint(r.URL.Query().Get("epoch"), 10, 64)
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	size, _ := strconv.Atoi(r.URL.Query().Get("size"))
	if processID == "" || mother == "" || err != nil || epoch == 0 {
		http.Error(w, "missing process, mother or epoch", http.StatusBadRequest)
		return
	}
	if size <= 0 {
		size = 64
	}
	if size > 256 {
		size = 256
	}
	if page < 0 {
		page = 0
	}
	start := uint64(page*size) + 1
	end := start + uint64(size) - 1
	var receipts []types.ReadReceipt
	if n.store != nil {
		_ = n.store.Scan([]byte(fmt.Sprintf("%sreceipt/%s/%d/%s/", readStorePrefix, processID, epoch, mother)), func(key, value []byte) error {
			var rec types.ReadReceipt
			if json.Unmarshal(value, &rec) != nil {
				return nil
			}
			if rec.Seq >= start && rec.Seq <= end {
				receipts = append(receipts, rec)
			}
			return nil
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"process":  processID,
		"mother":   mother,
		"epoch":    epoch,
		"page":     page,
		"receipts": receipts,
	})
}
