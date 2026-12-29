package scp

// W7 — the fee-fold (settlement-in-hb-sequence). Before this wave, every
// non-hb log performed its HB-ledger effects as commit-time SIDE-WRITES:
// settleFee debited the payer, settlePayments credited the Fund / Read Pool /
// executor / children / owner, spawns
// funded endowments and topups moved money — all in the ARRIVAL order of
// that log on that node, interleaved arbitrarily with hb's own logs whose
// diffs carry ABSOLUTE balances computed from an exec-time snapshot. The
// final hb balance was therefore a function of the local arrival order:
// two nodes holding byte-identical logs could fork (test-proven — the
// pre-fold order-independence test applied one settlement-heavy log set in
// two orders and got two hb roots).
//
// The fold removes the interleaving: a log's HB effects are sealed into its
// SIGNED body as a `settle …` instruction (an async emission to hb),
// delivered by the node's IPC layer like any notice, and executed as a log
// in HB'S OWN SLOT SEQUENCE — the mutation is recomputed from hb's state at
// exactly that slot on every node. hb state is now a pure function of hb's
// log sequence: the arrival order of other processes' logs never touches it.
//
// W7b (landed) folded the LAST hb writer: the autoscaler's scale-cost debit
// (DeductProcessBalance, node.go scaleAddMother/scaleRemoveMother), a
// node-local write made only by the scaling node. Live-measured before the
// fold: 744 attempts in ~12 min drained 7.44e17 mHB per core wallet on n1
// while n2/n3/n4 (no autoscaler) stayed byte-identical; the historical live
// delta (1.3e16 = 13 × ScaleCost) matches the same writer. The charge now
// travels as a node-signed `bill <process> <amount>` message to hb, executed
// as a settle log — `settle bill <amount> <procwallet>` — in hb's own slot
// sequence, and only a COMPLETED scale operation is billed: a failed
// candidate search does no work and pays nothing (the old per-attempt debit
// was the drain above). Admission authorizes bills by mothership (only a
// process's own mother may bill it); see IsBillRequest / handleBill /
// applyBillSettlementLocked.
//
// Trust shape: the instruction is bound into the parent's signed body (a
// tampered delivery fails the IPC emission check), hb's acting mother only
// accepts the CANONICAL instruction recomputed from the committed parent
// (handleSettlement), and every applier re-derives the mutation from the
// signed log alone — no applier needs the parent, the registry, or any
// node-local view.

import (
	"context"
	"encoding/hex"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/econ"
	"github.com/harambeeprotocolke/core/types"
)

// settlementAction is the reserved IPC action + log-input prefix carrying a
// folded settlement.
const settlementAction = "settle"

// IsSettlementRequest reports whether msg is a folded-settlement delivery:
// an IPC message (FromProcess set) whose routed payload is a settle
// instruction. The node's admission path exempts these from the economic
// floors (they are fee-free engine messages), and the engine routes them to
// handleSettlement instead of the target's VM.
func IsSettlementRequest(msg types.Message) bool {
	return msg.FromProcess != "" && strings.HasPrefix(string(msg.Data), settlementAction+" ")
}

// BillAction is the direct (node-signed) message prefix carrying a W7b
// scale-cost bill, and the settlement kind its committed log carries. The
// node layer builds bill message data with it; the engine routes and applies
// by it.
const BillAction = "bill"

// IsBillRequest reports whether msg is a scale-cost bill: a DIRECT message
// (FromProcess empty) to hb whose payload is a bill instruction. Admission
// exempts these from the economic floors and authorizes them by mothership
// (node.validateBill); the engine routes them to handleBill instead of the
// token VM, which has no `bill` action.
func IsBillRequest(msg types.Message) bool {
	return msg.FromProcess == "" && msg.ProcessID == GenesisTokenID &&
		strings.HasPrefix(string(msg.Data), BillAction+" ")
}

// ReadSettleAction is the direct (node-signed) message prefix carrying a
// read-epoch settlement. The primary mother of a process sends it to hb at
// epoch close; it debits the process wallet once for all reads served in
// the epoch and credits Fund / Read Pool / serving mothers / owner.
const ReadSettleAction = "readsettle"

// IsReadSettleRequest reports whether msg is a read-epoch settlement.
func IsReadSettleRequest(msg types.Message) bool {
	return msg.FromProcess == "" && msg.ProcessID == GenesisTokenID &&
		strings.HasPrefix(string(msg.Data), ReadSettleAction+" ")
}

// IsEngineManaged reports whether a message's execution is intercepted by
// the engine rather than the target's VM: folded settlements, bills, IPC
// topups, and the owner/management command shapes (topup, setfeepolicy,
// setowner, mint, delete). These messages have NO VM action, so any path
// that executes messages directly through the VM — the batch coordinator's
// SendMessageAtSlot entry — would turn each of them into a deterministic
// FAILED log. Such paths must decline and let the sequential SendMessage
// path (which routes every engine branch) take them.
//
// The direct-command arm matches by SHAPE only: the owner gate itself lives
// in SendMessage (it needs the registry), and a shape match on a non-owner
// sender is simply drained sequentially — where the VM rejects it exactly
// as it would have in the batch.
func IsEngineManaged(msg types.Message) bool {
	if IsSettlementRequest(msg) || IsBillRequest(msg) || IsReadSettleRequest(msg) {
		return true
	}
	data := string(msg.Data)
	if msg.FromProcess != "" {
		return strings.HasPrefix(data, "topup ")
	}
	if data == "delete" {
		return true
	}
	for _, prefix := range []string{"topup ", "setfeepolicy ", "setowner ", "mint "} {
		if strings.HasPrefix(data, prefix) {
			return true
		}
	}
	return false
}

// MotherContainsAddr reports whether addr is one of the mother entries, in
// canonical key form (case-insensitive hex). The node's admission check and
// the engine's own authorization share this rule so the two layers can never
// disagree on which senders may bill a process.
func MotherContainsAddr(mothers []string, addr hash.H256) bool {
	want := hexLower(addr)
	for _, m := range mothers {
		entry := strings.TrimSpace(m)
		if strings.EqualFold(entry, want) {
			return true
		}
		if h, ok := canonicalHex32(entry); ok && h == want {
			return true
		}
	}
	return false
}

// ProcessMothers returns a copy of a process's mother list, for callers that
// must judge membership without holding the engine lock (the node's bill
// admission) — the registry mutates under s.mu, so the caller gets a copy it
// can read freely.
func (s *SCP) ProcessMothers(processID string) ([]string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.processes[processID]
	if !ok {
		return nil, false
	}
	return append([]string(nil), p.Mothers...), true
}

// ProcessWalletCanPay reports whether a process's wallet covers amount. The
// second result is false when this node cannot judge — it holds no hb ledger
// (or the process does not exist) — and callers must read that as "unknown",
// never as "cannot pay".
func (s *SCP) ProcessWalletCanPay(processID string, amount uint64) (bool, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.processes[processID]
	if !ok {
		return false, false
	}
	if _, haveLedger := s.hbLedger(); !haveLedger {
		return false, false
	}
	return s.procWalletCanPayLocked(p, amount), true
}

// isSettlementLog reports whether a committed log is a folded settlement.
// The non-failed guard mirrors isManagementLog: a settle refusal returns an
// error and commits nothing (the mutation either lands at its slot or no log
// exists), so a settle-shaped FAILED log can only be a rejected stranger's
// attempt — replaying it as a mutation would print balances out of garbage.
// The process guard is load-bearing: ONLY hb's own logs may carry the
// settlement mutation. A settle-shaped log on any other process is just data
// for that process's own runtime — never a route into the hb ledger (a
// mother of another process cannot write balances through this path).
func isSettlementLog(log *types.ExecutionLog) bool {
	return log != nil && !log.Failed && log.ProcessID == GenesisTokenID &&
		strings.HasPrefix(string(log.Inputs), settlementAction+" ")
}

// settlementFolds reports whether this process's HB-ledger effects are
// folded into a settle log: ledger mode, and not hb itself — hb's own logs
// already execute inside hb's sequence, so their settlement stays in place
// (in-sequence by construction). Caller must hold s.mu.
func (s *SCP) settlementFolds(p *types.Process) bool {
	if p == nil || p.ID == GenesisTokenID {
		return false
	}
	_, haveLedger := s.hbLedger()
	return haveLedger
}

// settlementEligible is settlementFolds plus the emission precondition: hb
// must be a registered process, or there is nobody to deliver the settle
// instruction to. Called from execLog / PublishSpawn / handleTopUp — none of
// which hold the engine lock, so it takes a short read lock itself.
func (s *SCP) settlementEligible(p *types.Process) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.settlementFolds(p) {
		return false
	}
	_, ok := s.processes[GenesisTokenID]
	return ok
}

// hexLower renders an address the way ledger keys and instructions do.
func hexLower(a hash.H256) string { return hex.EncodeToString(a[:]) }

// settlementPolicyMode renders the process's fee policy as the instruction's
// mode token. The origin bakes its choice into the signed instruction; every
// applier derives the debits from the mode alone.
func settlementPolicyMode(p *types.Process) string {
	switch p.FeePolicy {
	case types.FeePolicySenderPays:
		return "sender"
	case types.FeePolicySplit:
		return fmt.Sprintf("split:%d", p.FeeSplit)
	default:
		return "owner"
	}
}

// settlementInstruction builds the canonical settle payload for a committed
// log of process p — the exact instruction sealed into the log's signed body
// and the exact instruction hb's acting mother accepts. The payload excludes
// the "settle " action prefix (the IPC layer adds it; the settle log's input
// is the routed message data).
//
// Shapes (amounts decimal mHB, addresses lowercase hex, owner may be zero):
//
//	fee <mode> <fee> <sender> <procwallet> <executor> <owner> ok|failed [children…]
//	spawn <fee> <endowment> <deployer> <procwallet> <executor> <owner>
//	topup <amount> <sender> <procwallet>
//	bill <amount> <procwallet>    (W7b — origin-built by handleBill, no parent)
func (s *SCP) settlementInstruction(log *types.ExecutionLog, p *types.Process) (string, error) {
	if log == nil {
		return "", fmt.Errorf("scp: settle: nil parent log")
	}
	sender := hexLower(log.Sender)
	executor := hexLower(log.ExecutorID)
	owner := hexLower(log.Owner)
	if log.Spawn != nil {
		sp := log.Spawn
		return fmt.Sprintf("spawn %d %d %s %s %s %s",
			log.Fee, spawnEndowment(sp), sender, ProcWalletHex(sp), executor, owner), nil
	}
	if strings.HasPrefix(string(log.Inputs), "topup ") {
		fields := strings.Fields(string(log.Inputs))
		if len(fields) != 2 {
			return "", fmt.Errorf("scp: settle: malformed topup %q", log.Inputs)
		}
		amount, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || amount == 0 {
			return "", fmt.Errorf("scp: settle: malformed topup amount %q", fields[1])
		}
		if p == nil {
			return "", fmt.Errorf("scp: settle: topup target %q not registered", log.ProcessID)
		}
		return fmt.Sprintf("topup %d %s %s", amount, sender, ProcWalletHex(p)), nil
	}
	mode, wallet := "owner", ""
	if p != nil {
		mode = settlementPolicyMode(p)
		wallet = ProcWalletHex(p)
	}
	verdict := "ok"
	if log.Failed {
		verdict = "failed"
	}
	parts := []string{"fee", mode, strconv.FormatUint(log.Fee, 10), sender, wallet, executor, owner, verdict}
	for _, c := range log.ChildIDs {
		parts = append(parts, hexLower(c))
	}
	return strings.Join(parts, " "), nil
}

// appendSettlementEmission seals the fold instruction for a committed log
// into the log's signed body as an async emission to hb. Called by the
// producing paths (execLog for messages, PublishSpawn, handleTopUp) BEFORE
// the log is signed: the emission is a chain fact, so the delivery can be
// verified against it and the instruction cannot be tampered with in
// transit.
func (s *SCP) appendSettlementEmission(log *types.ExecutionLog, p *types.Process) {
	if log == nil || !s.settlementEligible(p) {
		return
	}
	if log.Fee == 0 {
		return
	}
	instr, err := s.settlementInstruction(log, p)
	if err != nil || instr == "" {
		return
	}
	log.Messages = append(log.Messages, types.OutgoingMessage{
		Target: GenesisTokenID,
		Action: settlementAction,
		Data:   []byte(instr),
	})
}

// handleSettlement executes a folded settlement delivered to hb: it verifies
// the message against the parent's SIGNED emission and the canonical
// instruction, builds a fee-free management-shaped log, and commits it —
// the mutation runs under the commit lock, inside hb's own slot sequence.
func (s *SCP) handleSettlement(ctx context.Context, msg types.Message, p *types.Process, signer Signer, slot uint64) (*types.ExecutionLog, error) {
	if p == nil || p.ID != GenesisTokenID {
		return nil, fmt.Errorf("scp: settle: target %q is not the genesis token", msg.ProcessID)
	}
	// The parent must be a committed chain fact on this node: the IPC
	// admission (validateIPCBound) required it before the message was
	// accepted; this is the engine's own last line of defense.
	parent, err := s.PublishedLog(msg.ParentTxID)
	if err != nil {
		return nil, err
	}
	if parent == nil {
		return nil, fmt.Errorf("%w: settle parent %x", types.ErrParentLogMissing, msg.ParentTxID)
	}
	if parent.ProcessID != msg.FromProcess {
		return nil, fmt.Errorf("scp: settle: parent %x belongs to %q, not %q", msg.ParentTxID, parent.ProcessID, msg.FromProcess)
	}
	if msg.EmitIndex >= uint64(len(parent.Messages)) {
		return nil, fmt.Errorf("scp: settle: emission %d out of range on parent %x", msg.EmitIndex, msg.ParentTxID)
	}
	em := parent.Messages[msg.EmitIndex]
	if em.Action != settlementAction || em.Target != GenesisTokenID || em.Sync {
		return nil, fmt.Errorf("scp: settle: message is not the parent's settlement emission")
	}
	if string(msg.Data) != settlementAction+" "+string(em.Data) {
		return nil, fmt.Errorf("scp: settle: payload does not match the parent's signed emission")
	}
	emitter, ok := s.GetProcess(parent.ProcessID)
	if !ok {
		return nil, fmt.Errorf("scp: settle: emitter %q not registered", parent.ProcessID)
	}
	if msg.From != ProcWallet(emitter) {
		return nil, fmt.Errorf("scp: settle: From is not the wallet of emitter %q", parent.ProcessID)
	}
	// Canonical instruction: the ONLY shape a mother may have sealed. A
	// fabricated emission inside a signed parent (a dishonest mother) fails
	// here — amounts, payees and mode must all recompute from the parent's
	// own signed fields.
	want, err := s.settlementInstruction(parent, emitter)
	if err != nil || want == "" || want != string(em.Data) {
		return nil, fmt.Errorf("scp: settle: instruction is not the canonical settlement of parent %x", parent.TxID)
	}
	output := []byte("ok settle " + string(em.Data))
	log := &types.ExecutionLog{
		ProcessID:      p.ID,
		MsgID:          msg.ID,
		Inputs:         msg.Data,
		Outputs:        output,
		Children:       0,
		StorageTerm:    p.StorageTerm,
		MotherTarget:   p.MotherTarget,
		Priority:       msg.Priority,
		Slot:           slot,
		Fee:            0, // engine-internal: the parent already paid; folding is free
		Owner:          p.Owner,
		Sender:         msg.From,
		ExecutorID:     signer.Address(),
		ExecutorPubKey: signer.PublicKeyBytes(),
		Timestamp:      types.Now(),
		Status:         types.StatusSubmitted,
		FromProcess:    msg.FromProcess,
		ParentTxID:     msg.ParentTxID,
	}
	if err := signLog(log, signer); err != nil {
		return nil, err
	}
	return s.commitSettlement(p, log)
}

// handleBill executes a scale-cost bill delivered to hb (W7b): a node-signed
// direct message, authorized ONLY from a mother of the billed process. The
// charge becomes a settle log in hb's own slot sequence, so the debit is a
// chain fact every replica derives from hb's sequence alone — the exact
// mutation applySettlementMutationLocked would have to reproduce is just one
// wallet debit:
//
//	bill <process> <amount>            (message, node-signed, fee-free)
//	settle bill <amount> <procwallet>  (committed log input)
//
// The affordability pre-check is read-only and runs before the log is built;
// the exact debit runs under the commit lock (applyBillSettlementLocked), so
// a wallet drained between check and slot voids the bill — no log, no debt
// (and every replica, replaying the same sequence, reaches the same verdict).
func (s *SCP) handleBill(ctx context.Context, msg types.Message, p *types.Process, signer Signer, slot uint64) (*types.ExecutionLog, error) {
	if p == nil || p.ID != GenesisTokenID {
		return nil, fmt.Errorf("scp: bill: target %q is not the genesis token", msg.ProcessID)
	}
	fields := strings.Fields(string(msg.Data))
	if len(fields) != 3 || fields[0] != BillAction {
		return nil, fmt.Errorf("scp: bill: malformed %q", msg.Data)
	}
	amount, err := strconv.ParseUint(fields[2], 10, 64)
	if err != nil || amount == 0 {
		return nil, fmt.Errorf("scp: bill: malformed amount %q", fields[2])
	}
	// One lock pass: snapshot the billed process's mothers and wallet and its
	// affordability together, so the authorization cannot race a registry
	// mutation or a ledger write.
	s.mu.RLock()
	billed, ok := s.processes[fields[1]]
	if !ok {
		s.mu.RUnlock()
		return nil, fmt.Errorf("scp: bill: billed process %q not registered", fields[1])
	}
	_, _, mothers, _ := s.readSettleTermsLocked(billed)
	wallet := ProcWalletHex(billed)
	canPay := s.procWalletCanPayLocked(billed, amount)
	s.mu.RUnlock()
	if !MotherContainsAddr(mothers, msg.From) {
		return nil, fmt.Errorf("scp: bill: %x is not a canonical mother of %q", msg.From, fields[1])
	}
	if !canPay {
		return nil, fmt.Errorf("%w: bill wallet %s cannot pay %d mHB", types.ErrTankEmpty, wallet, amount)
	}
	instr := fmt.Sprintf("%s %d %s", BillAction, amount, wallet)
	log := &types.ExecutionLog{
		ProcessID:      p.ID,
		MsgID:          msg.ID,
		Inputs:         []byte(settlementAction + " " + instr),
		Outputs:        []byte("ok " + settlementAction + " " + instr),
		Children:       0,
		StorageTerm:    p.StorageTerm,
		MotherTarget:   p.MotherTarget,
		Priority:       msg.Priority,
		Slot:           slot,
		Fee:            0, // engine-internal: a bill is a protocol action, not a paid message
		Owner:          p.Owner,
		Sender:         msg.From,
		ExecutorID:     signer.Address(),
		ExecutorPubKey: signer.PublicKeyBytes(),
		Timestamp:      types.Now(),
		Status:         types.StatusSubmitted,
	}
	if err := signLog(log, signer); err != nil {
		return nil, err
	}
	return s.commitSettlement(p, log)
}

// readSettlePair is one validated mother usage entry in a read settlement.
type readSettlePair struct {
	mother string
	used   uint64
	hash   hash.H256
}

func canonicalHex32(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) != 64 {
		return "", false
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", false
	}
	return s, true
}

// parseReadSettlePairs validates mother:used:statementHash entries. It rejects
// malformed, duplicate, zero-used, or duplicate-statement pairs.
func parseReadSettlePairs(raw []string) ([]readSettlePair, uint64, error) {
	if len(raw) == 0 {
		return nil, 0, fmt.Errorf("scp: readsettle: no pairs")
	}
	seenMother := map[string]bool{}
	seenHash := map[string]bool{}
	out := make([]readSettlePair, 0, len(raw))
	var sum uint64
	for _, entry := range raw {
		parts := strings.Split(entry, ":")
		if len(parts) != 3 {
			return nil, 0, fmt.Errorf("scp: readsettle: malformed pair %q", entry)
		}
		mother, ok := canonicalHex32(parts[0])
		if !ok {
			return nil, 0, fmt.Errorf("scp: readsettle: non-canonical mother %q", parts[0])
		}
		if seenMother[mother] {
			return nil, 0, fmt.Errorf("scp: readsettle: duplicate mother %q", mother)
		}
		used, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil || used == 0 {
			return nil, 0, fmt.Errorf("scp: readsettle: malformed used %q", parts[1])
		}
		h, ok := canonicalHex32(parts[2])
		if !ok {
			return nil, 0, fmt.Errorf("scp: readsettle: malformed statement hash %q", parts[2])
		}
		if h == strings.Repeat("0", 64) {
			return nil, 0, fmt.Errorf("scp: readsettle: zero statement hash")
		}
		if seenHash[h] {
			return nil, 0, fmt.Errorf("scp: readsettle: duplicate statement hash %q", h)
		}
		if sum > math.MaxUint64-used {
			return nil, 0, fmt.Errorf("scp: readsettle: used overflow")
		}
		sum += used
		seenMother[mother] = true
		seenHash[h] = true
		var hh hash.H256
		rawH, _ := hex.DecodeString(h)
		copy(hh[:], rawH)
		out = append(out, readSettlePair{mother: mother, used: used, hash: hh})
	}
	return out, sum, nil
}

// canonicalMotherKeyLocked resolves a process.Mothers entry to its canonical
// 32-byte hex key. Caller must hold s.mu (read or write).
func (s *SCP) canonicalMotherKeyLocked(entry string) string {
	if h, ok := canonicalHex32(entry); ok {
		return h
	}
	if s.ring != nil {
		if id := s.ring.URLToNodeID(entry); id != "" {
			if h, ok := canonicalHex32(id); ok {
				return h
			}
			return strings.ToLower(id)
		}
	}
	if s.selfNodeID != "" && (entry == s.selfURL || strings.EqualFold(entry, s.selfNodeID)) {
		return strings.ToLower(s.selfNodeID)
	}
	return strings.ToLower(strings.TrimSpace(entry))
}

// readSettleTermsLocked derives the deterministic epoch allowance and shares
// for a billed process from replicated inputs. Caller must hold s.mu.
func (s *SCP) readSettleTermsLocked(p *types.Process) (uint64, map[string]uint64, []string, string) {
	seen := map[string]bool{}
	mothers := make([]string, 0, len(p.Mothers))
	for _, m := range p.Mothers {
		k := s.canonicalMotherKeyLocked(m)
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		mothers = append(mothers, k)
	}
	primary := s.canonicalMotherKeyLocked(p.PrimaryMother)
	if primary == "" && len(mothers) > 0 {
		primary = mothers[0]
	}
	if primary != "" && !seen[primary] {
		mothers = append([]string{primary}, mothers...)
	}
	allowance := econ.ReadEpochBudget(s.procWalletBalanceLocked(p))
	bondOf := func(m string) uint64 {
		raw, err := hex.DecodeString(m)
		if err != nil || len(raw) != 32 {
			return 0
		}
		var addr hash.H256
		copy(addr[:], raw)
		b := s.BondOf(addr)
		if b == nil || b.Sign() <= 0 {
			return 0
		}
		if b.BitLen() > 64 {
			return math.MaxUint64
		}
		return b.Uint64()
	}
	paused := func(m string) bool {
		raw, err := hex.DecodeString(m)
		if err != nil || len(raw) != 32 {
			return false
		}
		var addr hash.H256
		copy(addr[:], raw)
		return s.StakePaused(addr)
	}
	active := func(m string) bool { return !paused(m) }
	shares := ComputeReadShares(mothers, primary, bondOf, paused, active, allowance)
	return allowance, shares, mothers, primary
}

func readCapTotal(share uint64) uint64 {
	mult := types.ReadRefillCapMultiple
	if mult == 0 {
		return share
	}
	if share > math.MaxUint64/mult {
		return math.MaxUint64
	}
	refill := share * mult
	if refill > math.MaxUint64-share {
		return math.MaxUint64
	}
	return share + refill
}

// handleReadSettle commits a read-epoch settlement: one debit of the billed
// process's wallet for all reads served in the epoch, plus credits to Fund,
// Read Pool, serving mothers (proportional to used), and owner.
// Authorized by the billed process's canonical primary mother.
func (s *SCP) handleReadSettle(ctx context.Context, msg types.Message, p *types.Process, signer Signer, slot uint64) (*types.ExecutionLog, error) {
	if p == nil || p.ID != GenesisTokenID {
		return nil, fmt.Errorf("scp: readsettle: target %q is not the genesis token", msg.ProcessID)
	}
	fields := strings.Fields(string(msg.Data))
	if len(fields) < 5 || fields[0] != ReadSettleAction {
		return nil, fmt.Errorf("scp: readsettle: malformed %q", msg.Data)
	}
	processID := fields[1]
	if processID == "" {
		return nil, fmt.Errorf("scp: readsettle: missing process")
	}
	epoch, err := strconv.ParseUint(fields[2], 10, 64)
	if err != nil || epoch == 0 {
		return nil, fmt.Errorf("scp: readsettle: malformed epoch %q", fields[2])
	}
	total, err := strconv.ParseUint(fields[3], 10, 64)
	if err != nil || total == 0 {
		return nil, fmt.Errorf("scp: readsettle: malformed total %q", fields[3])
	}
	pairs, sum, err := parseReadSettlePairs(fields[4:])
	if err != nil {
		return nil, err
	}
	if sum != total {
		return nil, fmt.Errorf("scp: readsettle: total %d != sum(pairs) %d", total, sum)
	}
	s.mu.RLock()
	billed, ok := s.processes[processID]
	if !ok {
		s.mu.RUnlock()
		return nil, fmt.Errorf("scp: readsettle: billed process %q not registered", processID)
	}
	allowance, shares, mothers, primary := s.readSettleTermsLocked(billed)
	wallet := ProcWalletHex(billed)
	owner := hexLower(billed.Owner)
	canPay := s.procWalletCanPayLocked(billed, total)
	s.mu.RUnlock()
	if primary == "" || !strings.EqualFold(hexLower(msg.From), primary) {
		return nil, fmt.Errorf("scp: readsettle: %x is not the canonical primary mother of %q", msg.From, processID)
	}
	// Settlement epoch cannot be in the future.
	curHeight := s.Height()
	if curHeight < 0 {
		curHeight = 0
	}
	epochLen := types.ReadEpochLength()
	if epochLen == 0 {
		epochLen = types.ReadEpochSlots
	}
	currentEpoch := uint64(curHeight)/epochLen + 1
	if epoch > currentEpoch {
		return nil, fmt.Errorf("scp: readsettle: epoch %d is in the future (current %d)", epoch, currentEpoch)
	}
	if total > allowance {
		return nil, fmt.Errorf("scp: readsettle: total %d exceeds epoch allowance %d", total, allowance)
	}
	member := map[string]bool{}
	for _, m := range mothers {
		member[m] = true
	}
	for _, pr := range pairs {
		if !member[pr.mother] {
			return nil, fmt.Errorf("scp: readsettle: pair mother %q is not a canonical mother of %q", pr.mother, processID)
		}
		if pr.used > readCapTotal(shares[pr.mother]) {
			return nil, fmt.Errorf("scp: readsettle: mother %s used %d exceeds its cap", pr.mother, pr.used)
		}
	}
	if !canPay {
		return nil, fmt.Errorf("%w: readsettle wallet %s cannot pay %d mHB", types.ErrTankEmpty, wallet, total)
	}
	// Rebuild the canonical pair list for the settle instruction.
	instrPairs := make([]string, 0, len(pairs))
	for _, pr := range pairs {
		instrPairs = append(instrPairs, fmt.Sprintf("%s:%d:%x", pr.mother, pr.used, pr.hash))
	}
	instr := fmt.Sprintf("%s %s %d %d %s %s %s", ReadSettleAction, processID, epoch, total, wallet, owner, strings.Join(instrPairs, " "))
	log := &types.ExecutionLog{
		ProcessID:      p.ID,
		MsgID:          msg.ID,
		Inputs:         []byte(settlementAction + " " + instr),
		Outputs:        []byte("ok " + settlementAction + " " + instr),
		Children:       0,
		StorageTerm:    p.StorageTerm,
		MotherTarget:   p.MotherTarget,
		Priority:       msg.Priority,
		Slot:           slot,
		Fee:            0,
		Owner:          p.Owner,
		Sender:         msg.From,
		ExecutorID:     signer.Address(),
		ExecutorPubKey: signer.PublicKeyBytes(),
		Timestamp:      types.Now(),
		Status:         types.StatusSubmitted,
	}
	if err := signLog(log, signer); err != nil {
		return nil, err
	}
	return s.commitSettlement(p, log)
}

// commitSettlement commits a settle log: the mutation and the schedule/ledger
// steps run under ONE lock, so the balance arithmetic is computed from the
// exact state this slot applies to — no snapshot can go stale between
// computation and application (the W6-M2 hazard class the fold exists to
// remove). Mirrors commitManagement, plus the mutation.
func (s *SCP) commitSettlement(p *types.Process, log *types.ExecutionLog) (*types.ExecutionLog, error) {
	s.mu.Lock()
	if log.Slot != s.appliedSlot[p.ID] {
		s.mu.Unlock()
		return nil, &PrefixGapError{Process: p.ID, From: s.appliedSlot[p.ID], To: log.Slot}
	}
	if err := s.applySettlementMutationLocked(log); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	log.Status = types.StatusPublished
	s.releaseSlotLocked(p.ID, log.Slot)
	s.advanceManagementLocked(log)
	if _, err := s.publish.Append(log); err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("scp: settlement publish append: %w", err)
	}
	s.mu.Unlock()
	if s.CommitHook != nil {
		s.CommitHook(log)
	}
	return log, nil
}

// replaySettlementLocked re-applies a settle log that is ALREADY in the
// publish ledger (wedge repair / rebuild): the mutation must run — the
// replayed state never saw it — but the log must not be appended again.
// Caller must hold s.mu.
func (s *SCP) replaySettlementLocked(log *types.ExecutionLog) (bool, error) {
	if _, ok := s.processes[log.ProcessID]; !ok {
		return false, fmt.Errorf("%w: %q", ErrProcessNotFound, log.ProcessID)
	}
	if _, placeholder := s.registryOnly[log.ProcessID]; placeholder {
		return false, fmt.Errorf("%w: %q is registry-only on this node", ErrProcessNotFound, log.ProcessID)
	}
	if err := s.applySettlementMutationLocked(log); err != nil {
		return false, err
	}
	s.advanceManagementLocked(log)
	return true, nil
}

// applyRemoteSettlementLocked replays a settle log received via gossip/pull:
// the mutation, the schedule advance, and (for a fresh arrival) the publish
// ledger append. Caller must hold s.mu.
func (s *SCP) applyRemoteSettlementLocked(log *types.ExecutionLog, alreadyPublished bool) (bool, error) {
	if _, ok := s.processes[log.ProcessID]; !ok {
		return false, fmt.Errorf("%w: %q", ErrProcessNotFound, log.ProcessID)
	}
	if _, placeholder := s.registryOnly[log.ProcessID]; placeholder {
		return false, fmt.Errorf("%w: %q is registry-only on this node", ErrProcessNotFound, log.ProcessID)
	}
	if err := s.applySettlementMutationLocked(log); err != nil {
		return false, err
	}
	s.advanceManagementLocked(log)
	if !alreadyPublished {
		if _, err := s.publish.Append(log); err != nil {
			return false, fmt.Errorf("scp: remote settlement publish append: %w", err)
		}
	}
	return true, nil
}

// applySettlementMutationLocked performs the balance mutation a settle log
// carries, against the CURRENT hb ledger — the single implementation shared
// by the origin's commit (commitSettlement), remote gossip
// (applyRemoteSettlementLocked) and rebuild replay (replaySettlementLocked),
// so the arithmetic cannot drift between paths. The application order
// mirrors settleFee then settlePayments exactly (debits, then Fund, Read
// Pool, executor, children, owner), including their zero-value
// write behavior, so final balances match the pre-fold semantics bit for
// bit. Caller must hold s.mu.
func (s *SCP) applySettlementMutationLocked(log *types.ExecutionLog) error {
	if log.ProcessID != GenesisTokenID {
		return fmt.Errorf("scp: settle: log %x is not on the genesis token", log.TxID)
	}
	fields := strings.Fields(string(log.Inputs))
	if len(fields) < 2 || fields[0] != settlementAction {
		return fmt.Errorf("scp: settle: malformed instruction %q", log.Inputs)
	}
	s.chainRootDirty = true // the mutation lands in hb state, whose root derives from its sequence
	switch fields[1] {
	case "fee":
		return s.applyFeeSettlementLocked(fields, log.Slot)
	case "spawn":
		return s.applySpawnSettlementLocked(fields, log.Slot)
	case "topup":
		return s.applyTopupSettlementLocked(fields)
	case "bill":
		return s.applyBillSettlementLocked(fields)
	case "readsettle":
		return s.applyReadSettleSettlementLocked(fields)
	default:
		return fmt.Errorf("scp: settle: unknown kind %q", fields[1])
	}
}

// applyFeeSettlementLocked applies a fee settlement.
func (s *SCP) applyFeeSettlementLocked(fields []string, settleSlot uint64) error {
	if len(fields) < 9 {
		return fmt.Errorf("scp: settle: malformed fee instruction %q", strings.Join(fields, " "))
	}
	mode := fields[2]
	fee, err := strconv.ParseUint(fields[3], 10, 64)
	if err != nil {
		return fmt.Errorf("scp: settle: malformed fee %q", fields[3])
	}
	if fee == 0 {
		return fmt.Errorf("scp: settle: malformed fee %q", fields[3])
	}
	sender, wallet, executor, owner := fields[4], fields[5], fields[6], fields[7]
	verdict := fields[8]
	// Debits — settleFee's per-mode order and zero-value writes verbatim.
	switch {
	case mode == "sender":
		if !s.hbDebitAddr(sender, fee) {
			return fmt.Errorf("%w: settle sender %s cannot pay %d mHB", types.ErrInsufficientSenderBalance, sender, fee)
		}
	case mode == "owner":
		if !s.hbDebitAddr(wallet, fee) {
			return fmt.Errorf("%w: settle process wallet %s cannot pay %d mHB", types.ErrTankEmpty, wallet, fee)
		}
	case strings.HasPrefix(mode, "split:"):
		pct, err := strconv.Atoi(strings.TrimPrefix(mode, "split:"))
		if err != nil || pct < 0 || pct > 100 {
			return fmt.Errorf("scp: settle: malformed split mode %q", mode)
		}
		ownerShare := fee * uint64(pct) / 100
		senderShare := fee - ownerShare
		if !s.hbDebitAddr(wallet, ownerShare) {
			return fmt.Errorf("%w: settle process wallet %s cannot pay %d mHB", types.ErrTankEmpty, wallet, ownerShare)
		}
		if !s.hbDebitAddr(sender, senderShare) {
			return fmt.Errorf("%w: settle sender %s cannot pay %d mHB", types.ErrInsufficientSenderBalance, sender, senderShare)
		}
	default:
		return fmt.Errorf("scp: settle: unknown fee mode %q", mode)
	}
	if verdict == "failed" {
		return nil // the burn: debits only, no split — SDD §11
	}
	if verdict != "ok" {
		return fmt.Errorf("scp: settle: malformed verdict %q", verdict)
	}
	// Credits — settlePayments' order and zero-skip (credit()) verbatim.
	credit := func(addrHex string, amt uint64) error {
		if amt == 0 {
			return nil
		}
		if !s.hbCreditAddr(addrHex, amt) {
			return fmt.Errorf("scp: settle: credit %s failed", addrHex)
		}
		return nil
	}
	children := fields[9:]
	split := econ.SplitPayment(fee, len(children))
	if err := credit(hexLower(FundWallet), split.Fund); err != nil {
		return err
	}
	if err := credit(hexLower(ReadPoolWallet), split.GatewayPool); err != nil {
		return err
	}
	if err := credit(executor, split.ExecutorShare); err != nil {
		return err
	}
	if split.ChildShare > 0 && len(children) > 0 {
		per := split.ChildShare / uint64(len(children))
		rem := split.ChildShare % uint64(len(children))
		for _, c := range children {
			if err := credit(c, per); err != nil {
				return err
			}
		}
		if rem > 0 {
			if err := credit(children[0], rem); err != nil {
				return err
			}
		}
	}
	return credit(owner, split.DevShare)
}

// applySpawnSettlementLocked applies a spawn's funding: the deployer pays the
// registration fee plus the endowment, the new process wallet is endowed, and
// the fee is split exactly like settlePayments (no children on a spawn).
func (s *SCP) applySpawnSettlementLocked(fields []string, settleSlot uint64) error {
	if len(fields) != 8 {
		return fmt.Errorf("scp: settle: malformed spawn instruction %q", strings.Join(fields, " "))
	}
	fee, err := strconv.ParseUint(fields[2], 10, 64)
	if err != nil || fee == 0 {
		return fmt.Errorf("scp: settle: malformed spawn fee %q", fields[2])
	}
	endowment, err := strconv.ParseUint(fields[3], 10, 64)
	if err != nil {
		return fmt.Errorf("scp: settle: malformed spawn endowment %q", fields[3])
	}
	deployer, wallet, executor, owner := fields[4], fields[5], fields[6], fields[7]
	if !s.hbDebitAddr(deployer, fee+endowment) {
		return fmt.Errorf("%w: settle deployer %s cannot fund spawn (fee %d + endowment %d)", types.ErrInsufficientSenderBalance, deployer, fee, endowment)
	}
	if endowment > 0 && !s.hbCreditAddr(wallet, endowment) {
		return fmt.Errorf("scp: settle: spawn endowment credit %s failed", wallet)
	}
	credit := func(addrHex string, amt uint64) error {
		if amt == 0 {
			return nil
		}
		if !s.hbCreditAddr(addrHex, amt) {
			return fmt.Errorf("scp: settle: credit %s failed", addrHex)
		}
		return nil
	}
	split := econ.SplitPayment(fee, 0)
	if err := credit(hexLower(FundWallet), split.Fund); err != nil {
		return err
	}
	if err := credit(hexLower(ReadPoolWallet), split.GatewayPool); err != nil {
		return err
	}
	if err := credit(executor, split.ExecutorShare); err != nil {
		return err
	}
	return credit(owner, split.DevShare)
}

// applyTopupSettlementLocked applies a topup: sender → process wallet, one
// unit out of the sender (handleTopUp's ledger-mode semantics).
func (s *SCP) applyTopupSettlementLocked(fields []string) error {
	if len(fields) != 5 {
		return fmt.Errorf("scp: settle: malformed topup instruction %q", strings.Join(fields, " "))
	}
	amount, err := strconv.ParseUint(fields[2], 10, 64)
	if err != nil || amount == 0 {
		return fmt.Errorf("scp: settle: malformed topup amount %q", fields[2])
	}
	sender, wallet := fields[3], fields[4]
	if !s.hbDebitAddr(sender, amount) {
		return fmt.Errorf("%w: settle topup sender %s cannot pay %d mHB", types.ErrInsufficientSenderBalance, sender, amount)
	}
	if !s.hbCreditAddr(wallet, amount) {
		return fmt.Errorf("scp: settle: topup credit %s failed", wallet)
	}
	return nil
}

// applyBillSettlementLocked applies an autoscale billing charge (W7b): one
// exact debit from the billed process's WALLET. The origin committed the
// bill only after checking the same wallet at this very slot, so a replica
// replaying hb's sequence reaches the same verdict — a debit failure here
// means hb state forked, and surfaces as a loud apply error rather than a
// silent partial write.
func (s *SCP) applyBillSettlementLocked(fields []string) error {
	if len(fields) != 4 {
		return fmt.Errorf("scp: settle: malformed bill instruction %q", strings.Join(fields, " "))
	}
	amount, err := strconv.ParseUint(fields[2], 10, 64)
	if err != nil || amount == 0 {
		return fmt.Errorf("scp: settle: malformed bill amount %q", fields[2])
	}
	wallet := fields[3]
	if wallet == "" || wallet == "-" {
		return fmt.Errorf("scp: settle: malformed bill wallet %q", wallet)
	}
	if !s.hbDebitAddr(wallet, amount) {
		return fmt.Errorf("%w: bill wallet %s cannot pay %d mHB", types.ErrTankEmpty, wallet, amount)
	}
	return nil
}

// applyReadSettleSettlementLocked applies a read-epoch settlement: debits the
// billed process wallet once and credits Fund, Read Pool, serving mothers
// (executor share proportional to used), and the owner (dev share). The
// settled markers are written in the same atomic hb diff. Validation here is
// structural and monotonic (every applier derives the same result from the
// signed log alone).
func (s *SCP) applyReadSettleSettlementLocked(fields []string) error {
	// fields: settle readsettle <process> <epoch> <total> <wallet> <owner> <m:used:hash>...
	if len(fields) < 8 {
		return fmt.Errorf("scp: settle: malformed readsettle instruction %q", strings.Join(fields, " "))
	}
	processID := fields[2]
	if processID == "" {
		return fmt.Errorf("scp: settle: readsettle missing process")
	}
	epoch, err := strconv.ParseUint(fields[3], 10, 64)
	if err != nil || epoch == 0 {
		return fmt.Errorf("scp: settle: malformed readsettle epoch %q", fields[3])
	}
	total, err := strconv.ParseUint(fields[4], 10, 64)
	if err != nil || total == 0 {
		return fmt.Errorf("scp: settle: malformed readsettle total %q", fields[4])
	}
	wallet, ok := canonicalHex32(fields[5])
	if !ok {
		return fmt.Errorf("scp: settle: malformed readsettle wallet %q", fields[5])
	}
	owner, ok := canonicalHex32(fields[6])
	if !ok {
		return fmt.Errorf("scp: settle: malformed readsettle owner %q", fields[6])
	}
	pairs, sum, err := parseReadSettlePairs(fields[7:])
	if err != nil {
		return err
	}
	if sum != total {
		return fmt.Errorf("scp: settle: readsettle total %d != sum(pairs) %d", total, sum)
	}
	s.hbMu.Lock()
	defer s.hbMu.Unlock()
	if !s.hbLedgerExists() {
		return fmt.Errorf("scp: settle: readsettle without an hb ledger")
	}
	// Monotonic epoch and replay protection.
	prevEpochKey := "readsettled:" + processID
	if raw, ok := s.st.GetKey(GenesisTokenID, prevEpochKey); ok {
		prev, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil || epoch <= prev {
			return fmt.Errorf("scp: settle: readsettle epoch %d is not after settled epoch %s", epoch, strings.TrimSpace(string(raw)))
		}
	}
	markerKey := fmt.Sprintf("readsettled:%s:%d", processID, epoch)
	if _, exists := s.st.GetKey(GenesisTokenID, markerKey); exists {
		return fmt.Errorf("scp: settle: duplicate readsettle for %s epoch %d", processID, epoch)
	}
	// Build the complete balance diff before writing anything: fail closed.
	balances := map[string]*big.Int{}
	load := func(addrHex string) *big.Int {
		if b, ok := balances[addrHex]; ok {
			return b
		}
		b := s.hbBalanceHex(addrHex)
		balances[addrHex] = b
		return b
	}
	credit := func(addrHex string, amt uint64) {
		if amt == 0 {
			return
		}
		b := load(addrHex)
		b.Add(b, new(big.Int).SetUint64(amt))
	}
	walletBal := load(wallet)
	want := new(big.Int).SetUint64(total)
	if walletBal.Cmp(want) < 0 {
		return fmt.Errorf("%w: readsettle wallet %s cannot pay %d mHB", types.ErrTankEmpty, wallet, total)
	}
	walletBal.Sub(walletBal, want)
	split := econ.SplitPayment(total, 0)
	credit(hexLower(FundWallet), split.Fund)
	credit(hexLower(ReadPoolWallet), split.GatewayPool)
	credit(owner, split.DevShare)
	// Distribute executor share across serving mothers with overflow-safe
	// big.Int arithmetic; the deterministic remainder goes to the last pair.
	execTotal := new(big.Int).SetUint64(split.ExecutorShare)
	totalUsed := new(big.Int).SetUint64(sum)
	remaining := new(big.Int).Set(execTotal)
	var creditedSum = new(big.Int).SetUint64(split.Fund)
	creditedSum.Add(creditedSum, new(big.Int).SetUint64(split.GatewayPool))
	creditedSum.Add(creditedSum, new(big.Int).SetUint64(split.DevShare))
	for i, pr := range pairs {
		var share *big.Int
		if i == len(pairs)-1 {
			share = new(big.Int).Set(remaining)
		} else {
			share = new(big.Int).Mul(execTotal, new(big.Int).SetUint64(pr.used))
			share.Quo(share, totalUsed)
			remaining.Sub(remaining, share)
		}
		u := share.Uint64()
		credit(pr.mother, u)
		creditedSum.Add(creditedSum, share)
	}
	if creditedSum.Cmp(want) != 0 {
		return fmt.Errorf("scp: settle: readsettle conservation failed (credits %s != debit %d)", creditedSum.String(), total)
	}
	diff := map[string][]byte{}
	for addr, b := range balances {
		if addr == "" {
			continue
		}
		diff["bal:"+addr] = []byte(b.String())
	}
	diff[markerKey] = []byte("1")
	diff[prevEpochKey] = []byte(strconv.FormatUint(epoch, 10))
	if !s.applyHBDiff(diff) {
		return fmt.Errorf("scp: settle: readsettle hb diff failed")
	}
	return nil
}
