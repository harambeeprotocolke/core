package scp

// W7 — the fee-fold (settlement-in-hb-sequence). Before this wave, every
// non-hb log performed its HB-ledger effects as commit-time SIDE-WRITES:
// settleFee debited the payer, settlePayments credited the Fund / Read Pool /
// executor / children / owner, claims paid out of the read pool, spawns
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
	if IsSettlementRequest(msg) || IsBillRequest(msg) {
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
		if strings.EqualFold(m, want) {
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
//	claim <mode> <fee> <sender> <procwallet> <executor> <owner> ok|failed <amt> <addr>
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
	if p != nil && p.ID == "gateway" && strings.HasPrefix(string(log.Outputs), "ok claimed ") {
		claimAmt, claimAddr := uint64(0), "-"
		if !log.Failed {
			var amt uint64
			var addr string
			if _, err := fmt.Sscanf(string(log.Outputs), "ok claimed %d mHB for %s", &amt, &addr); err == nil && amt > 0 && addr != "" {
				if addrHex, ok := normalizeHexAddress(addr); ok {
					claimAmt, claimAddr = amt, addrHex
				}
			}
		}
		verdict := "ok"
		if log.Failed {
			verdict = "failed"
		}
		return fmt.Sprintf("claim %s %d %s %s %s %s %s %d %s",
			settlementPolicyMode(p), log.Fee, sender, ProcWalletHex(p), executor, owner, verdict, claimAmt, claimAddr), nil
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

// gatewayClaimPayout reports whether log is a gateway claim whose output
// paid a positive amount to a named address. It is the one predicate shared
// by the fold emitter, the canonical instruction builder and the inline
// payout, so "a claim paid out" cannot mean different things in each.
func gatewayClaimPayout(log *types.ExecutionLog) bool {
	if log == nil || log.Failed || log.ProcessID != "gateway" {
		return false
	}
	var amt uint64
	var addr string
	if _, err := fmt.Sscanf(string(log.Outputs), "ok claimed %d mHB for %s", &amt, &addr); err != nil {
		return false
	}
	return amt > 0 && addr != ""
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
	// Gateway claims are FEE-FREE (SDD §21.9), but they still move HB from
	// the Read Pool's wallet to the claimant. Gating the fold on fee != 0
	// meant a claim zeroed gw:rewards and debited gw:pool while paying
	// nobody: the claimed rewards vanished. A claim that paid out must fold
	// exactly like a fee-bearing log.
	if log.Fee == 0 && !gatewayClaimPayout(log) {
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
	mothers := append([]string(nil), billed.Mothers...)
	wallet := ProcWalletHex(billed)
	canPay := s.procWalletCanPayLocked(billed, amount)
	s.mu.RUnlock()
	if !MotherContainsAddr(mothers, msg.From) {
		return nil, fmt.Errorf("scp: bill: %x is not a mother of %q", msg.From, fields[1])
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
// Pool, claim payout, executor, children, owner), including their zero-value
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
	case "fee", "claim":
		return s.applyFeeSettlementLocked(fields, log.Slot)
	case "spawn":
		return s.applySpawnSettlementLocked(fields, log.Slot)
	case "topup":
		return s.applyTopupSettlementLocked(fields)
	case "bill":
		return s.applyBillSettlementLocked(fields)
	default:
		return fmt.Errorf("scp: settle: unknown kind %q", fields[1])
	}
}

// applyFeeSettlementLocked applies a fee (or gateway-claim) settlement.
func (s *SCP) applyFeeSettlementLocked(fields []string, settleSlot uint64) error {
	if len(fields) < 9 {
		return fmt.Errorf("scp: settle: malformed fee instruction %q", strings.Join(fields, " "))
	}
	mode := fields[2]
	fee, err := strconv.ParseUint(fields[3], 10, 64)
	if err != nil {
		return fmt.Errorf("scp: settle: malformed fee %q", fields[3])
	}
	// A gateway claim is fee-free (its payout is the whole instruction): the
	// fee split credits nothing, but the claim payout below must still run.
	if fee == 0 && fields[1] != "claim" {
		return fmt.Errorf("scp: settle: malformed fee %q", fields[3])
	}
	sender, wallet, executor, owner := fields[4], fields[5], fields[6], fields[7]
	verdict := fields[8]
	// Debits — settleFee's per-mode order and zero-value writes verbatim.
	// A zero fee (fee-free gateway claim) has nothing to debit or split.
	switch {
	case fee == 0:
		// nothing to charge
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
	isClaim := fields[1] == "claim"
	if isClaim {
		if len(fields) < 11 {
			return fmt.Errorf("scp: settle: malformed claim instruction %q", strings.Join(fields, " "))
		}
		children = nil // a gateway claim has no child verifiers
	}
	split := econ.SplitPayment(fee, len(children))
	if err := credit(hexLower(FundWallet), split.Fund); err != nil {
		return err
	}
	if err := credit(hexLower(ReadPoolWallet), split.GatewayPool); err != nil {
		return err
	}
	// Gateway pool mirror (SDD §21.6): the gateway-state `gw:pool` key is
	// topped up HERE, at the settle log's position in hb's sequence, so
	// every applier of the settle log performs the same relative write.
	// Before this move the top-up ran at the PARENT's commit/apply, whose
	// position varies by node (arrival order) and which is skipped entirely
	// on a node where the gateway process is not registered yet — the live
	// 4-node split this closes (n1/n3 gw:pool 7507968750000000 vs n2/n4
	// 7347656250000000, while the Read Pool WALLET balance was identical
	// everywhere: hb converged, its mirror did not). The wallet credit
	// above and the state mirror hereby land at the same sequence point,
	// which is what "in lockstep" is supposed to mean.
	if split.GatewayPool > 0 {
		if err := s.settleGatewayPoolTopUp(settleSlot, split.GatewayPool); err != nil {
			return err
		}
	}
	// Gateway claim payout (SDD §22): pool → claimant, exactly the pre-fold
	// settlePayments block.
	if isClaim {
		claimAmt, err := strconv.ParseUint(fields[9], 10, 64)
		if err != nil {
			return fmt.Errorf("scp: settle: malformed claim amount %q", fields[9])
		}
		claimAddr := fields[10]
		if claimAmt > 0 && claimAddr != "-" {
			if !s.hbDebitAddr(hexLower(ReadPoolWallet), claimAmt) {
				return fmt.Errorf("scp: settle: read pool wallet insufficient for claim %d mHB", claimAmt)
			}
			if err := credit(claimAddr, claimAmt); err != nil {
				return err
			}
		}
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
	// Gateway pool mirror: same sequence-point rule as applyFeeSettlementLocked
	// — the spawn's top-up belongs to the settle log, not to the parent
	// spawn log's local commit/apply (see the note there).
	if split.GatewayPool > 0 {
		if err := s.settleGatewayPoolTopUp(settleSlot, split.GatewayPool); err != nil {
			return err
		}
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
