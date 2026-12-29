package scp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/types"
)

// ModuleFormatStakeVault is the native module format of the stake vault. It is
// a NATIVE process, not a wasm artifact: its whole behaviour is defined over
// the message's slot (maturity), and the wasm envelope carries only a
// timestamp — a slot-derived lock cannot be expressed there.
const ModuleFormatStakeVault = "harambee.core.stakevault.0.0.0"

// ── The stake vault ────────────────────────────────────────────────────────
//
// stakevault owns every bond on the mesh: hb stays the only ledger of accounts,
// and the verifier registry is a PROJECTION of what the vault holds — the
// registry is never created by staking, it is read from it.
//
// WHY A SEPARATE PROCESS AND NOT hb's `stake:` KEY
//
// A process may only write its OWN state. A log replicates by carrying its
// StateDiff, which applyRemoteLog applies to log.ProcessID and to nothing
// else — so a handler that debited bal:<user> on hb while executing a
// stakevault message would move money on the proposer and on no other node:
// the state roots would diverge permanently. Money therefore moves ONLY
// through hb's own logs, which replicate normally:
//
//	deposit   user ──hb transfer──▶ vault wallet ──Credit-Notice──▶ bal:<user>
//	payout    vault ──emitted hb transfer──▶ user wallet
//
// The vault wallet holds the real HB; the vault's state records who owns how
// much of it. Conservation is the identity
//
//	vault wallet = Σ bal + Σ bond + Σ reward
//
// which the mesh test asserts byte-exact after every step.
//
// # WHY CHILDREN ARE ZERO
//
// A credit arrives carrying its Sender in msg.Tags, and a deposit's footprint
// depends on msg.EmitIndex — but a child re-verifying a log rebuilds the
// message from (ProcessID, From, Data, FromProcess, ParentTxID) alone, with
// neither Tags nor EmitIndex. It would derive a different diff and report
// ErrVerificationMismatch, slashing attestors for an honest execution. The
// escrow vault is spawned with Children: 0 for exactly this reason; the vault
// is spawned the same way. Mothers (MotherTarget) are unaffected.
//
// # WHY MATURITY IS SLOTTED AND NOT TIMED
//
// `until` is measured in the vault's own committed blocks. Node clocks cannot
// be trusted to agree and a wall-clock deadline would let two nodes disagree
// about whether a bond has matured — the same reason slash deadlines are
// slot-derived. The slot reaches Exec through ctx (SlotFromContext), handed in
// by execLog and replayed by a verifying child at the slot the log signed.
const (
	// StakeVaultID is the core process that owns bonding.
	StakeVaultID = "stakevault"

	// StakePeriodSlots is how many vault blocks a bond stays locked for.
	// Because it counts vault BLOCKS, the period elapses only as the vault
	// transacts — an idle mesh has nothing happening that a lock would
	// protect against. It is compiled in, never configured per node: every
	// node must derive the same maturity or withdrawal verdicts differ.
	StakePeriodSlots uint64 = 64

	// PauseReentrySlots is how many vault blocks must pass after a pause
	// before the same address may resume. It is slot-derived, like every
	// other deadline in this file: a wall-clock cooldown would let two
	// nodes disagree about whether a resume is allowed yet, and a
	// disagreement there is a mother slot handed out on one node and not
	// another.
	//
	// The delay exists to stop flickering. Without it an operator could
	// pause and resume once per slot, and every cycle is a mother slot
	// released and re-claimed — the churn pause exists to make rare. It is
	// short on purpose: the reason to pause is a small fixable problem (a
	// disk filling, a flaky link), and a cooldown long enough to be a
	// penalty would turn pause into the very thing it exists to avoid.
	PauseReentrySlots uint64 = 8

	// EarlyPenaltyPercent is the share an early withdrawal forfeits. It is
	// redistributed to the stakers who stayed, through the acc accumulator.
	EarlyPenaltyPercent = 10

	// SlashChallengerPercent is the share of a fault slash paid to the
	// challenger that observed the failure; the remainder funds the Read
	// Pool. The 70/30 shape mirrors the protocol's work-split (executor /
	// children): the party that did the work takes the larger share, the
	// public-goods pool takes the rest. The split is expressed as
	// challenger = amount·70/100 with the pool taking the REMAINDER, so no
	// unit is lost to rounding.
	//
	// The destination pair (challenger + ReadPoolWallet) was decided with the
	// Wave C design; the 70/30 ratio was chosen here and CONFIRMED.
	SlashChallengerPercent = 70

	// rewardScale is the fixed-point denominator of the reward-per-bond
	// accumulator (acc). acc rises by penalty·scale/total, so a later settle
	// credits bond·Δacc/scale — the classic O(1) reward-per-share, with no
	// distribution pass over the stakers.
	rewardScale int64 = 1_000_000_000_000_000_000 // 1e18
)

// BondMinimum is the smallest stake that counts as genuinely bonded. Below it
// an address is a membership-floor placeholder, not a member — it is the
// number a candidate mother must clear to be admitted (see
// node.motherCandidateBonded).
//
// 100,000 HB = 1e23 base units. math/big, not uint64: 1e23 needs 77 bits, and
// a uint64 value would silently truncate the floor to ~18.44 HB, which is
// exactly the "cheap bond" this policy exists to prevent.
var BondMinimum = mustTokens(100_000)

// GatewayStakeMinimum is the smallest stake a phone read gateway must hold.
//
// A gateway is a different job from a mother: it locks far less capital and
// owes far less (it serves reads, it does not attest logs), so it clears a
// lower bar. It is a real vault bond, not a balance check — the money leaves
// the phone's wallet, stays locked for StakePeriodSlots, and is slashable —
// which is what makes "stake" mean something instead of "hold a lot of HB for
// one block".
//
// This does NOT lower the mother floor. BondMinimum still governs mother
// candidacy, verifier whitelisting and pause; the vault merely ACCEPTS a bond
// this small (see bondFloor). The two numbers are separate on purpose: a
// gateway bond must never be mistaken for a mother's collateral.
//
// 10,000 HB = 1e22 base units (beyond uint64, hence big.Int).
var GatewayStakeMinimum = mustTokens(10_000)

// NormalStakeMinimum is the smallest bond a NORMAL staker (a phone that only
// stakes for vault rewards and does not serve as a read gateway) must hold.
//
// It is lower than GatewayStakeMinimum (10,000 HB) on purpose: a normal
// staker owes no read service and locks less capital. It is still a real
// vault bond, slashable and locked for StakePeriodSlots.
//
// 1,000 HB = 1e21 base units.
var NormalStakeMinimum = mustTokens(1_000)

// bondFloor is the smallest amount the vault will store as a bond: the lower
// of the normal and gateway policy floors. Mother candidacy still asks
// BondMinimum (100,000 HB) separately; the vault merely ACCEPTS a smaller
// normal-staker or gateway bond.
func bondFloor() *big.Int {
	if NormalStakeMinimum.Cmp(GatewayStakeMinimum) < 0 {
		return NormalStakeMinimum
	}
	return GatewayStakeMinimum
}

// mustTokens converts a whole-token count to base units (18 decimals). Used
// only for compiled-in policy, where a bad value should be obvious.
func mustTokens(n int64) *big.Int {
	const decimals = 1_000_000_000_000_000_000
	return new(big.Int).Mul(big.NewInt(n), big.NewInt(decimals))
}

// StakeVault is the native process owning bonding, withdrawal and the reward
// accumulator.
type StakeVault struct{}

// NewStakeVault constructs the process.
func NewStakeVault() *StakeVault { return &StakeVault{} }

// ── state access ───────────────────────────────────────────────────────────

func svBig(view *state.Working, key string) *big.Int {
	v, ok := view.Lookup(key)
	if !ok || len(v) == 0 {
		return new(big.Int)
	}
	n := new(big.Int)
	if _, good := n.SetString(string(v), 10); !good {
		return new(big.Int)
	}
	return n
}

// svUint reads a slot-shaped value. A malformed or absent entry degrades to 0
// (nothing has matured) rather than to a value that could unlock early.
func svUint(view *state.Working, key string) uint64 {
	v, ok := view.Lookup(key)
	if !ok || len(v) == 0 {
		return 0
	}
	n, err := strconv.ParseUint(string(v), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// svAmt renders a big amount in the canonical decimal form every writer uses,
// so a value read back is byte-identical to the value written.
func svAmt(n *big.Int) []byte { return []byte(n.String()) }

// svAddr normalizes a 64-hex address to lowercase, or ok=false.
func svAddr(s string) (string, bool) {
	a := strings.ToLower(strings.TrimSpace(s))
	if len(a) != 64 {
		return "", false
	}
	if _, err := hex.DecodeString(a); err != nil {
		return "", false
	}
	return a, true
}

// svSender is the address a user action acts on: the signer, always. No
// action takes a target address from its payload, so a message can only ever
// move its own author's stake — there is no transfer-to-arbitrary-address to
// get wrong.
func svSender(msg types.Message) string {
	return hex.EncodeToString(msg.From[:])
}

// svNoticeID keys a deposit by the parent log that paid it plus that log's
// emission index. Both are chain facts, so the same physical payment has one
// id mesh-wide and a replayed credit cannot be counted twice.
func svNoticeID(msg types.Message) string {
	return fmt.Sprintf("n:%s:%d", hex.EncodeToString(msg.ParentTxID[:]), msg.EmitIndex)
}

// bondKey is the state key holding an address's bonded stake.
func bondKey(addr string) string { return "bond:" + addr }

// pausedKey is the state key marking an address as paused, holding the SLOT
// the pause took effect at. That slot is what makes re-entry slot-derived: a
// later unpause can be refused against it without any node consulting a
// clock.
//
// The key is SELF-DECLARED, which is what makes it cheap. It is written only
// by svBuild for the signer's own address, so no quorum, no oracle and no
// third party can pause a node — the one party that knows it cannot serve is
// the node itself. A paused node keeps its bond (still slashable, still
// accrual-eligible) and simply stops being selected: nothing has been proven
// against it, so nothing has been taken.
func pausedKey(addr string) string { return "paused:" + addr }

// svPaused is THE rule for reading a pause marker, used by the plan, by the
// ring projection and by the query surface so that no reader can disagree with
// any other about whether a node is paused.
//
// It tests a LIVE marker rather than mere presence, because the state index
// writes st[k] = append([]byte(nil), v...): a diff that intends to remove a
// key lands as an EMPTY value, not a deletion. Unpause therefore writes an
// explicit empty value and this treats it as absent. Reading presence alone
// would strand a resumed node out of the ring for ever — the one failure mode
// pause must never have, since the whole point is that a node can come back.
func svPaused(view *state.Working, addr string) bool {
	v, seen := view.Lookup(pausedKey(addr))
	return seen && len(v) > 0
}

// ── the single planner ─────────────────────────────────────────────────────
//
// Exec and EmitMessages must AGREE on every number, or the vault would record
// a withdrawal it never paid (or pay one it never recorded). Rather than
// mirroring the logic twice — the drift hazard the token's EmitMessages calls
// out in its own doc — both call svBuild, which is the only implementation.
type svPlan struct {
	diff    map[string][]byte
	reads   []string
	writes  []string
	output  string
	payouts []svPayout // one outgoing hb transfer per entry
}

// svPayout is one hb transfer the plan authorises. A slash pays TWO recipients
// (the challenger and the Read Pool), so a single amount cannot describe it —
// and because svBuild is the ONE implementation Exec and EmitMessages both
// read, the split is decided there once rather than recomputed at emission.
type svPayout struct {
	to  string   // 64-hex destination on the hb ledger
	amt *big.Int // exact base units; nil or <= 0 emits nothing
}

// svSettle credits addr's reward accrued since its last interaction and
// records the checkpoint. It always writes both keys — even when nothing
// changed — because Declare must predict WriteKeys exactly (a mismatch fails
// the commit on every node).
//
// Settle runs BEFORE any bond change, so a staker is never credited on stake
// they are about to remove, and nobody earns a penalty they are themselves
// imposing.
func svSettle(addr string, view *state.Working, diff map[string][]byte) *big.Int {
	diff["reward:"+addr] = svAmt(svAccSettled(addr, view))
	diff["accs:"+addr] = svAmt(svBig(view, "acc"))
	return svBig(view, bondKey(addr))
}

// svAccSettled is the reward addr would hold after settling against the
// current acc. Claim must pay THIS figure rather than the stale one in state,
// or the accrual since the last interaction is silently kept.
func svAccSettled(addr string, view *state.Working) *big.Int {
	reward := svBig(view, "reward:"+addr)
	bond := svBig(view, bondKey(addr))
	acc := svBig(view, "acc")
	accAt := svBig(view, "accs:"+addr)
	if bond.Sign() > 0 && acc.Cmp(accAt) > 0 {
		delta := new(big.Int).Sub(acc, accAt)
		got := new(big.Int).Mul(bond, delta)
		got.Div(got, big.NewInt(rewardScale))
		reward = new(big.Int).Add(reward, got)
	}
	return reward
}

// svPlan derives the entire effect of one message from (message, state, slot)
// — nothing else. Determinism is what lets a second node reach the same bytes.
func svBuild(msg types.Message, view *state.Working, slot uint64) (*svPlan, error) {
	fields := strings.Fields(string(msg.Data))
	if len(fields) == 0 {
		return nil, fmt.Errorf("stakevault: empty message")
	}
	action := fields[0]

	// ── deposit: only the token may say money arrived ────────────────────
	// FromProcess is node-stamped from the verified executing identity and
	// ParentTxID is admitted only after that parent log is confirmed
	// committed, so this is not a claim by the sender — it is the token
	// attesting that a transfer landed on the vault wallet.
	if action == "Credit-Notice" {
		sender, qty, err := svCredit(msg, fields)
		if err != nil {
			return nil, err
		}
		id := svNoticeID(msg)
		if _, seen := view.Lookup(id); seen {
			return nil, fmt.Errorf("stakevault: deposit %s already recorded", id)
		}
		bal := new(big.Int).Add(svBig(view, "bal:"+sender), qty)
		return &svPlan{
			diff:   map[string][]byte{id: svAmt(qty), "bal:" + sender: svAmt(bal)},
			reads:  []string{id},
			writes: []string{id, "bal:" + sender},
			output: fmt.Sprintf("ok deposited %s (balance: %s)", qty.String(), bal.String()),
		}, nil
	}

	// Any other process-originated message is refused: the vault answers to
	// its own signers and to the token, to nobody else.
	if msg.FromProcess != "" {
		return nil, fmt.Errorf("stakevault: %q is not a stakevault action", action)
	}

	// ── slash: a signed SlashEvent is the evidence, and it is handled
	// BEFORE settle because it has no submitter account to settle. Its
	// authority lives in the event's own challenger signature, not in
	// msg.From — a relay and the originator must produce the identical
	// diff, or the relay would slash on one node only.
	if action == "slash" {
		return svBuildSlash(msg.Data, view)
	}

	addr := svSender(msg)
	diff := map[string][]byte{}
	// settle writes reward: and accs: for EVERY action, so those two are the
	// base of the footprint. bond: is NOT part of it — settle reads a bond,
	// it never rewrites one — so only the actions that actually move stake
	// append it below.
	bond := svSettle(addr, view, diff)
	reads := []string{bondKey(addr), "acc", "accs:" + addr, "reward:" + addr}
	writes := []string{"reward:" + addr, "accs:" + addr}

	switch action {
	case "bond":
		if len(fields) != 2 {
			return nil, fmt.Errorf("stakevault: bond requires <amount>")
		}
		amount, ok := parseTokenAmount(fields[1])
		if !ok {
			return nil, fmt.Errorf("stakevault: invalid amount %q", fields[1])
		}
		balKey := "bal:" + addr
		untilKey := "until:" + addr
		totalKey := "total"
		reads = append(reads, balKey, untilKey, totalKey)
		if bal := svBig(view, balKey); bal.Cmp(amount) < 0 {
			return nil, fmt.Errorf("stakevault: insufficient deposited balance (have %s, need %s)", bal.String(), amount.String())
		}
		total := new(big.Int).Add(bond, amount)
		// Loud rejections at bond time, exactly where a bad number can be
		// caught: neither floor nor ceiling may be crossed silently. A
		// single address's stake is stored as uint64 (Registry.stakes), so a
		// bond that cannot fit would truncate when projected. The ring
		// itself is big.Int — the SUM of every address's stake is not
		// bounded by uint64 and must not be (see consensus.SelectVerifiers).
		//
		// The floor is bondFloor(), not BondMinimum: a gateway stake of
		// 10,000 HB must be storable, while everything that asks "is this a
		// member?" still asks BondMinimum.
		if total.Cmp(bondFloor()) < 0 {
			return nil, fmt.Errorf("stakevault: bond below minimum stake (%s)", bondFloor().String())
		}
		// Rebonding EXTENDS the lock, never shortens it: maturity is the
		// later of what was already owed and what this deposit owes, so a
		// stream of small bonds can never walk a lock down toward zero.
		mature := slot + StakePeriodSlots
		if slot > math.MaxUint64-StakePeriodSlots {
			mature = math.MaxUint64 // saturate rather than wrap
		}
		if cur := svUint(view, untilKey); cur > mature {
			mature = cur
		}
		diff[balKey] = svAmt(new(big.Int).Sub(svBig(view, balKey), amount))
		diff[bondKey(addr)] = svAmt(total)
		diff[untilKey] = []byte(strconv.FormatUint(mature, 10))
		diff[totalKey] = svAmt(new(big.Int).Add(svBig(view, totalKey), amount))
		writes = append(writes, bondKey(addr), balKey, untilKey, totalKey)
		return &svPlan{
			diff: diff, reads: reads, writes: writes,
			output: fmt.Sprintf("ok bond %s (bonded: %s, unlocks at slot %d)", amount.String(), total.String(), mature),
		}, nil

	case "withdraw":
		if len(fields) != 2 {
			return nil, fmt.Errorf("stakevault: withdraw requires <amount>")
		}
		amount, ok := parseTokenAmount(fields[1])
		if !ok {
			return nil, fmt.Errorf("stakevault: invalid amount %q", fields[1])
		}
		if bond.Cmp(amount) < 0 {
			return nil, fmt.Errorf("stakevault: amount exceeds bonded stake (bonded %s)", bond.String())
		}
		untilKey := "until:" + addr
		totalKey := "total"
		reads = append(reads, untilKey, totalKey)
		until := svUint(view, untilKey)
		if slot < until {
			return nil, fmt.Errorf("stakevault: stake locked until slot %d (now %d) — use withdraw-early to exit with the penalty", until, slot)
		}
		diff[untilKey] = []byte("0")
		diff[bondKey(addr)] = svAmt(new(big.Int).Sub(bond, amount))
		diff[totalKey] = svAmt(new(big.Int).Sub(svBig(view, totalKey), amount))
		writes = append(writes, bondKey(addr), untilKey, totalKey)
		return &svPlan{
			diff: diff, reads: reads, writes: writes,
			payouts: []svPayout{{to: addr, amt: amount}},
			output:  fmt.Sprintf("ok withdraw %s (returned at slot %d)", amount.String(), slot),
		}, nil

	case "withdraw-early":
		if len(fields) != 2 {
			return nil, fmt.Errorf("stakevault: withdraw-early requires <amount>")
		}
		amount, ok := parseTokenAmount(fields[1])
		if !ok {
			return nil, fmt.Errorf("stakevault: invalid amount %q", fields[1])
		}
		if bond.Cmp(amount) < 0 {
			return nil, fmt.Errorf("stakevault: amount exceeds bonded stake (bonded %s)", bond.String())
		}
		untilKey := "until:" + addr
		totalKey := "total"
		accKey := "acc"
		reads = append(reads, untilKey, totalKey, accKey)
		diff[untilKey] = []byte("0")
		diff[bondKey(addr)] = svAmt(new(big.Int).Sub(bond, amount))
		remaining := new(big.Int).Sub(svBig(view, totalKey), amount)
		diff[totalKey] = svAmt(remaining)
		// The penalty comes out of the returning stake and goes to those who
		// stayed: acc rises by penalty·scale/total, so every later settle
		// picks it up pro rata with no pass over the staker set. If nobody
		// remains there is no one to pay, so the penalty stays in the vault
		// as surplus rather than being handed back to the departing staker.
		penalty := new(big.Int).Mul(amount, big.NewInt(EarlyPenaltyPercent))
		penalty.Div(penalty, big.NewInt(100))
		acc := svBig(view, accKey)
		if remaining.Sign() > 0 {
			raise := new(big.Int).Mul(penalty, big.NewInt(rewardScale))
			raise.Div(raise, remaining)
			acc = new(big.Int).Add(acc, raise)
		}
		diff[accKey] = svAmt(acc)
		writes = append(writes, bondKey(addr), untilKey, totalKey, accKey)
		return &svPlan{
			diff: diff, reads: reads, writes: writes,
			payouts: []svPayout{{to: addr, amt: new(big.Int).Sub(amount, penalty)}},
			output:  fmt.Sprintf("ok withdraw-early %s (returned %s, penalty %s to active stakers)", amount.String(), new(big.Int).Sub(amount, penalty).String(), penalty.String()),
		}, nil

	case "claim":
		if len(fields) != 1 {
			return nil, fmt.Errorf("stakevault: claim takes no arguments")
		}
		reward := svAccSettled(addr, view)
		if reward.Sign() <= 0 {
			return nil, fmt.Errorf("stakevault: nothing to claim")
		}
		// settle already wrote the credited total; paying it out zeroes it.
		diff["reward:"+addr] = svAmt(new(big.Int))
		return &svPlan{
			diff: diff, reads: reads, writes: writes,
			payouts: []svPayout{{to: addr, amt: reward}},
			output:  fmt.Sprintf("ok claim %s", reward.String()),
		}, nil

	case "stake-rewards":
		// Re-stake accrued rewards into the bond, extending the lock.
		// Defaults to the full accrued reward; an optional amount re-stakes
		// part of it. No payout: the money stays in the vault.
		amount := svAccSettled(addr, view)
		if len(fields) == 2 {
			a, ok := parseTokenAmount(fields[1])
			if !ok {
				return nil, fmt.Errorf("stakevault: invalid amount %q", fields[1])
			}
			amount = a
		} else if len(fields) != 1 {
			return nil, fmt.Errorf("stakevault: stake-rewards takes [<amount>]")
		}
		reward := svAccSettled(addr, view)
		if amount.Sign() <= 0 {
			return nil, fmt.Errorf("stakevault: amount must be positive")
		}
		if reward.Cmp(amount) < 0 {
			return nil, fmt.Errorf("stakevault: amount exceeds accrued reward (have %s, need %s)", reward.String(), amount.String())
		}
		untilKey := "until:" + addr
		totalKey := "total"
		reads = append(reads, untilKey, totalKey)
		newReward := new(big.Int).Sub(reward, amount)
		newBond := new(big.Int).Add(bond, amount)
		mature := slot + StakePeriodSlots
		if slot > math.MaxUint64-StakePeriodSlots {
			mature = math.MaxUint64
		}
		if cur := svUint(view, untilKey); cur > mature {
			mature = cur
		}
		diff["reward:"+addr] = svAmt(newReward)
		diff[bondKey(addr)] = svAmt(newBond)
		diff[untilKey] = []byte(strconv.FormatUint(mature, 10))
		diff[totalKey] = svAmt(new(big.Int).Add(svBig(view, totalKey), amount))
		writes = append(writes, bondKey(addr), untilKey, totalKey)
		// reward: already in writes via settle base; ensure present
		return &svPlan{
			diff: diff, reads: reads, writes: writes,
			output: fmt.Sprintf("ok stake-rewards %s (bonded: %s, unlocks at slot %d)", amount.String(), newBond.String(), mature),
		}, nil

	case "pause":
		if len(fields) != 1 {
			return nil, fmt.Errorf("stakevault: pause takes no arguments")
		}
		// SELF-DECLARED BY CONSTRUCTION. addr is svSender(msg) — the verified
		// signer — so this pauses the signer and nobody else. There is no
		// third-party pause and no quorum gate: the one party that knows it
		// cannot serve is the node itself, and making it ask permission would
		// put exactly the delay it cannot afford between a filling disk and
		// a graceful stop.
		pk := pausedKey(addr)
		reads = append(reads, pk)
		if svPaused(view, addr) {
			return nil, fmt.Errorf("stakevault: already paused")
		}
		if bond.Cmp(BondMinimum) < 0 {
			return nil, fmt.Errorf("stakevault: pause requires a bond of at least BondMinimum (%s)", BondMinimum.String())
		}
		// NOTHING IS FORFEITED. The bond stays bonded — still slashable for
		// faults committed before the pause, still accruing the accumulator's
		// share. Pausing costs the node its mother slots and its executor
		// pay, not its capital. That is the whole reason pause exists: an
		// operator whose disk is filling must not be forced to choose
		// between serving badly and paying the early-withdrawal penalty.
		resume := slot + PauseReentrySlots
		if slot > math.MaxUint64-PauseReentrySlots {
			resume = math.MaxUint64 // saturate rather than wrap
		}
		diff[pk] = []byte(strconv.FormatUint(slot, 10))
		writes = append(writes, pk)
		return &svPlan{
			diff: diff, reads: reads, writes: writes,
			output: fmt.Sprintf("ok paused at slot %d (bond %s retained, may resume at slot %d)", slot, bond.String(), resume),
		}, nil

	case "unpause":
		if len(fields) != 1 {
			return nil, fmt.Errorf("stakevault: unpause takes no arguments")
		}
		pk := pausedKey(addr)
		reads = append(reads, pk)
		if !svPaused(view, addr) {
			return nil, fmt.Errorf("stakevault: not paused")
		}
		raw, _ := view.Lookup(pk)
		at, err := strconv.ParseUint(string(raw), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("stakevault: pause record is unreadable")
		}
		earliest := at + PauseReentrySlots
		if earliest < at {
			earliest = math.MaxUint64 // saturate rather than wrap
		}
		if slot < earliest {
			// The re-entry delay is the anti-churn half of pause: releasing
			// and re-claiming a mother slot every slot would cost the mesh
			// more than the flapping node saves.
			return nil, fmt.Errorf("stakevault: paused at slot %d, may resume at slot %d (now %d)", at, earliest, slot)
		}
		// Empty, never nil and never absent. The state index writes
		// st[k] = append([]byte(nil), v...), so a nil diff value becomes an
		// EMPTY value rather than a deletion — and a key that stays present
		// would keep reading as "paused" for ever, making the node
		// unrecoverable. Making "not paused" an explicit empty value is
		// correct under EITHER interpretation (delete or empty), so every
		// apply path converges on the same bytes.
		diff[pk] = []byte{}
		writes = append(writes, pk)
		return &svPlan{
			diff: diff, reads: reads, writes: writes,
			output: fmt.Sprintf("ok resumed at slot %d", slot),
		}, nil
	}
	return nil, fmt.Errorf("stakevault: unknown action %q", action)
}

// svParseSlash decodes and authenticates a slash payload, returning the event
// and the state key that records the OFFENCE as punished.
//
// THE ID IS RE-DERIVED, never taken from the wire (SlashEvent.Body() does not
// cover the id, so a relay could otherwise mint fresh ids). More importantly,
// the guard key is NOT the event id when the event names an offence: it is
// derived from (offence, holder). A failed challenge re-observed later
// recomputes a different amount from the current bond, and a different bonded
// node may raise the same fault — both would mint a fresh body id, and neither
// is a second offence. Keying on the fault is what makes the punishment
// once-per-offence rather than once-per-accusation. Zero-offence events keep
// the legacy body-id guard.
//
// Errors never echo the payload: it arrived from a peer.
func svParseSlash(payload string) (*types.SlashEvent, string, error) {
	var ev types.SlashEvent
	if err := json.Unmarshal([]byte(payload), &ev); err != nil {
		return nil, "", fmt.Errorf("stakevault: slash event is not decodable")
	}
	if !ev.Verify() {
		return nil, "", fmt.Errorf("stakevault: slash event signature is invalid")
	}
	ev.ID = hash.Sum256(ev.Body())
	return &ev, svSlashGuardKey(ev.Offence, ev.Holder, ev.ID), nil
}

// svSlashGuardKey is the vault state key that marks (offence, holder) as
// already punished. The signed body id is the fallback only when the event
// carries no offence (legacy events): with evidence, the fault — not the
// accuser, amount, or body hash — is the identity of the punishment.
func svSlashGuardKey(offence, holder, bodyID hash.H256) string {
	if offence == (hash.H256{}) {
		return "slash:" + hex.EncodeToString(bodyID[:])
	}
	return "slash:" + hex.EncodeToString(offence[:]) + ":" + hex.EncodeToString(holder[:])
}

// svBuildSlash plans one slash: 25% of the holder's bond leaves their stake,
// split between the challenger who observed the failure and the Read Pool, and
// the OFFENCE is written so the same fault cannot be punished twice — even
// when a later accusation recomputes the penalty from the current bond, or a
// different challenger raises it.
//
// The holder is settled FIRST — their accrued reward must be booked against
// the bond they still hold, or the slash would retroactively shrink what they
// had already earned.
//
// The amount the event carries is CLAMPED to what is actually bonded. The
// challenger computed it when they observed the failure; a holder may have
// withdrawn since, and deducting more than exists would drive `total` negative.
// Clamping keeps the deduction a pure function of (signed event, committed
// state) — the thing every node re-derives identically.
//
// EVIDENCE: what is verified here is that a bonded staker signed the
// accusation, not that the challenge actually failed. Absence of a response is
// not provable by a signature; making the failure itself a chain fact needs a
// challenge log with a slot-derived deadline (issued, then unmet by slot N).
// That is a separate mechanism — see the Wave C notes.
func svBuildSlash(data []byte, view *state.Working) (*svPlan, error) {
	parts := strings.SplitN(string(data), " ", 2)
	if len(parts) != 2 || parts[1] == "" {
		return nil, fmt.Errorf("stakevault: slash requires <signed event>")
	}
	ev, idKey, err := svParseSlash(parts[1])
	if err != nil {
		return nil, err
	}
	if _, seen := view.Lookup(idKey); seen {
		return nil, fmt.Errorf("stakevault: slash %s already applied", strings.TrimPrefix(idKey, "slash:"))
	}
	// Only a bonded staker may accuse: the challenger's share is paid out of
	// the vault, so the right to raise a slash belongs to those who hold stake
	// in it. This gates WHO may accuse, not whether the accusation is true.
	challenger := hex.EncodeToString(ev.Challenger[:])
	if svBig(view, bondKey(challenger)).Sign() <= 0 {
		return nil, fmt.Errorf("stakevault: challenger %s has no bonded stake to slash for", challenger)
	}

	holder := hex.EncodeToString(ev.Holder[:])
	holderBondKey := bondKey(holder)
	const totalKey = "total"
	rewardKey := "reward:" + holder
	accsKey := "accs:" + holder

	// Settle the holder before the deduction, and record the event id — both
	// are unconditional writes so Declare can predict them from the message
	// alone (it has no state to read).
	diff := map[string][]byte{
		rewardKey: svAmt(svAccSettled(holder, view)),
		accsKey:   svAmt(svBig(view, "acc")),
		idKey:     []byte(holder),
	}

	bond := svBig(view, holderBondKey)
	want := new(big.Int).Set(ev.Amount)
	slashed := new(big.Int).Set(bond)
	if want.Cmp(slashed) < 0 {
		slashed.Set(want)
	}
	diff[holderBondKey] = svAmt(new(big.Int).Sub(bond, slashed))
	remaining := new(big.Int).Sub(svBig(view, totalKey), slashed)
	if remaining.Sign() < 0 {
		remaining = new(big.Int)
	}
	diff[totalKey] = svAmt(remaining)

	chal := new(big.Int).Mul(slashed, big.NewInt(SlashChallengerPercent))
	chal.Div(chal, big.NewInt(100))
	pool := new(big.Int).Sub(slashed, chal)
	var payouts []svPayout
	if chal.Sign() > 0 {
		payouts = append(payouts, svPayout{to: challenger, amt: chal})
	}
	if pool.Sign() > 0 {
		payouts = append(payouts, svPayout{to: hex.EncodeToString(ReadPoolWallet[:]), amt: pool})
	}

	return &svPlan{
		diff:    diff,
		reads:   []string{holderBondKey, totalKey, "acc", rewardKey, accsKey, bondKey(challenger), idKey},
		writes:  []string{rewardKey, accsKey, holderBondKey, totalKey, idKey},
		payouts: payouts,
		output: fmt.Sprintf("ok slash %s of %s (challenger %s, read pool %s)",
			slashed.String(), holder, chal.String(), pool.String()),
	}, nil
}

// svCredit validates a deposit's attestation and returns who was credited and
// how much. Shared by svPlan and ValidateMessage so a message that would fail
// at execution is refused before it burns a slot.
func svCredit(msg types.Message, fields []string) (string, *big.Int, error) {
	if msg.FromProcess != GenesisTokenID {
		return "", nil, fmt.Errorf("stakevault: credit notice must come from the token (got %q)", msg.FromProcess)
	}
	if msg.ParentTxID == (hash.H256{}) {
		return "", nil, fmt.Errorf("stakevault: credit notice missing parent log")
	}
	if len(fields) != 2 {
		return "", nil, fmt.Errorf("stakevault: Credit-Notice requires <quantity>")
	}
	qty, ok := parseTokenAmount(fields[1])
	if !ok {
		return "", nil, fmt.Errorf("stakevault: invalid quantity %q", fields[1])
	}
	tag, has := msg.Tags["Sender"]
	if !has {
		return "", nil, fmt.Errorf("stakevault: credit notice missing Sender tag")
	}
	sender, ok := svAddr(tag)
	if !ok {
		return "", nil, fmt.Errorf("stakevault: credit notice Sender is not a 64-hex address")
	}
	return sender, qty, nil
}

// ── VM interface ───────────────────────────────────────────────────────────

// Exec applies one message. The slot comes from ctx: a maturity expressed in
// vault blocks has no meaning without it (SlotFromContext).
func (sv *StakeVault) Exec(ctx context.Context, msg types.Message, view *state.Working) ([]byte, map[string][]byte, []string, []string, error) {
	slot, _ := SlotFromContext(ctx)
	plan, err := svBuild(msg, view, slot)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return []byte(plan.output), plan.diff, plan.reads, plan.writes, nil
}

// EmitMessages pays out. It re-plans from the SAME pre-execution snapshot Exec
// ran against, so the amount recorded and the amount transferred cannot drift
// apart — they are two readings of one number.
func (sv *StakeVault) EmitMessages(ctx context.Context, msg types.Message, view *state.Working) ([]types.OutgoingMessage, error) {
	slot, _ := SlotFromContext(ctx)
	plan, err := svBuild(msg, view, slot)
	if err != nil {
		return nil, err // Exec rejected it; execLog drops the emission with the failed log
	}
	// One transfer per authorised payout. Recipients come from the PLAN, never
	// from svSender(msg) here: a slash pays the challenger and the Read Pool,
	// neither of which is the submitter — and re-deriving the recipient at
	// emission time would be a second reading of a number Exec already fixed.
	var out []types.OutgoingMessage
	for _, p := range plan.payouts {
		if p.amt == nil || p.amt.Sign() <= 0 {
			continue
		}
		out = append(out, types.OutgoingMessage{
			Target: GenesisTokenID,
			Action: "transfer",
			Data:   []byte(fmt.Sprintf("%s %s", p.to, p.amt.String())),
			Sync:   false,
		})
	}
	return out, nil
}

// ValidateMessage rejects a malformed or unattested message before a slot is
// granted, so garbage never burns a slot.
func (sv *StakeVault) ValidateMessage(msg types.Message) error {
	fields := strings.Fields(string(msg.Data))
	if len(fields) == 0 {
		return fmt.Errorf("stakevault: empty message")
	}
	if fields[0] == "Credit-Notice" {
		_, _, err := svCredit(msg, fields)
		return err
	}
	if msg.FromProcess != "" {
		return fmt.Errorf("stakevault: %q is not a stakevault action", fields[0])
	}
	// Owner-level management commands are intercepted by the SCP engine
	// AFTER this check and before VM execution, so they never reach svBuild.
	// Whitelisted here for exactly the reason the KV process whitelists them:
	// admission must not reject as a dead grant something the engine is about
	// to handle itself. Genesis uses `setfeepolicy` + `setowner nil` on every
	// core process, so this path is how the vault is founded and frozen.
	//
	// `mint` is deliberately NOT whitelisted. The engine only intercepts it on
	// a token-format process; anywhere else it falls through to svBuild and is
	// refused as unknown — which is the point, because no generic process can
	// inflate supply.
	switch fields[0] {
	case "setfeepolicy", "topup", "delete":
		return nil
	case "setowner":
		if len(fields) != 2 || fields[1] == "" {
			return fmt.Errorf("stakevault: setowner requires <new-owner|nil>")
		}
		return nil
	}
	switch fields[0] {
	case "bond", "withdraw", "withdraw-early":
		if len(fields) != 2 {
			return fmt.Errorf("stakevault: %s requires <amount>", fields[0])
		}
		if _, ok := parseTokenAmount(fields[1]); !ok {
			return fmt.Errorf("stakevault: invalid amount %q", fields[1])
		}
	case "claim":
		if len(fields) != 1 {
			return fmt.Errorf("stakevault: claim takes no arguments")
		}
	case "stake-rewards":
		if len(fields) == 1 {
			// ok
		} else if len(fields) == 2 {
			if _, ok := parseTokenAmount(fields[1]); !ok {
				return fmt.Errorf("stakevault: invalid amount %q", fields[1])
			}
		} else {
			return fmt.Errorf("stakevault: stake-rewards takes [<amount>]")
		}
	case "pause", "unpause":
		if len(fields) != 1 {
			return fmt.Errorf("stakevault: %s takes no arguments", fields[0])
		}
	case "slash":
		// Decode and authenticate only. Whether the accusation is a duplicate
		// and whether the holder has anything to lose are STATE questions, and
		// they stay in Exec where the snapshot is visible — admission must
		// never refuse something Exec would accept (dead-grant prevention runs
		// the other way).
		parts := strings.SplitN(string(msg.Data), " ", 2)
		if len(parts) != 2 || parts[1] == "" {
			return fmt.Errorf("stakevault: slash requires <signed event>")
		}
		if _, _, err := svParseSlash(parts[1]); err != nil {
			return err
		}
		return nil
	default:
		return fmt.Errorf("stakevault: unknown action %q", fields[0])
	}
	return nil
}

// Declare predicts the exact write footprint from the message alone — the
// contract the mother schedules on and commit re-checks. It must mirror svBuild
// key for key.
func (sv *StakeVault) Declare(msg types.Message) []string {
	fields := strings.Fields(string(msg.Data))
	if len(fields) == 0 {
		return nil
	}
	action := fields[0]
	if action == "Credit-Notice" {
		if _, _, err := svCredit(msg, fields); err != nil {
			return nil
		}
		return []string{svNoticeID(msg), "bal:" + svSenderOf(msg)}
	}
	if msg.FromProcess != "" {
		return nil
	}
	addr := svSender(msg)
	// settle writes these for every user action.
	switch action {
	case "bond":
		return []string{bondKey(addr), "reward:" + addr, "accs:" + addr, "bal:" + addr, "until:" + addr, "total"}
	case "withdraw":
		return []string{bondKey(addr), "reward:" + addr, "accs:" + addr, "until:" + addr, "total"}
	case "withdraw-early":
		return []string{bondKey(addr), "reward:" + addr, "accs:" + addr, "until:" + addr, "total", "acc"}
	case "claim":
		// settle writes reward: and accs:, and the payout zeroes reward:.
		return []string{"reward:" + addr, "accs:" + addr}
	case "stake-rewards":
		// settle writes reward: and accs:; stake-rewards moves reward to bond.
		return []string{bondKey(addr), "reward:" + addr, "accs:" + addr, "until:" + addr, "total"}
	case "pause", "unpause":
		// settle writes reward: and accs: for every user action; the pause
		// marker is the only key this action owns.
		return []string{"reward:" + addr, "accs:" + addr, pausedKey(addr)}
	case "slash":
		// No settle for the submitter (a slash has no submitter account).
		// Every key below is derived from the EVENT, never from state — this
		// is the footprint commit re-checks against WriteKeys.
		parts := strings.SplitN(string(msg.Data), " ", 2)
		if len(parts) != 2 || parts[1] == "" {
			return nil
		}
		ev, idKey, err := svParseSlash(parts[1])
		if err != nil {
			return nil // unauthentic — admission refuses it, no footprint needed
		}
		holder := hex.EncodeToString(ev.Holder[:])
		return []string{"reward:" + holder, "accs:" + holder, bondKey(holder), "total", idKey}
	}
	return nil
}

// svSenderOf is the credited party of a notice — the Sender TAG, never the
// message signer (which is the token's wallet).
func svSenderOf(msg types.Message) string {
	if s, ok := svAddr(msg.Tags["Sender"]); ok {
		return s
	}
	return ""
}

// Read serves the unsigned read path — a bond's size, when it unlocks, what is
// claimable. Reads never mutate (I-DR-1) and answer from committed state.
func (sv *StakeVault) Read(_ context.Context, fn string, args []string, view *state.Working) ([]byte, []string, error) {
	switch fn {
	case "bond", "until", "reward", "deposited":
		if len(args) != 1 {
			return nil, nil, fmt.Errorf("stakevault: %s requires <address>", fn)
		}
		addr, ok := svAddr(args[0])
		if !ok {
			return nil, nil, fmt.Errorf("stakevault: address must be 64 hex characters")
		}
		switch fn {
		case "reward":
			// The SETTLED figure: what claim would actually pay.
			return []byte(svAccSettled(addr, view).String()),
				[]string{"reward:" + addr, bondKey(addr), "acc", "accs:" + addr}, nil
		case "bond":
			key := bondKey(addr)
			return []byte(svBig(view, key).String()), []string{key}, nil
		case "until":
			key := "until:" + addr
			return []byte(strconv.FormatUint(svUint(view, key), 10)), []string{key}, nil
		default:
			key := "bal:" + addr
			return []byte(svBig(view, key).String()), []string{key}, nil
		}
	case "total":
		return []byte(svBig(view, "total").String()), []string{"total"}, nil
	case "acc":
		return []byte(svBig(view, "acc").String()), []string{"acc"}, nil
	case "paused":
		// 1 or 0, never the slot: this is the predicate the mesh derives
		// "active" from (bonded ∧ ¬paused), and a two-valued answer keeps
		// callers from re-deriving the rule in three different places.
		if len(args) != 1 {
			return nil, nil, fmt.Errorf("stakevault: paused requires <address>")
		}
		addr, ok := svAddr(args[0])
		if !ok {
			return nil, nil, fmt.Errorf("stakevault: address must be 64 hex characters")
		}
		key := pausedKey(addr)
		if !svPaused(view, addr) {
			return []byte("0"), []string{key}, nil
		}
		return []byte("1"), []string{key}, nil
	}
	return nil, nil, fmt.Errorf("stakevault: unknown read %q", fn)
}
