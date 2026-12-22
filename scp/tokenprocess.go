// Package scp implements the Harambee Storage Consensus Protocol.
// This file implements the HB token process (SDD §22): a native Go process
// that manages the Harambee token (HB) with initial supply of 19.64 billion.
package scp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/econ"
	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/types"
)

// ModuleFormatToken is the module format for the native Go HB token process.
const ModuleFormatToken = "harambee.core.token.0.0.0"

// TokenInfo holds the token metadata.
type TokenInfo struct {
	Name     string `json:"name"`
	Ticker   string `json:"ticker"`
	Decimals int64  `json:"decimals"`
	Supply   string `json:"supply"`
}

// DefaultTokenInfo returns the HB token metadata.
func DefaultTokenInfo() TokenInfo {
	return TokenInfo{
		Name:     "Harambee",
		Ticker:   "HB",
		Decimals: 18,
		Supply:   "19640000000000000000000000000", // 19.64B * 10^18
	}
}

// TokenProcess is the native Go HB token process. It manages balances,
// transfers, staking, and burning. The initial supply is 19.64 billion HB
// minted to the process owner at spawn time.
type TokenProcess struct{}

// NewTokenProcess creates a new HB token process.
func NewTokenProcess() *TokenProcess {
	return &TokenProcess{}
}

// Exec executes a token action against the process state.
func (tp *TokenProcess) Exec(_ context.Context, msg types.Message, view *state.Working) (
	outputs []byte, diff map[string][]byte, readKeys, writeKeys []string, err error,
) {
	action := strings.TrimSpace(string(msg.Data))
	parts := strings.Fields(action)
	if len(parts) == 0 {
		return nil, nil, nil, nil, fmt.Errorf("token: empty action")
	}
	fromAddr := hex.EncodeToString(msg.From[:])

	switch strings.ToLower(parts[0]) {
	case "info":
		return tp.handleInfo(view)
	case "total-supply", "totalsupply":
		return tp.handleTotalSupply(view)
	case "balance":
		if len(parts) < 2 {
			return nil, nil, nil, nil, fmt.Errorf("token: balance requires <address>")
		}
		return tp.handleBalance(parts[1], view)
	case "balances":
		return tp.handleBalances(view)
	case "transfer":
		if len(parts) < 3 {
			return nil, nil, nil, nil, fmt.Errorf("token: transfer requires <to> <amount>")
		}
		return tp.handleTransfer(fromAddr, canonicalRecipient(parts[1]), parts[2], view)
	case "stake", "unstake":
		// RETIRED (Wave C, C5e). Staking is not a token action: the stake
		// vault is the sole source of bonding truth, and it holds the money
		// itself — a token-side `stake:` key was a second ledger for the
		// same thing, one that no process could read and that the registry
		// has not projected since C5a. The commands stay refused by name
		// rather than deleted from the grammar, so an operator running an
		// old script gets "retired" instead of "unknown action".
		return nil, nil, nil, nil, fmt.Errorf("token: %q is retired — stake through the stake vault (bond <amount>)", parts[0])
	case "burn":
		if len(parts) < 2 {
			return nil, nil, nil, nil, fmt.Errorf("token: burn requires <amount>")
		}
		return tp.handleBurn(fromAddr, parts[1], view)
	case "mint":
		if len(parts) < 2 {
			return nil, nil, nil, nil, fmt.Errorf("token: mint requires <amount>")
		}
		// Minting is an OWNER-LEVEL management command, intercepted by the
		// engine BEFORE VM execution (handleTokenMint, gated on msg.From ==
		// p.Owner and direct messages only). Anything reaching this switch is
		// therefore provably not the owner — a non-owner's direct message, or
		// an IPC message (which never enters the owner dispatch). Reject
		// unconditionally: were this switch to mint, supply would be
		// unbounded and every balance on the single ledger a fiction.
		// `setowner nil` (genesis) freezes supply forever.
		return nil, nil, nil, nil, fmt.Errorf("token: mint is owner-only — the engine handles it (owner renounced ⇒ supply frozen)")
	default:
		return nil, nil, nil, nil, fmt.Errorf("token: unknown action %q", parts[0])
	}
}

func (tp *TokenProcess) handleInfo(_ *state.Working) ([]byte, map[string][]byte, []string, []string, error) {
	info := DefaultTokenInfo()
	output, _ := json.Marshal(info)
	return output, nil, nil, nil, nil
}

func (tp *TokenProcess) handleTotalSupply(view *state.Working) ([]byte, map[string][]byte, []string, []string, error) {
	supply := getSupplyView(view)
	return []byte(supply.String()), nil, []string{"supply"}, nil, nil
}

// canonicalRecipient maps an address written in any accepted encoding to the
// one 64-hex form the ledger is keyed by, so a Base58Check address ("1…") and
// its hex form are the SAME balance — never two keys for one owner. A string
// that is not an address is passed through unchanged: the token has always
// allowed arbitrary recipient labels, and turning those into errors would
// retroactively invalidate committed transfers on replay.
func canonicalRecipient(s string) string {
	if c, err := keys.CanonicalAddress(s); err == nil {
		return c
	}
	return s
}

func (tp *TokenProcess) handleBalance(addr string, view *state.Working) ([]byte, map[string][]byte, []string, []string, error) {
	addr = canonicalRecipient(addr)
	bal := getBalanceView(view, addr)
	key := "bal:" + addr
	return []byte(bal.String()), nil, []string{key}, nil, nil
}

func (tp *TokenProcess) handleBalances(view *state.Working) ([]byte, map[string][]byte, []string, []string, error) {
	balances := map[string]string{}
	// Enumerating every balance is what this handler IS (it returns the whole
	// ledger), so it reads the tree's key set — no full-state copy is made.
	view.Range(func(k string, v []byte) bool {
		if strings.HasPrefix(k, "bal:") {
			balances[k[4:]] = string(v)
		}
		return true
	})
	output, _ := json.Marshal(balances)
	return output, nil, []string{"bal:"}, nil, nil
}

func (tp *TokenProcess) handleTransfer(from, to, amountStr string, view *state.Working) ([]byte, map[string][]byte, []string, []string, error) {
	amount, ok := parseTokenAmount(amountStr)
	if !ok {
		return nil, nil, nil, nil, fmt.Errorf("token: invalid amount %q", amountStr)
	}
	fromBal := getBalanceView(view, from)
	if fromBal.Cmp(amount) < 0 {
		return nil, nil, nil, nil, fmt.Errorf("token: insufficient balance (have %s, need %s)", fromBal.String(), amount.String())
	}
	fromKey := "bal:" + from
	toKey := "bal:" + to
	newFromBal := new(big.Int).Sub(fromBal, amount)
	toBal := getBalanceView(view, to)
	newToBal := new(big.Int).Add(toBal, amount)
	diff := map[string][]byte{
		fromKey: []byte(newFromBal.String()),
		toKey:   []byte(newToBal.String()),
	}
	output := []byte(fmt.Sprintf("ok transfer %s → %s (%s HB)", from, to, amount.String()))
	return output, diff, []string{fromKey, toKey}, []string{fromKey, toKey}, nil
}

func (tp *TokenProcess) handleBurn(addr, amountStr string, view *state.Working) ([]byte, map[string][]byte, []string, []string, error) {
	amount, ok := parseTokenAmount(amountStr)
	if !ok {
		return nil, nil, nil, nil, fmt.Errorf("token: invalid amount %q", amountStr)
	}
	balKey := "bal:" + addr
	bal := getBalanceView(view, addr)
	if bal.Cmp(amount) < 0 {
		return nil, nil, nil, nil, fmt.Errorf("token: insufficient balance for burning")
	}
	supply := getSupplyView(view)
	newBal := new(big.Int).Sub(bal, amount)
	newSupply := new(big.Int).Sub(supply, amount)
	diff := map[string][]byte{
		balKey:   []byte(newBal.String()),
		"supply": []byte(newSupply.String()),
	}
	output := []byte(fmt.Sprintf("ok burn %s HB (supply: %s)", amount.String(), newSupply.String()))
	return output, diff, []string{balKey, "supply"}, []string{balKey, "supply"}, nil
}

// (handleMint was removed with the owner gate: supply inflation moved to the
// engine's handleTokenMint, where p.Owner — which Exec cannot see — is the
// authorization. See SendMessage's owner dispatch.)

// EmitMessages implements scp.MessageEmitter (SDD §17) for the HB token: a
// successful `transfer` emits the canonical notice pair — a Debit-Notice to
// the sender's address and a Credit-Notice to the recipient's — in the
// HyMatrix tag shape (Action/Sender/Recipient/Quantity/Ticker plus any X-*
// tags forwarded from the triggering message) so a downstream process or
// indexer can settle the event without re-parsing the payload.
//
// Exec gates this call: execLog returns the FAILED log BEFORE collecting
// emissions, so a malformed or over-balance transfer emits nothing and no
// notice ever describes money that did not move. The parse below mirrors
// handleTransfer exactly — same Fields split, same parseTokenAmount, same
// balance check — so the two gates cannot drift apart: if Exec accepted it,
// this accepts it.
//
// The targets are wallet ADDRESSES rather than process IDs, because a
// token's counterparty is naturally a person, not a program. The node
// resolves each address through the registry at enqueue: an address owned by
// a process delivers an IPC message to that process, an address owned by no
// process (a user's) is logged and skipped.
func (tp *TokenProcess) EmitMessages(_ context.Context, msg types.Message, view *state.Working) ([]types.OutgoingMessage, error) {
	action := strings.TrimSpace(string(msg.Data))
	parts := strings.Fields(action)
	if len(parts) < 3 || strings.ToLower(parts[0]) != "transfer" {
		return nil, nil // not a transfer — nothing to notice
	}
	to, amountStr := canonicalRecipient(parts[1]), parts[2]
	amount, ok := parseTokenAmount(amountStr)
	if !ok {
		return nil, nil // Exec rejected it, and Exec runs first
	}
	from := hex.EncodeToString(msg.From[:])
	if getBalanceView(view, from).Cmp(amount) < 0 {
		return nil, nil // Exec rejected it
	}
	qty := amount.String()
	ticker := DefaultTokenInfo().Ticker
	notice := func(name, party string) types.OutgoingMessage {
		// Every notice carries the same settlement facts; the Action tag
		// names which side fired so a consumer that only reads tags still
		// knows what happened. Both sides see the full pair of addresses.
		tags := map[string]string{
			"Action":    name,
			"Sender":    from,
			"Recipient": to,
			"Quantity":  qty,
			"Ticker":    ticker,
		}
		// X-* tags ride along untouched (HyMatrix convention): the caller's
		// own correlation/echo data survives the hop so the counterparty can
		// match the notice back to its request.
		for k, v := range msg.Tags {
			if strings.HasPrefix(k, "X-") {
				tags[k] = v
			}
		}
		return types.OutgoingMessage{
			Target: party,
			Action: name,
			Data:   []byte(qty),
			Tags:   tags,
			Sync:   false,
		}
	}
	return []types.OutgoingMessage{
		notice("Debit-Notice", from),
		notice("Credit-Notice", to),
	}, nil
}

// ValidateCompute is the STATE-AWARE admission gate (SDD §11). It runs on
// the primary mother's mempool admission with the committed state visible,
// so a transaction that can NEVER execute is rejected at the door and the
// exact error is returned to the sender — no mempool entry, no slot, no
// spin, no burn. It mirrors Exec's own dispatch and balance checks so the
// two gates can never diverge: format/arity errors and state-dependent
// failures (insufficient balance) are caught here; mint's ownership check
// stays in Exec because ownership can change between admission and the
// execution slot.
func (tp *TokenProcess) ValidateCompute(msg types.Message, view *state.Working) error {
	action := strings.TrimSpace(string(msg.Data))
	parts := strings.Fields(action)
	if len(parts) == 0 {
		return fmt.Errorf("token: empty action")
	}
	fromAddr := hex.EncodeToString(msg.From[:])

	switch strings.ToLower(parts[0]) {
	case "info", "balances", "total-supply", "totalsupply":
		// Stateless reads — nothing to validate.
		return nil
	case "balance":
		if len(parts) < 2 {
			return fmt.Errorf("token: balance requires <address>")
		}
		return nil
	case "transfer":
		if len(parts) < 3 {
			return fmt.Errorf("token: transfer requires <to> <amount>")
		}
		amount, ok := parseTokenAmount(parts[2])
		if !ok {
			return fmt.Errorf("token: invalid amount %q", parts[2])
		}
		fromBal := getBalanceView(view, fromAddr)
		if fromBal.Cmp(amount) < 0 {
			return fmt.Errorf("token: insufficient balance (have %s, need %s)", fromBal.String(), amount.String())
		}
		return nil
	case "stake", "unstake":
		// Mirrors Exec's own refusal (see the dispatch) — a retired command
		// is refused at the door, not admitted and then burned on a slot.
		return fmt.Errorf("token: %q is retired — stake through the stake vault (bond <amount>)", parts[0])
	case "burn":
		if len(parts) < 2 {
			return fmt.Errorf("token: burn requires <amount>")
		}
		amount, ok := parseTokenAmount(parts[1])
		if !ok {
			return fmt.Errorf("token: invalid amount %q", parts[1])
		}
		if getBalanceView(view, fromAddr).Cmp(amount) < 0 {
			return fmt.Errorf("token: insufficient balance for burning")
		}
		return nil
	case "mint":
		// Engine-level management command (intercepted by the SCP engine
		// before VM execution — handleTokenMint), so it is whitelisted here
		// exactly like appregistry's setowner: the OWNER's own mint must pass
		// admission. Ownership itself cannot be checked here — ValidateCompute
		// sees only (msg, state), never the registry — so non-owner attempts
		// are admitted and then rejected by the VM at execution, the same
		// dev-error path a non-owner `setowner` takes.
		if len(parts) < 2 {
			return fmt.Errorf("token: mint requires <amount>")
		}
		if _, ok := parseTokenAmount(parts[1]); !ok {
			return fmt.Errorf("token: invalid amount %q", parts[1])
		}
		return nil
	default:
		return fmt.Errorf("token: unknown action %q", parts[0])
	}
}

// Declare returns the state keys this process will WRITE, derived from the
// message alone (the scp.Declarer contract). Read-only actions (balance,
// total-supply, balances, info) declare NOTHING: they write no state, and an
// overclaimed footprint fails the commit-time declared-vs-actual check
// (ErrDeclaredKeyMismatch) deterministically on every node — a dead slot
// whose void recovery forked the mesh before the void-authority fix.
// Mirrors the kv module, whose `get` declares nothing.
func (tp *TokenProcess) Declare(msg types.Message) []string {
	action := strings.TrimSpace(string(msg.Data))
	parts := strings.Fields(action)
	if len(parts) == 0 {
		return nil
	}
	fromAddr := hex.EncodeToString(msg.From[:])
	switch strings.ToLower(parts[0]) {
	case "transfer":
		if len(parts) >= 3 {
			return []string{"bal:" + fromAddr, "bal:" + canonicalRecipient(parts[1])}
		}
	case "burn", "mint":
		return []string{"bal:" + fromAddr, "supply"}
		// balance / total-supply / totalsupply / balances: read-only — no
		// write footprint. stake/unstake are retired and write nothing.
	}
	return nil
}

// ValidateMessage checks that a message is well-formed before slot grant.
func (tp *TokenProcess) ValidateMessage(msg types.Message) error {
	if len(msg.Data) == 0 {
		return fmt.Errorf("token: empty data")
	}
	return nil
}

// Read runs a read-only handler against committed state.
func (tp *TokenProcess) Read(_ context.Context, fn string, args []string, view *state.Working) ([]byte, []string, error) {
	switch fn {
	case "info":
		output, _, _, _, _ := tp.handleInfo(view)
		return output, nil, nil
	case "total-supply", "totalsupply":
		output, _, readKeys, _, _ := tp.handleTotalSupply(view)
		return output, readKeys, nil
	case "balance":
		if len(args) < 1 {
			return nil, nil, fmt.Errorf("token: balance requires <address>")
		}
		output, _, readKeys, _, _ := tp.handleBalance(args[0], view)
		return output, readKeys, nil
	case "balances":
		output, _, readKeys, _, _ := tp.handleBalances(view)
		return output, readKeys, nil
	default:
		return nil, nil, fmt.Errorf("token: unknown read function %q", fn)
	}
}

// MintInitialSupply creates the initial 19.64B HB supply minted to the owner.
// Called by the SCP engine during process spawn when ModuleFormat is token.
//
// The token process's OWN wallet is seeded from the mint (single-ledger
// reverse gas): hb pays its execution fees like every other process, and the
// first transfer must already be affordable. The float is deducted from the
// founder so Σbalances == supply always holds.
func MintInitialSupply(state map[string][]byte, ownerAddr hash.H256) {
	supply := new(big.Int)
	supply.SetString("19640000000000000000000000000", 10) // 19.64B * 10^18
	state["supply"] = []byte(supply.String())
	opFloat := new(big.Int).SetUint64(econ.DefaultProcessBalance)
	ownerHex := hex.EncodeToString(ownerAddr[:])
	state["bal:"+ownerHex] = []byte(new(big.Int).Sub(supply, opFloat).String())
	seedTokenProcessWallet(state, opFloat)
}

// seedTokenProcessWallet credits the hb process's derived wallet in the
// initial ledger state (caller has already deducted the float elsewhere so
// Σbalances == supply is preserved).
func seedTokenProcessWallet(state map[string][]byte, amt *big.Int) {
	wallet := DeriveProcessWallet(GenesisTokenID)
	state["bal:"+hex.EncodeToString(wallet[:])] = []byte(amt.String())
}

// GenesisAllocation is one entry of the genesis mint split. Exactly one entry
// should be marked Treasury=true: it absorbs the supply remainder so the sum
// of all balances can never drift from supply, whatever the percentages.
type GenesisAllocation struct {
	Address     hash.H256
	BasisPoints uint64 // 1/10,000 of the total supply (10000 = 100%; 1 = 0.01%)
	Treasury    bool
}

// MintInitialSupplyAllocations mints the 19.64B HB supply across the given
// allocations (basis points; the treasury entry receives the integer
// remainder). Deterministic: same allocations => same state bytes.
func MintInitialSupplyAllocations(state map[string][]byte, allocs []GenesisAllocation) error {
	if len(allocs) == 0 {
		return fmt.Errorf("genesis allocations: empty")
	}
	supply := new(big.Int)
	supply.SetString("19640000000000000000000000000", 10) // 19.64B * 10^18
	state["supply"] = []byte(supply.String())
	tenK := big.NewInt(10_000)
	minted := new(big.Int)
	var treasury *GenesisAllocation
	credit := func(addr hash.H256, amt *big.Int) {
		key := "bal:" + hex.EncodeToString(addr[:])
		cur := new(big.Int)
		if raw, ok := state[key]; ok {
			cur.SetString(string(raw), 10)
		}
		state[key] = []byte(new(big.Int).Add(cur, amt).String())
	}
	for i := range allocs {
		a := &allocs[i]
		if a.Treasury {
			treasury = a
		}
		amt := new(big.Int).Mul(supply, new(big.Int).SetUint64(a.BasisPoints))
		amt.Div(amt, tenK)
		if amt.Sign() > 0 {
			credit(a.Address, amt)
			minted.Add(minted, amt)
		}
	}
	rem := new(big.Int).Sub(supply, minted)
	if rem.Sign() > 0 {
		if treasury == nil {
			return fmt.Errorf("genesis allocations: %s remainder but no treasury entry", rem.String())
		}
		credit(treasury.Address, rem)
		minted.Add(minted, rem)
	}
	if minted.Cmp(supply) != 0 {
		return fmt.Errorf("genesis allocations: minted %s != supply %s", minted.String(), supply.String())
	}
	// Seed the hb process's own wallet (reverse-gas float) from the treasury
	// entry so Σbalances == supply still holds exactly.
	if treasury == nil {
		return fmt.Errorf("genesis allocations: no treasury entry to seed the token wallet")
	}
	opFloat := new(big.Int).SetUint64(econ.DefaultProcessBalance)
	tKey := "bal:" + hex.EncodeToString(treasury.Address[:])
	cur := new(big.Int)
	cur.SetString(string(state[tKey]), 10)
	if cur.Cmp(opFloat) < 0 {
		return fmt.Errorf("genesis allocations: treasury %s below token wallet float %s", cur.String(), opFloat.String())
	}
	state[tKey] = []byte(new(big.Int).Sub(cur, opFloat).String())
	seedTokenProcessWallet(state, opFloat)
	return nil
}

// Helper functions.

// getSupplyView / getBalanceView read through the execution overlay, so a
// token read or transfer touches two keys, not the whole ledger.
func getSupplyView(view *state.Working) *big.Int {
	return parseTokenInt(view.Value("supply"))
}

func getBalanceView(view *state.Working, addr string) *big.Int {
	return parseTokenInt(view.Value("bal:" + addr))
}

func parseTokenInt(v []byte) *big.Int {
	if len(v) == 0 {
		return big.NewInt(0)
	}
	n := new(big.Int)
	n.SetString(string(v), 10)
	return n
}

func getSupply(state map[string][]byte) *big.Int {
	v, ok := state["supply"]
	if !ok {
		return big.NewInt(0)
	}
	n := new(big.Int)
	n.SetString(string(v), 10)
	return n
}

func getBalance(state map[string][]byte, addr string) *big.Int {
	key := "bal:" + addr
	v, ok := state[key]
	if !ok {
		return big.NewInt(0)
	}
	n := new(big.Int)
	n.SetString(string(v), 10)
	return n
}

func parseTokenAmount(s string) (*big.Int, bool) {
	n := new(big.Int)
	_, ok := n.SetString(s, 10)
	if !ok || n.Sign() <= 0 {
		return nil, false
	}
	return n, true
}

// Ensure TokenProcess satisfies the VM interface at compile time.
var _ VM = (*TokenProcess)(nil)

// Ensure TokenProcess implements the state-aware admission gate.
var _ ComputeValidator = (*TokenProcess)(nil)
