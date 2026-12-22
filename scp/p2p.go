package scp

// ── The P2P fiat marketplace escrow ────────────────────────────────────────
//
// P2P is a token-agnostic escrow process for a fiat peer-to-peer marketplace:
// a seller locks tokens here and publishes an ad priced in KES; a buyer
// reserves units, pays the seller over M-Pesa or a bank transfer, and the
// seller releases the escrowed tokens. This is NOT the AMM DEX in
// harambee-apps/dex — there is no pool and no price curve, only two people,
// an ad price, and an escrow that neither party can unilaterally drain.
//
// MONEY MOVES THE SAME WAY IT DOES IN THE STAKE VAULT
//
// A process may only write its own state, so the escrow never debits a
// wallet directly:
//
//	fund   seller ──token transfer──▶ p2p wallet ──Credit-Notice──▶ bal:<token>:<seller>
//	payout p2p ──emitted token transfer──▶ seller / buyer
//
// `held:<token>` is the escrow's accounting of the tokens it holds in ONE
// token process: every credit adds to it, every payout and refund subtracts.
// It is written only by this process from chain facts, so conservation is
// structural:
//
//	held:<token> = Σ ad.remaining + Σ reserved/paid order amount
//	             = Σ credited − Σ paid out
//
// A payout larger than `held` is refused before any transfer is emitted, so
// an escrow can never overdraw the wallet it pays from.
//
// STATE
//
//	ad:<adID>              JSON  advertiser, token, size, price, limits, status
//	ord:<ordID>            JSON  buyer, amount, KES, method, reference, status
//	bal:<token>:<addr>     decimal units claimable from the escrow
//	held:<token>           decimal units the escrow holds for a token
//	ref:<paymentRef>       order id — payment references are unique
//	notice:<token>:<tx>:<i> decimal units, one per credited parent emission
//	idx:ad:<token>         newline-separated ad ids, in creation order
//	operator               64-hex arbitration key (first-wins, then only it)
//
// TIME IS SLOT-DERIVED
//
// Ad expiry, reservation timeout and the release timeout are all measured in
// the p2p process's own committed slots — never wall clock. Two nodes must
// reach the same verdict about whether a timeout has elapsed, and clocks do
// not agree. This is the same rule the stake vault uses for bond maturity.
//
// PRICE
//
// An ad prices ONE WHOLE TOKEN in whole KES (token units are 18-decimal). An
// order states its token amount and the KES it pays, and the escrow requires
// them to agree exactly: kes = ceil(amount · price / 1e18). The buyer cannot
// name a better price than the ad's, and the rounding rule is integer-only so
// every node computes the same number.
//
// ARBITRATION
//
// `operator` is set once (first message wins) and afterwards only the current
// operator may change it or resolve a disputed order. A genesis deployment
// seeds it by sending `setoperator <address>` as the first p2p message; no
// later sender can take the role. Every resolution is an ordinary signed
// chain message carrying a reason, so it is auditable like any other action.

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/types"
)

// ModuleFormatP2P is the native module format of the marketplace escrow.
const ModuleFormatP2P = "harambee.core.p2p.0.0.0"

const (
	// P2PID is the core process that owns the marketplace escrow.
	P2PID = "p2p"

	// P2PReleaseTimeoutSlots is how long a PAID order may sit before ANYONE
	// may release it. The seller normally releases once the fiat lands; the
	// timeout exists so a seller who vanishes cannot strand the buyer's
	// tokens forever. Slot-derived, like every deadline here.
	P2PReleaseTimeoutSlots uint64 = 64

	// P2PReserveTimeoutSlots is how long a reservation may sit unpaid before
	// anyone may expire it, returning the units to the ad. Without it a
	// buyer could hold an ad's whole size indefinitely for free.
	P2PReserveTimeoutSlots uint64 = 32

	// P2PDefaultAdTTLSlots is the ad lifetime when the advertiser names none.
	P2PDefaultAdTTLSlots uint64 = 1024

	// P2PMaxAdTTLSlots bounds a declared ad lifetime (a sanity ceiling).
	P2PMaxAdTTLSlots uint64 = 10_000_000

	// p2pMaxIDLen bounds ids and references carried in messages.
	p2pMaxIDLen = 128
)

// p2pUnit is one whole token in base units (18 decimals), the denominator of
// the ad price. Integer only, so the quote is identical on every node.
var p2pUnit = func() *big.Int {
	n := new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)
	return n
}()

// Order and ad statuses.
const (
	p2pOpen       = "OPEN"
	p2pClosed     = "CLOSED"
	p2pReserved   = "RESERVED"
	p2pPaid       = "PAID"
	p2pReleased   = "RELEASED"
	p2pRefunded   = "REFUNDED"
	p2pCancelled  = "CANCELLED"
	p2pDisputed   = "DISPUTED"
	p2pMaxKES     = ^uint64(0)
	p2pReasonNone = ""
)

// p2pAd is one advertisement. It is stored as JSON — encoding/json emits
// struct fields in declaration order, so the bytes are deterministic.
type p2pAd struct {
	Seller    string   `json:"seller"`
	Token     string   `json:"token"`
	Amount    string   `json:"amount"`
	Remaining string   `json:"remaining"`
	PriceKES  uint64   `json:"price_kes"` // whole KES per whole token
	MinKES    uint64   `json:"min_kes"`
	MaxKES    uint64   `json:"max_kes"`
	Methods   []string `json:"methods"`
	Created   uint64   `json:"created"` // slot
	Expires   uint64   `json:"expires"` // slot
	Status    string   `json:"status"`
}

// p2pOrder is one reservation against an ad.
type p2pOrder struct {
	AdID     string `json:"ad"`
	Buyer    string `json:"buyer"`
	Token    string `json:"token"`
	Amount   string `json:"amount"`
	KES      uint64 `json:"kes"`
	Method   string `json:"method"`
	PaidRef  string `json:"paid_ref,omitempty"`
	Status   string `json:"status"`
	Reserved uint64 `json:"reserved"` // slot
	PaidAt   uint64 `json:"paid_at"`  // slot
	Dispute  string `json:"dispute,omitempty"`
}

// P2P is the native marketplace escrow process.
type P2P struct{}

// NewP2P constructs the escrow process.
func NewP2P() *P2P { return &P2P{} }

// ── state helpers ──────────────────────────────────────────────────────────

// p2pNum reads a non-negative decimal amount; absent or malformed degrades to
// zero (nothing is claimable), never to a negative or fabricated balance.
func p2pNum(view *state.Working, key string) *big.Int {
	v, ok := view.Lookup(key)
	if !ok || len(v) == 0 {
		return new(big.Int)
	}
	n := new(big.Int)
	if _, good := n.SetString(string(v), 10); !good || n.Sign() < 0 {
		return new(big.Int)
	}
	return n
}

// p2pAmt renders an amount in the canonical decimal form every writer uses.
func p2pAmt(n *big.Int) []byte { return []byte(n.String()) }

// p2pAddr normalizes a 64-hex address to lowercase, or ok=false.
func p2pAddr(s string) (string, bool) {
	a := strings.ToLower(strings.TrimSpace(s))
	if len(a) != 64 {
		return "", false
	}
	if _, err := hex.DecodeString(a); err != nil {
		return "", false
	}
	return a, true
}

// p2pSigner is the address a user action acts on: the signer, always.
func p2pSigner(msg types.Message) string {
	return hex.EncodeToString(msg.From[:])
}

// p2pActionID derives the entity id of a message. In a live engine msg.ID is
// already the message id (a chain fact), so a replayed submission addresses
// the same entity and is refused as a duplicate. The content fallback exists
// for direct calls (tests) where no message id was assigned; it is a pure
// function of the message, so it can never mint two ids for one message.
func p2pActionID(msg types.Message) string {
	if msg.ID != (hash.H256{}) {
		return hex.EncodeToString(msg.ID[:])
	}
	var b []byte
	b = append(b, []byte(msg.ProcessID)...)
	b = append(b, 0)
	b = append(b, msg.From[:]...)
	b = append(b, []byte(msg.FromProcess)...)
	b = append(b, msg.ParentTxID[:]...)
	var idx [8]byte
	binary.BigEndian.PutUint64(idx[:], msg.EmitIndex)
	b = append(b, idx[:]...)
	b = append(b, msg.Data...)
	sum := hash.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// p2pTokenID validates a token process id named by an ad.
func p2pTokenID(s string) (string, bool) {
	if s == "" || len(s) > 64 {
		return "", false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.':
		default:
			return "", false
		}
	}
	return s, true
}

// p2pParseMethods validates the advertiser's accepted payment methods.
func p2pParseMethods(s string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, m := range strings.Split(s, ",") {
		m = strings.ToLower(strings.TrimSpace(m))
		switch m {
		case "mpesa", "bank":
		default:
			return nil, fmt.Errorf("p2p: unknown payment method %q (want mpesa/bank)", m)
		}
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("p2p: ad requires at least one payment method")
	}
	return out, nil
}

func p2pAdKey(id string) string           { return "ad:" + id }
func p2pOrdKey(id string) string          { return "ord:" + id }
func p2pHeldKey(token string) string      { return "held:" + token }
func p2pBalKey(token, addr string) string { return "bal:" + token + ":" + addr }
func p2pRefKey(ref string) string         { return "ref:" + ref }
func p2pIdxKey(token string) string       { return "idx:ad:" + token }

func p2pLoadAd(view *state.Working, id string) (*p2pAd, bool) {
	v, ok := view.Lookup(p2pAdKey(id))
	if !ok || len(v) == 0 {
		return nil, false
	}
	var a p2pAd
	if err := json.Unmarshal(v, &a); err != nil {
		return nil, false
	}
	return &a, true
}

func p2pLoadOrder(view *state.Working, id string) (*p2pOrder, bool) {
	v, ok := view.Lookup(p2pOrdKey(id))
	if !ok || len(v) == 0 {
		return nil, false
	}
	var o p2pOrder
	if err := json.Unmarshal(v, &o); err != nil {
		return nil, false
	}
	return &o, true
}

func p2pMarshal(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("p2p: encode state: %w", err)
	}
	return b, nil
}

// p2pQuoteKES is the KES an order of `amount` token units costs at `price`
// whole KES per whole token, rounded UP so the buyer never underpays the ad.
func p2pQuoteKES(amount *big.Int, price uint64) (*big.Int, error) {
	n := new(big.Int).Mul(amount, new(big.Int).SetUint64(price))
	q, r := new(big.Int).QuoRem(n, p2pUnit, new(big.Int))
	if r.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	if !q.IsUint64() {
		return nil, fmt.Errorf("p2p: KES amount overflows at price %d", price)
	}
	return q, nil
}

// p2pSortedKeys returns the diff keys sorted, the exact footprint Declare
// must reproduce.
func p2pSortedKeys(diff map[string][]byte) []string {
	keys := make([]string, 0, len(diff))
	for k := range diff {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ── the single planner ─────────────────────────────────────────────────────

// p2pPlan is the whole effect of one message. Exec and EmitMessages both call
// p2pBuild, so the amount recorded and the amount transferred can never drift.
type p2pPlan struct {
	diff    map[string][]byte
	reads   []string
	writes  []string
	output  string
	payouts []p2pPayout
}

// p2pPayout is one token transfer the plan authorises.
type p2pPayout struct {
	token string
	to    string
	amt   *big.Int
}

// p2pBuild derives the entire effect of one message from (message, state,
// slot) — nothing else.
func p2pBuild(msg types.Message, view *state.Working, slot uint64) (*p2pPlan, error) {
	fields := strings.Fields(string(msg.Data))
	if len(fields) == 0 {
		return nil, fmt.Errorf("p2p: empty message")
	}
	action := fields[0]

	// ── funding: only a token process may say money arrived ─────────────
	if action == "Credit-Notice" {
		if msg.FromProcess == "" {
			return nil, fmt.Errorf("p2p: credit notice must come from a token process")
		}
		token, ok := p2pTokenID(msg.FromProcess)
		if !ok {
			return nil, fmt.Errorf("p2p: credit notice from invalid token %q", msg.FromProcess)
		}
		if msg.ParentTxID == (hash.H256{}) {
			return nil, fmt.Errorf("p2p: credit notice missing parent log")
		}
		if len(fields) != 2 {
			return nil, fmt.Errorf("p2p: Credit-Notice requires <quantity>")
		}
		qty, ok := parseTokenAmount(fields[1])
		if !ok {
			return nil, fmt.Errorf("p2p: invalid quantity %q", fields[1])
		}
		sender, ok := p2pAddr(msg.Tags["Sender"])
		if !ok {
			return nil, fmt.Errorf("p2p: credit notice Sender is not a 64-hex address")
		}
		noticeKey := fmt.Sprintf("notice:%s:%s:%d", token, hex.EncodeToString(msg.ParentTxID[:]), msg.EmitIndex)
		if _, seen := view.Lookup(noticeKey); seen {
			return nil, fmt.Errorf("p2p: credit %s already recorded", noticeKey)
		}
		heldKey, balKey := p2pHeldKey(token), p2pBalKey(token, sender)
		held := new(big.Int).Add(p2pNum(view, heldKey), qty)
		bal := new(big.Int).Add(p2pNum(view, balKey), qty)
		return &p2pPlan{
			diff: map[string][]byte{
				noticeKey: p2pAmt(qty),
				heldKey:   p2pAmt(held),
				balKey:    p2pAmt(bal),
			},
			reads:  []string{noticeKey},
			writes: []string{noticeKey, heldKey, balKey},
			output: fmt.Sprintf("ok credited %s %s (escrow holds: %s)", qty.String(), token, held.String()),
		}, nil
	}

	// Any other process-originated message is refused: the escrow answers to
	// its own signers and to tokens, to nobody else.
	if msg.FromProcess != "" {
		return nil, fmt.Errorf("p2p: %q is not a p2p action", action)
	}

	signer := p2pSigner(msg)

	switch action {
	case "setoperator":
		if len(fields) != 2 {
			return nil, fmt.Errorf("p2p: setoperator requires <address>")
		}
		addr, ok := p2pAddr(fields[1])
		if !ok {
			return nil, fmt.Errorf("p2p: operator must be a 64-hex address")
		}
		if cur, has := view.Lookup("operator"); has && len(cur) > 0 {
			if string(cur) != signer {
				return nil, fmt.Errorf("p2p: only the operator may change the operator")
			}
		}
		return &p2pPlan{
			diff:   map[string][]byte{"operator": []byte(addr)},
			reads:  []string{"operator"},
			writes: []string{"operator"},
			output: "ok operator " + addr,
		}, nil
	}

	switch action {
	case "ad":
		return p2pBuildAd(msg, fields, signer, view, slot)
	case "adcancel":
		return p2pBuildAdCancel(fields, signer, view, slot)
	case "reserve":
		return p2pBuildReserve(msg, fields, signer, view, slot)
	case "paid":
		return p2pBuildPaid(fields, signer, view, slot)
	case "release":
		return p2pBuildRelease(fields, signer, view, slot, false)
	case "cancel", "expire":
		return p2pBuildCancel(action, fields, signer, view, slot)
	case "dispute":
		return p2pBuildDispute(fields, signer, view, slot)
	case "resolve":
		return p2pBuildResolve(fields, signer, view, slot)
	case "withdraw":
		return p2pBuildWithdraw(fields, signer, view)
	}
	return nil, fmt.Errorf("p2p: unknown action %q", action)
}

// p2pBuildAd locks the seller's claimable balance into a new ad.
// Shape: ad <token> <amount> <priceKES> <minKES> <maxKES> <methods> [ttlSlots]
func p2pBuildAd(msg types.Message, fields []string, signer string, view *state.Working, slot uint64) (*p2pPlan, error) {
	if len(fields) != 7 && len(fields) != 8 {
		return nil, fmt.Errorf("p2p: ad requires <token> <amount> <priceKES> <minKES> <maxKES> <methods> [ttlSlots]")
	}
	token, ok := p2pTokenID(fields[1])
	if !ok {
		return nil, fmt.Errorf("p2p: invalid token process %q", fields[1])
	}
	amount, ok := parseTokenAmount(fields[2])
	if !ok {
		return nil, fmt.Errorf("p2p: invalid amount %q", fields[2])
	}
	price, err := strconv.ParseUint(fields[3], 10, 64)
	if err != nil || price == 0 {
		return nil, fmt.Errorf("p2p: priceKES must be a positive whole number, got %q", fields[3])
	}
	minKES, err := strconv.ParseUint(fields[4], 10, 64)
	if err != nil || minKES == 0 {
		return nil, fmt.Errorf("p2p: minKES must be positive, got %q", fields[4])
	}
	maxKES, err := strconv.ParseUint(fields[5], 10, 64)
	if err != nil || maxKES < minKES {
		return nil, fmt.Errorf("p2p: maxKES %q is below minKES %d", fields[5], minKES)
	}
	methods, err := p2pParseMethods(fields[6])
	if err != nil {
		return nil, err
	}
	ttl := P2PDefaultAdTTLSlots
	if len(fields) == 8 {
		v, err := strconv.ParseUint(fields[7], 10, 64)
		if err != nil || v == 0 || v > P2PMaxAdTTLSlots {
			return nil, fmt.Errorf("p2p: ttlSlots must be 1..%d", P2PMaxAdTTLSlots)
		}
		ttl = v
	}
	// The ad must be big enough to place at least one order at its own
	// minimum, or no buyer could ever use it.
	quote, err := p2pQuoteKES(amount, price)
	if err != nil {
		return nil, err
	}
	if !quote.IsUint64() || quote.Uint64() < minKES {
		return nil, fmt.Errorf("p2p: ad amount is smaller than one minKES order")
	}

	id := p2pActionID(msg)
	if _, exists := view.Lookup(p2pAdKey(id)); exists {
		return nil, fmt.Errorf("p2p: ad %s already exists", id)
	}
	balKey := p2pBalKey(token, signer)
	bal := p2pNum(view, balKey)
	if bal.Cmp(amount) < 0 {
		return nil, fmt.Errorf("p2p: insufficient escrow balance (have %s, need %s)", bal.String(), amount.String())
	}
	ad := p2pAd{
		Seller:    signer,
		Token:     token,
		Amount:    amount.String(),
		Remaining: amount.String(),
		PriceKES:  price,
		MinKES:    minKES,
		MaxKES:    maxKES,
		Methods:   methods,
		Created:   slot,
		Expires:   slot + ttl,
		Status:    p2pOpen,
	}
	raw, err := p2pMarshal(ad)
	if err != nil {
		return nil, err
	}
	idxKey := p2pIdxKey(token)
	idx := ""
	if v, ok := view.Lookup(idxKey); ok {
		idx = string(v) // keep byte-identical when empty
	}
	idx += id + "\n"
	return &p2pPlan{
		diff: map[string][]byte{
			p2pAdKey(id): raw,
			balKey:       p2pAmt(new(big.Int).Sub(bal, amount)),
			idxKey:       []byte(idx),
		},
		reads:  []string{p2pAdKey(id), balKey, idxKey},
		writes: []string{p2pAdKey(id), balKey, idxKey},
		output: fmt.Sprintf("ok ad %s (%s %s @ %d KES/token)", id, amount.String(), token, price),
	}, nil
}

// p2pBuildAdCancel closes an ad and refunds its unfilled size. The seller may
// always cancel; anyone may close an EXPIRED ad (the refund still goes to the
// seller). Reserved orders keep their own payouts.
func p2pBuildAdCancel(fields []string, signer string, view *state.Working, slot uint64) (*p2pPlan, error) {
	if len(fields) != 2 {
		return nil, fmt.Errorf("p2p: adcancel requires <adID>")
	}
	id := fields[1]
	ad, ok := p2pLoadAd(view, id)
	if !ok {
		return nil, fmt.Errorf("p2p: ad %s not found", id)
	}
	if ad.Status != p2pOpen {
		return nil, fmt.Errorf("p2p: ad %s is %s", id, ad.Status)
	}
	if signer != ad.Seller && slot <= ad.Expires {
		return nil, fmt.Errorf("p2p: only the seller may cancel before expiry")
	}
	remaining := p2pNum2(ad.Remaining)
	balKey := p2pBalKey(ad.Token, ad.Seller)
	bal := new(big.Int).Add(p2pNum(view, balKey), remaining)
	ad.Status = p2pClosed
	raw, err := p2pMarshal(ad)
	if err != nil {
		return nil, err
	}
	return &p2pPlan{
		diff: map[string][]byte{
			p2pAdKey(id): raw,
			balKey:       p2pAmt(bal),
		},
		reads:  []string{p2pAdKey(id), balKey},
		writes: []string{p2pAdKey(id), balKey},
		output: fmt.Sprintf("ok closed ad %s (refunded %s %s)", id, remaining.String(), ad.Token),
	}, nil
}

// p2pNum2 parses a stored decimal amount that may be zero (unlike
// parseTokenAmount, which requires a positive value).
func p2pNum2(s string) *big.Int {
	n := new(big.Int)
	if _, ok := n.SetString(s, 10); !ok || n.Sign() < 0 {
		return new(big.Int)
	}
	return n
}

// p2pBuildReserve moves units from the ad's remaining size into an order.
// Shape: reserve <adID> <amount> <kes> <method>
func p2pBuildReserve(msg types.Message, fields []string, signer string, view *state.Working, slot uint64) (*p2pPlan, error) {
	if len(fields) != 5 {
		return nil, fmt.Errorf("p2p: reserve requires <adID> <amount> <kes> <method>")
	}
	id := fields[1]
	ad, ok := p2pLoadAd(view, id)
	if !ok {
		return nil, fmt.Errorf("p2p: ad %s not found", id)
	}
	if ad.Status != p2pOpen {
		return nil, fmt.Errorf("p2p: ad %s is %s", id, ad.Status)
	}
	if slot > ad.Expires {
		return nil, fmt.Errorf("p2p: ad %s has expired", id)
	}
	if signer == ad.Seller {
		return nil, fmt.Errorf("p2p: the advertiser cannot reserve its own ad")
	}
	amount, ok := parseTokenAmount(fields[2])
	if !ok {
		return nil, fmt.Errorf("p2p: invalid amount %q", fields[2])
	}
	kes, err := strconv.ParseUint(fields[3], 10, 64)
	if err != nil || kes == 0 {
		return nil, fmt.Errorf("p2p: invalid kes %q", fields[3])
	}
	method := strings.ToLower(fields[4])
	allowed := false
	for _, m := range ad.Methods {
		if m == method {
			allowed = true
			break
		}
	}
	if !allowed {
		return nil, fmt.Errorf("p2p: ad %s does not accept %q", id, method)
	}
	remaining := p2pNum2(ad.Remaining)
	if amount.Cmp(remaining) > 0 {
		return nil, fmt.Errorf("p2p: reserve exceeds remaining (have %s, want %s)", remaining.String(), amount.String())
	}
	// The price is the ad's, enforced exactly: ceil(amount·price/1e18).
	want, err := p2pQuoteKES(amount, ad.PriceKES)
	if err != nil {
		return nil, err
	}
	if want.Uint64() != kes {
		return nil, fmt.Errorf("p2p: kes %d does not match ad price (%d)", kes, want.Uint64())
	}
	if kes < ad.MinKES || kes > ad.MaxKES {
		return nil, fmt.Errorf("p2p: order of %d KES is outside [%d,%d]", kes, ad.MinKES, ad.MaxKES)
	}

	ordID := p2pActionID(msg)
	if _, exists := view.Lookup(p2pOrdKey(ordID)); exists {
		return nil, fmt.Errorf("p2p: order %s already exists", ordID)
	}
	ad.Remaining = new(big.Int).Sub(remaining, amount).String()
	rawAd, err := p2pMarshal(ad)
	if err != nil {
		return nil, err
	}
	ord := p2pOrder{
		AdID:     id,
		Buyer:    signer,
		Token:    ad.Token,
		Amount:   amount.String(),
		KES:      kes,
		Method:   method,
		Status:   p2pReserved,
		Reserved: slot,
	}
	rawOrd, err := p2pMarshal(ord)
	if err != nil {
		return nil, err
	}
	return &p2pPlan{
		diff: map[string][]byte{
			p2pAdKey(id):     rawAd,
			p2pOrdKey(ordID): rawOrd,
		},
		reads:  []string{p2pAdKey(id), p2pOrdKey(ordID)},
		writes: []string{p2pAdKey(id), p2pOrdKey(ordID)},
		output: fmt.Sprintf("ok order %s reserved %s %s for %d KES", ordID, amount.String(), ad.Token, kes),
	}, nil
}

// p2pBuildPaid records the buyer's fiat payment reference. A reference is
// evidence, not settlement: uniqueness stops one payment from being claimed
// twice, and the seller still decides when to release.
func p2pBuildPaid(fields []string, signer string, view *state.Working, slot uint64) (*p2pPlan, error) {
	if len(fields) != 3 {
		return nil, fmt.Errorf("p2p: paid requires <ordID> <reference>")
	}
	id, ref := fields[1], fields[2]
	if len(ref) > p2pMaxIDLen {
		return nil, fmt.Errorf("p2p: reference too long")
	}
	ord, ok := p2pLoadOrder(view, id)
	if !ok {
		return nil, fmt.Errorf("p2p: order %s not found", id)
	}
	if ord.Status != p2pReserved {
		return nil, fmt.Errorf("p2p: order %s is %s", id, ord.Status)
	}
	if signer != ord.Buyer {
		return nil, fmt.Errorf("p2p: only the buyer may mark an order paid")
	}
	refKey := p2pRefKey(ref)
	if prev, taken := view.Lookup(refKey); taken && len(prev) > 0 {
		return nil, fmt.Errorf("p2p: payment reference already used by order %s", string(prev))
	}
	ord.Status = p2pPaid
	ord.PaidRef = ref
	ord.PaidAt = slot
	raw, err := p2pMarshal(ord)
	if err != nil {
		return nil, err
	}
	return &p2pPlan{
		diff: map[string][]byte{
			p2pOrdKey(id): raw,
			refKey:        []byte(id),
		},
		reads:  []string{p2pOrdKey(id), refKey},
		writes: []string{p2pOrdKey(id), refKey},
		output: fmt.Sprintf("ok order %s marked paid (%s)", id, ref),
	}, nil
}

// p2pBuildRelease pays the buyer. The seller may release at any time in PAID;
// after the release timeout ANYONE may, so a vanished seller cannot strand
// the buyer's tokens.
func p2pBuildRelease(fields []string, signer string, view *state.Working, slot uint64, resolved bool) (*p2pPlan, error) {
	if len(fields) != 2 {
		return nil, fmt.Errorf("p2p: release requires <ordID>")
	}
	id := fields[1]
	ord, ok := p2pLoadOrder(view, id)
	if !ok {
		return nil, fmt.Errorf("p2p: order %s not found", id)
	}
	if ord.Status != p2pPaid {
		return nil, fmt.Errorf("p2p: order %s is %s", id, ord.Status)
	}
	ad, ok := p2pLoadAd(view, ord.AdID)
	if !ok {
		return nil, fmt.Errorf("p2p: order %s references missing ad %s", id, ord.AdID)
	}
	amount := p2pNum2(ord.Amount)
	heldKey := p2pHeldKey(ord.Token)
	held := p2pNum(view, heldKey)
	if held.Cmp(amount) < 0 {
		return nil, fmt.Errorf("p2p: escrow holds %s %s, order needs %s", held.String(), ord.Token, amount.String())
	}
	if !resolved {
		if signer != ad.Seller && slot < ord.PaidAt+P2PReleaseTimeoutSlots {
			return nil, fmt.Errorf("p2p: only the seller may release before the timeout")
		}
	}
	ord.Status = p2pReleased
	raw, err := p2pMarshal(ord)
	if err != nil {
		return nil, err
	}
	return &p2pPlan{
		diff: map[string][]byte{
			p2pOrdKey(id): raw,
			heldKey:       p2pAmt(new(big.Int).Sub(held, amount)),
		},
		reads:  []string{p2pOrdKey(id), p2pAdKey(ord.AdID), heldKey},
		writes: []string{p2pOrdKey(id), heldKey},
		output: fmt.Sprintf("ok released %s %s to %s", amount.String(), ord.Token, ord.Buyer),
		payouts: []p2pPayout{{
			token: ord.Token,
			to:    ord.Buyer,
			amt:   amount,
		}},
	}, nil
}

// p2pBuildCancel returns a RESERVED order's units to its ad. The buyer or the
// seller may cancel; anyone may expire it after the reservation timeout.
func p2pBuildCancel(action string, fields []string, signer string, view *state.Working, slot uint64) (*p2pPlan, error) {
	if len(fields) != 2 {
		return nil, fmt.Errorf("p2p: %s requires <ordID>", action)
	}
	id := fields[1]
	ord, ok := p2pLoadOrder(view, id)
	if !ok {
		return nil, fmt.Errorf("p2p: order %s not found", id)
	}
	if ord.Status != p2pReserved {
		return nil, fmt.Errorf("p2p: order %s is %s", id, ord.Status)
	}
	ad, ok := p2pLoadAd(view, ord.AdID)
	if !ok {
		return nil, fmt.Errorf("p2p: order %s references missing ad %s", id, ord.AdID)
	}
	if signer != ord.Buyer && signer != ad.Seller && slot < ord.Reserved+P2PReserveTimeoutSlots {
		return nil, fmt.Errorf("p2p: only a party may cancel before the timeout")
	}
	amount := p2pNum2(ord.Amount)
	diff := map[string][]byte{}
	reads := []string{p2pOrdKey(id), p2pAdKey(ord.AdID)}
	writes := []string{p2pOrdKey(id)}
	if ad.Status == p2pOpen {
		// The ad is still taking orders: the units go back into its size.
		ad.Remaining = new(big.Int).Add(p2pNum2(ad.Remaining), amount).String()
		rawAd, err := p2pMarshal(ad)
		if err != nil {
			return nil, err
		}
		diff[p2pAdKey(ord.AdID)] = rawAd
		writes = append(writes, p2pAdKey(ord.AdID))
	} else {
		// The ad has closed (its unfilled size was refunded): the units this
		// order was holding return to the seller's claimable balance.
		balKey := p2pBalKey(ord.Token, ad.Seller)
		diff[balKey] = p2pAmt(new(big.Int).Add(p2pNum(view, balKey), amount))
		reads = append(reads, balKey)
		writes = append(writes, balKey)
	}
	ord.Status = p2pCancelled
	rawOrd, err := p2pMarshal(ord)
	if err != nil {
		return nil, err
	}
	diff[p2pOrdKey(id)] = rawOrd
	return &p2pPlan{
		diff:   diff,
		reads:  reads,
		writes: writes,
		output: fmt.Sprintf("ok cancelled order %s (%s %s back)", id, amount.String(), ord.Token),
	}, nil
}

// p2pBuildDispute freezes a PAID order until arbitration resolves it.
func p2pBuildDispute(fields []string, signer string, view *state.Working, slot uint64) (*p2pPlan, error) {
	if len(fields) != 3 {
		return nil, fmt.Errorf("p2p: dispute requires <ordID> <reason>")
	}
	id, reason := fields[1], fields[2]
	if len(reason) > p2pMaxIDLen {
		return nil, fmt.Errorf("p2p: reason too long")
	}
	ord, ok := p2pLoadOrder(view, id)
	if !ok {
		return nil, fmt.Errorf("p2p: order %s not found", id)
	}
	if ord.Status != p2pPaid {
		return nil, fmt.Errorf("p2p: order %s is %s", id, ord.Status)
	}
	ad, ok := p2pLoadAd(view, ord.AdID)
	if !ok {
		return nil, fmt.Errorf("p2p: order %s references missing ad %s", id, ord.AdID)
	}
	if signer != ord.Buyer && signer != ad.Seller {
		return nil, fmt.Errorf("p2p: only an order party may dispute")
	}
	ord.Status = p2pDisputed
	ord.Dispute = reason
	raw, err := p2pMarshal(ord)
	if err != nil {
		return nil, err
	}
	return &p2pPlan{
		diff:   map[string][]byte{p2pOrdKey(id): raw},
		reads:  []string{p2pOrdKey(id), p2pAdKey(ord.AdID)},
		writes: []string{p2pOrdKey(id)},
		output: fmt.Sprintf("ok order %s disputed: %s", id, reason),
	}, nil
}

// p2pBuildResolve is the operator's arbitration: release pays the buyer,
// refund returns the escrow to the seller.
func p2pBuildResolve(fields []string, signer string, view *state.Working, slot uint64) (*p2pPlan, error) {
	if len(fields) != 3 && len(fields) != 4 {
		return nil, fmt.Errorf("p2p: resolve requires <ordID> <release|refund> [reason]")
	}
	id, verdict := fields[1], strings.ToLower(fields[2])
	if verdict != "release" && verdict != "refund" {
		return nil, fmt.Errorf("p2p: verdict must be release or refund")
	}
	reason := p2pReasonNone
	if len(fields) == 4 {
		reason = fields[3]
		if len(reason) > p2pMaxIDLen {
			return nil, fmt.Errorf("p2p: reason too long")
		}
	}
	op, ok := view.Lookup("operator")
	if !ok || len(op) == 0 {
		return nil, fmt.Errorf("p2p: no operator is configured")
	}
	if string(op) != signer {
		return nil, fmt.Errorf("p2p: only the operator may resolve a dispute")
	}
	ord, ok := p2pLoadOrder(view, id)
	if !ok {
		return nil, fmt.Errorf("p2p: order %s not found", id)
	}
	if ord.Status != p2pDisputed {
		return nil, fmt.Errorf("p2p: order %s is %s", id, ord.Status)
	}
	ad, ok := p2pLoadAd(view, ord.AdID)
	if !ok {
		return nil, fmt.Errorf("p2p: order %s references missing ad %s", id, ord.AdID)
	}
	amount := p2pNum2(ord.Amount)
	heldKey := p2pHeldKey(ord.Token)
	held := p2pNum(view, heldKey)
	if held.Cmp(amount) < 0 {
		return nil, fmt.Errorf("p2p: escrow holds %s %s, order needs %s", held.String(), ord.Token, amount.String())
	}
	diff := map[string][]byte{heldKey: p2pAmt(new(big.Int).Sub(held, amount))}
	reads := []string{p2pOrdKey(id), p2pAdKey(ord.AdID), "operator", heldKey}
	writes := []string{p2pOrdKey(id), heldKey}
	var payouts []p2pPayout
	if verdict == "release" {
		ord.Status = p2pReleased
		payouts = []p2pPayout{{token: ord.Token, to: ord.Buyer, amt: amount}}
	} else {
		ord.Status = p2pRefunded
		balKey := p2pBalKey(ord.Token, ad.Seller)
		diff[balKey] = p2pAmt(new(big.Int).Add(p2pNum(view, balKey), amount))
		reads = append(reads, balKey)
		writes = append(writes, balKey)
	}
	ord.Dispute = ""
	raw, err := p2pMarshal(ord)
	if err != nil {
		return nil, err
	}
	diff[p2pOrdKey(id)] = raw
	out := fmt.Sprintf("ok resolved order %s: %s", id, verdict)
	if reason != p2pReasonNone {
		out += " (" + reason + ")"
	}
	return &p2pPlan{diff: diff, reads: reads, writes: writes, output: out, payouts: payouts}, nil
}

// p2pBuildWithdraw pays an address's free escrow claim back to its wallet.
// Shape: withdraw <token> <amount>
func p2pBuildWithdraw(fields []string, signer string, view *state.Working) (*p2pPlan, error) {
	if len(fields) != 3 {
		return nil, fmt.Errorf("p2p: withdraw requires <token> <amount>")
	}
	token, ok := p2pTokenID(fields[1])
	if !ok {
		return nil, fmt.Errorf("p2p: invalid token process %q", fields[1])
	}
	amount, ok := parseTokenAmount(fields[2])
	if !ok {
		return nil, fmt.Errorf("p2p: invalid amount %q", fields[2])
	}
	balKey := p2pBalKey(token, signer)
	bal := p2pNum(view, balKey)
	if bal.Cmp(amount) < 0 {
		return nil, fmt.Errorf("p2p: insufficient escrow balance (have %s, need %s)", bal.String(), amount.String())
	}
	heldKey := p2pHeldKey(token)
	held := p2pNum(view, heldKey)
	if held.Cmp(amount) < 0 {
		return nil, fmt.Errorf("p2p: escrow holds %s %s, withdrawal needs %s", held.String(), token, amount.String())
	}
	return &p2pPlan{
		diff: map[string][]byte{
			balKey:  p2pAmt(new(big.Int).Sub(bal, amount)),
			heldKey: p2pAmt(new(big.Int).Sub(held, amount)),
		},
		reads:  []string{balKey, heldKey},
		writes: []string{balKey, heldKey},
		output: fmt.Sprintf("ok withdrew %s %s", amount.String(), token),
		payouts: []p2pPayout{{
			token: token,
			to:    signer,
			amt:   amount,
		}},
	}, nil
}

// ── VM interface ───────────────────────────────────────────────────────────

// Exec applies one message. The slot comes from ctx: every deadline here is
// measured in p2p slots (SlotFromContext).
func (p *P2P) Exec(ctx context.Context, msg types.Message, view *state.Working) ([]byte, map[string][]byte, []string, []string, error) {
	slot, _ := SlotFromContext(ctx)
	plan, err := p2pBuild(msg, view, slot)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return []byte(plan.output), plan.diff, plan.reads, plan.writes, nil
}

// EmitMessages pays out. It re-plans from the SAME pre-execution snapshot Exec
// ran against, so the amount recorded and the amount transferred cannot drift.
func (p *P2P) EmitMessages(ctx context.Context, msg types.Message, view *state.Working) ([]types.OutgoingMessage, error) {
	slot, _ := SlotFromContext(ctx)
	plan, err := p2pBuild(msg, view, slot)
	if err != nil {
		return nil, err // Exec rejected it; execLog drops the emission with the failed log
	}
	var out []types.OutgoingMessage
	for _, pay := range plan.payouts {
		if pay.amt == nil || pay.amt.Sign() <= 0 {
			continue
		}
		out = append(out, types.OutgoingMessage{
			Target: pay.token,
			Action: "transfer",
			Data:   []byte(fmt.Sprintf("%s %s", pay.to, pay.amt.String())),
			Sync:   false,
		})
	}
	return out, nil
}

// ValidateMessage rejects a malformed message before a slot is granted, so
// garbage never burns a slot. State-dependent rules stay in Exec.
func (p *P2P) ValidateMessage(msg types.Message) error {
	fields := strings.Fields(string(msg.Data))
	if len(fields) == 0 {
		return fmt.Errorf("p2p: empty message")
	}
	action := fields[0]
	if action == "Credit-Notice" {
		if msg.FromProcess == "" {
			return fmt.Errorf("p2p: credit notice must come from a token process")
		}
		if msg.ParentTxID == (hash.H256{}) {
			return fmt.Errorf("p2p: credit notice missing parent log")
		}
		if len(fields) != 2 {
			return fmt.Errorf("p2p: Credit-Notice requires <quantity>")
		}
		if _, ok := parseTokenAmount(fields[1]); !ok {
			return fmt.Errorf("p2p: invalid quantity %q", fields[1])
		}
		if _, ok := p2pAddr(msg.Tags["Sender"]); !ok {
			return fmt.Errorf("p2p: credit notice Sender is not a 64-hex address")
		}
		return nil
	}
	if msg.FromProcess != "" {
		return fmt.Errorf("p2p: %q is not a p2p action", action)
	}
	switch action {
	case "setfeepolicy", "topup", "delete":
		return nil
	case "setowner":
		if len(fields) != 2 || fields[1] == "" {
			return fmt.Errorf("p2p: setowner requires <new-owner|nil>")
		}
		return nil
	case "setoperator":
		if len(fields) != 2 {
			return fmt.Errorf("p2p: setoperator requires <address>")
		}
		if _, ok := p2pAddr(fields[1]); !ok {
			return fmt.Errorf("p2p: operator must be a 64-hex address")
		}
		return nil
	case "ad":
		if len(fields) != 7 && len(fields) != 8 {
			return fmt.Errorf("p2p: ad requires <token> <amount> <priceKES> <minKES> <maxKES> <methods> [ttlSlots]")
		}
		if _, ok := p2pTokenID(fields[1]); !ok {
			return fmt.Errorf("p2p: invalid token process %q", fields[1])
		}
		if _, ok := parseTokenAmount(fields[2]); !ok {
			return fmt.Errorf("p2p: invalid amount %q", fields[2])
		}
		if v, err := strconv.ParseUint(fields[3], 10, 64); err != nil || v == 0 {
			return fmt.Errorf("p2p: priceKES must be positive")
		}
		minKES, err := strconv.ParseUint(fields[4], 10, 64)
		if err != nil || minKES == 0 {
			return fmt.Errorf("p2p: minKES must be positive")
		}
		maxKES, err := strconv.ParseUint(fields[5], 10, 64)
		if err != nil || maxKES < minKES {
			return fmt.Errorf("p2p: maxKES must be >= minKES")
		}
		if _, err := p2pParseMethods(fields[6]); err != nil {
			return err
		}
		if len(fields) == 8 {
			if v, err := strconv.ParseUint(fields[7], 10, 64); err != nil || v == 0 || v > P2PMaxAdTTLSlots {
				return fmt.Errorf("p2p: ttlSlots must be 1..%d", P2PMaxAdTTLSlots)
			}
		}
		return nil
	case "adcancel", "release":
		if len(fields) != 2 {
			return fmt.Errorf("p2p: %s requires <ordID|adID>", action)
		}
		return nil
	case "reserve":
		if len(fields) != 5 {
			return fmt.Errorf("p2p: reserve requires <adID> <amount> <kes> <method>")
		}
		if _, ok := parseTokenAmount(fields[2]); !ok {
			return fmt.Errorf("p2p: invalid amount %q", fields[2])
		}
		if v, err := strconv.ParseUint(fields[3], 10, 64); err != nil || v == 0 {
			return fmt.Errorf("p2p: invalid kes %q", fields[3])
		}
		switch strings.ToLower(fields[4]) {
		case "mpesa", "bank":
		default:
			return fmt.Errorf("p2p: unknown payment method %q (want mpesa/bank)", fields[4])
		}
		return nil
	case "paid", "dispute":
		if len(fields) != 3 {
			return fmt.Errorf("p2p: %s requires <ordID> <reference|reason>", action)
		}
		return nil
	case "cancel", "expire":
		if len(fields) != 2 {
			return fmt.Errorf("p2p: %s requires <ordID>", action)
		}
		return nil
	case "resolve":
		if len(fields) != 3 && len(fields) != 4 {
			return fmt.Errorf("p2p: resolve requires <ordID> <release|refund> [reason]")
		}
		switch strings.ToLower(fields[2]) {
		case "release", "refund":
		default:
			return fmt.Errorf("p2p: verdict must be release or refund")
		}
		return nil
	case "withdraw":
		if len(fields) != 3 {
			return fmt.Errorf("p2p: withdraw requires <token> <amount>")
		}
		if _, ok := p2pTokenID(fields[1]); !ok {
			return fmt.Errorf("p2p: invalid token process %q", fields[1])
		}
		if _, ok := parseTokenAmount(fields[2]); !ok {
			return fmt.Errorf("p2p: invalid amount %q", fields[2])
		}
		return nil
	}
	return fmt.Errorf("p2p: unknown action %q", action)
}

// Declare predicts the write footprint from the message alone. It returns the
// exact footprint for messages whose keys are all named by the message:
// credit notices, ad creation and reservation. Actions that address an order
// (paid, release, cancel, dispute, resolve, withdraw) cannot know their token
// or seller keys without state, so they declare nothing — the per-process
// slot order still serialises them, and commit simply skips the declared-key
// equality check for them.
func (p *P2P) Declare(msg types.Message) []string {
	fields := strings.Fields(string(msg.Data))
	if len(fields) == 0 {
		return nil
	}
	switch fields[0] {
	case "Credit-Notice":
		if msg.FromProcess == "" || msg.ParentTxID == (hash.H256{}) || len(fields) != 2 {
			return nil
		}
		token, ok := p2pTokenID(msg.FromProcess)
		if !ok {
			return nil
		}
		sender, ok := p2pAddr(msg.Tags["Sender"])
		if !ok {
			return nil
		}
		noticeKey := fmt.Sprintf("notice:%s:%s:%d", token, hex.EncodeToString(msg.ParentTxID[:]), msg.EmitIndex)
		return []string{noticeKey, p2pHeldKey(token), p2pBalKey(token, sender)}
	case "ad":
		if msg.FromProcess != "" || (len(fields) != 7 && len(fields) != 8) {
			return nil
		}
		token, ok := p2pTokenID(fields[1])
		if !ok {
			return nil
		}
		if _, ok := parseTokenAmount(fields[2]); !ok {
			return nil
		}
		return []string{p2pAdKey(p2pActionID(msg)), p2pBalKey(token, p2pSigner(msg)), p2pIdxKey(token)}
	case "reserve":
		if msg.FromProcess != "" || len(fields) != 5 {
			return nil
		}
		return []string{p2pAdKey(fields[1]), p2pOrdKey(p2pActionID(msg))}
	}
	return nil
}

// Read serves the unsigned read path: an ad, an order, a quote, or an
// address's escrow balance. Reads never mutate (I-DR-1).
func (p *P2P) Read(_ context.Context, fn string, args []string, view *state.Working) ([]byte, []string, error) {
	switch fn {
	case "ad":
		if len(args) != 1 {
			return nil, nil, fmt.Errorf("p2p: ad requires <adID>")
		}
		key := p2pAdKey(args[0])
		v, ok := view.Lookup(key)
		if !ok || len(v) == 0 {
			return nil, nil, fmt.Errorf("p2p: ad %s not found", args[0])
		}
		return v, []string{key}, nil
	case "order":
		if len(args) != 1 {
			return nil, nil, fmt.Errorf("p2p: order requires <ordID>")
		}
		key := p2pOrdKey(args[0])
		v, ok := view.Lookup(key)
		if !ok || len(v) == 0 {
			return nil, nil, fmt.Errorf("p2p: order %s not found", args[0])
		}
		return v, []string{key}, nil
	case "ads":
		if len(args) != 1 {
			return nil, nil, fmt.Errorf("p2p: ads requires <token>")
		}
		key := p2pIdxKey(args[0])
		v, ok := view.Lookup(key)
		if !ok {
			return []byte(""), []string{key}, nil
		}
		return v, []string{key}, nil
	case "quote":
		// quote <adID> <amount> → the KES an amount costs at the ad price.
		if len(args) != 2 {
			return nil, nil, fmt.Errorf("p2p: quote requires <adID> <amount>")
		}
		ad, ok := p2pLoadAd(view, args[0])
		if !ok {
			return nil, nil, fmt.Errorf("p2p: ad %s not found", args[0])
		}
		amount, ok := parseTokenAmount(args[1])
		if !ok {
			return nil, nil, fmt.Errorf("p2p: invalid amount %q", args[1])
		}
		kes, err := p2pQuoteKES(amount, ad.PriceKES)
		if err != nil {
			return nil, nil, err
		}
		return []byte(kes.String()), []string{p2pAdKey(args[0])}, nil
	case "balance":
		if len(args) != 2 {
			return nil, nil, fmt.Errorf("p2p: balance requires <token> <address>")
		}
		addr, ok := p2pAddr(args[1])
		if !ok {
			return nil, nil, fmt.Errorf("p2p: address must be 64 hex characters")
		}
		key := p2pBalKey(args[0], addr)
		return p2pNum(view, key).Bytes(), []string{key}, nil
	case "held":
		if len(args) != 1 {
			return nil, nil, fmt.Errorf("p2p: held requires <token>")
		}
		key := p2pHeldKey(args[0])
		return p2pNum(view, key).Bytes(), []string{key}, nil
	}
	return nil, nil, fmt.Errorf("p2p: unknown read %q", fn)
}

// Compile-time interface checks.
var (
	_ VM             = (*P2P)(nil)
	_ Declarer       = (*P2P)(nil)
	_ Validator      = (*P2P)(nil)
	_ Reader         = (*P2P)(nil)
	_ MessageEmitter = (*P2P)(nil)
)
