package node

import (
	"fmt"
	"math/big"
	"strings"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/mempool"
	"github.com/harambeeprotocolke/core/scp"
	"github.com/harambeeprotocolke/core/types"
)

// gatewayProcessID is the core process that owns the gateway registry.
const gatewayProcessID = "gateway"

// gatewayRegisterTarget extracts the address from a `register <address> <url>`
// payload. ok is false for every other action, so callers can tell "not a
// registration" from "a malformed registration".
func gatewayRegisterTarget(data string) (addr string, ok bool) {
	fields := strings.SplitN(data, " ", 3)
	if len(fields) < 3 || fields[0] != "register" {
		return "", false
	}
	return fields[1], true
}

// decodeGatewayAddress parses a gateway address into the 32-byte key form the
// stake vault keys bonds by. Both wire encodings are accepted — the Base58Check
// P2PKH form users see, and the 64-hex internal form — but anything else (a
// nickname, `0x…`, a typosum) names no address that can hold a bond, so it
// cannot be a gateway under the staking rule.
func decodeGatewayAddress(addr string) (hash.H256, error) {
	a, err := keys.ParseAddress(addr)
	if err != nil {
		return hash.H256{}, mempool.ErrGatewayStakeBadAddress
	}
	return a, nil
}

// checkGatewayStake is the staking gate for gateway registration: a phone read
// gateway must hold at least scp.GatewayStakeMinimum in the stake vault before
// its `register` action is admitted.
//
// # Why a vault bond and not a balance
//
// A "must hold 10,000 HB" check is satisfied by a balance that can be spent in
// the very next block, so it buys nothing against a spammer who already has
// money. The bond is locked for StakePeriodSlots, is slashable, and is the
// same primitive mothers use — the money is genuinely at stake, which is what
// the rule says.
//
// # Why here and not in the gateway module
//
// The process module can only read its OWN state (the sandbox imports
// env.hb_get over one process's snapshot), and bonds live in the stake vault.
// The node can read both, deterministically: the vault state and this message
// are chain facts, so every node computes the same verdict from the same
// committed state. The check therefore belongs at admission — the same place
// the name-price gate lives (checkNamePayment) — and never inside execution,
// where a node-local verdict would fork the chain.
//
// # What it does NOT prove on the API path
//
// /api/v1/gateway/register executes as a node-signed system action, so the
// address in the payload is a CLAIM, not a proof of possession: the phone's
// backend registers on its behalf. The stake check still binds the claim to
// real locked capital (an address that never staked cannot be registered), and
// a signed `register` submitted directly to the gateway process must also come
// FROM the address it registers (see validateMessage) so one wallet cannot
// claim another's stake.
func (n *Node) checkGatewayStake(data string) error {
	addr, ok := gatewayRegisterTarget(data)
	if !ok {
		return nil // not a registration
	}
	floor := n.gatewayStake
	if floor == nil || floor.Sign() <= 0 {
		return nil // this node requires no stake (dev mesh / Options.GatewayStake = 0)
	}
	a, err := decodeGatewayAddress(addr)
	if err != nil {
		return err
	}
	bond := n.Engine.BondOf(a)
	if bond.Cmp(floor) < 0 {
		return fmt.Errorf("%w: %s has %s bonded, need %s", mempool.ErrGatewayStakeRequired, addr, bond, floor)
	}
	return nil
}

// gatewayStakeFloor resolves the node's configured bar: the protocol floor
// unless the operator set one (a nil option keeps the default, an explicit
// zero disables the gate).
func gatewayStakeFloor(want *big.Int) *big.Int {
	if want == nil {
		return new(big.Int).Set(scp.GatewayStakeMinimum)
	}
	return new(big.Int).Set(want)
}

// checkGatewayRegistration is the admission-side variant: it adds the
// possession rule that only makes sense for a SIGNED message — the sender must
// be the address it registers, otherwise anyone could register a stranger's
// staked address as their own gateway.
func (n *Node) checkGatewayRegistration(msg types.Message) error {
	addr, ok := gatewayRegisterTarget(string(msg.Data))
	if !ok {
		return nil
	}
	a, err := decodeGatewayAddress(addr)
	if err != nil {
		return err
	}
	if a != msg.From {
		return mempool.ErrGatewayStakeWrongSender
	}
	return n.checkGatewayStake(string(msg.Data))
}
