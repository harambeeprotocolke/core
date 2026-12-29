package scp

import (
	"context"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/state/smt"
	"github.com/harambeeprotocolke/core/types"
)

func TestStakeRewardsMove(t *testing.T) {
	addr := make([]byte, 32)
	for i := range addr {
		addr[i] = byte(i + 1)
	}
	addrHex := hex.EncodeToString(addr)
	view := state.NewWorkingAt(smt.New())
	// seed state
	view.Set("bond:"+addrHex, []byte("1000"))
	view.Set("reward:"+addrHex, []byte("500"))
	view.Set("accs:"+addrHex, []byte("0"))
	view.Set("until:"+addrHex, []byte("0"))
	view.Set("total", []byte("1000"))
	view.Set("acc", []byte("0"))
	var h hash.H256
	copy(h[:], addr)
	msg := types.Message{From: h, Data: []byte("stake-rewards")}
	plan, err := svBuild(msg, view, 10)
	if err != nil {
		t.Fatal(err)
	}
	if plan.diff["reward:"+addrHex] == nil {
		t.Fatal("no reward diff")
	}
	// reward should decrease by 500
	r := new(big.Int)
	r.SetString(string(plan.diff["reward:"+addrHex]), 10)
	if r.Int64() != 0 {
		t.Fatalf("reward after = %s, want 0", r.String())
	}
	b := new(big.Int)
	b.SetString(string(plan.diff["bond:"+addrHex]), 10)
	if b.String() != "1500" {
		t.Fatalf("bond after = %s, want 1500", b.String())
	}
	_ = context.Background()
}

// TestStakeVaultBondFloorNormal: a normal staker bond is accepted from 1,000
// HB, below that is refused, and the gateway floor (10,000 HB) is enforced
// separately at gateway registration (node package).
func TestStakeVaultBondFloorNormal(t *testing.T) {
	addr := make([]byte, 32)
	addr[0] = 9
	addrHex := hex.EncodeToString(addr)
	view := state.NewWorkingAt(smt.New())
	unit := new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)
	bal := new(big.Int).Mul(big.NewInt(2000), unit)
	view.Set("bal:"+addrHex, []byte(bal.String()))
	view.Set("until:"+addrHex, []byte("0"))
	view.Set("total", []byte("0"))
	view.Set("acc", []byte("0"))
	view.Set("accs:"+addrHex, []byte("0"))
	view.Set("reward:"+addrHex, []byte("0"))
	var h hash.H256
	copy(h[:], addr)

	below := new(big.Int).Mul(big.NewInt(999), unit)
	msg := types.Message{From: h, Data: []byte("bond " + below.String())}
	if _, err := svBuild(msg, view, 10); err == nil || !strings.Contains(err.Error(), "below minimum") {
		t.Fatalf("bond of 999 HB: err=%v, want below-minimum rejection", err)
	}
	okAmt := new(big.Int).Mul(big.NewInt(1000), unit)
	msg = types.Message{From: h, Data: []byte("bond " + okAmt.String())}
	if _, err := svBuild(msg, view, 10); err != nil {
		t.Fatalf("bond of 1000 HB rejected: %v", err)
	}
}
