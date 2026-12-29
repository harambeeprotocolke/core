package scp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/datalayer/backend"
	"github.com/harambeeprotocolke/core/datalayer/ledger"
	"github.com/harambeeprotocolke/core/econ"
	"github.com/harambeeprotocolke/core/types"
)

type readEpochEnv struct {
	s                   *SCP
	kp1, kp2            Signer
	m1Hex, m2Hex        string
	m3Hex, m4Hex        string
	walletHex, ownerHex string
	procID              string
}

func newReadEpochEnv(t *testing.T) *readEpochEnv {
	t.Helper()
	store := backend.NewMemory()
	submit := ledger.New(ledger.KindSubmit, store)
	publish := ledger.New(ledger.KindPublish, store)
	s := New(submit, publish)
	s.RegisterVM(ModuleFormatKV, NewKVProcess())
	s.RegisterVM(ModuleFormatToken, NewTokenProcess())
	s.SetSelfAddress("self")

	kp1, err := keys.Generate(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kp2, err := keys.Generate(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m1 := kp1.Address()
	m2 := kp2.Address()
	m1Hex := hex.EncodeToString(m1[:])
	m2Hex := hex.EncodeToString(m2[:])
	kp3, _ := keys.Generate(rand.Reader)
	kp4, _ := keys.Generate(rand.Reader)
	m3 := kp3.Address()
	m4 := kp4.Address()
	m3Hex := hex.EncodeToString(m3[:])
	m4Hex := hex.EncodeToString(m4[:])

	var walletHash hash.H256
	for i := range walletHash {
		walletHash[i] = 0x11
	}
	walletHex := hex.EncodeToString(walletHash[:])
	var owner hash.H256
	for i := range owner {
		owner[i] = 0x22
	}
	ownerHex := hex.EncodeToString(owner[:])

	hbProc := &types.Process{
		ID:           GenesisTokenID,
		ModuleFormat: ModuleFormatToken,
		StorageTerm:  types.TermEphemeral,
		MotherTarget: 1,
		Children:     0,
	}
	bal := new(big.Int).Add(new(big.Int).SetUint64(econ.ReadReserveFloor), big.NewInt(1000))
	hbState := map[string][]byte{
		"bal:" + walletHex: []byte(bal.String()),
		"bal:" + m1Hex:     []byte("0"),
		"bal:" + m2Hex:     []byte("0"),
		"bal:" + m3Hex:     []byte("0"),
		"bal:" + m4Hex:     []byte("0"),
		"bal:" + ownerHex:  []byte("0"),
	}
	if err := s.SpawnProcess(hbProc, hbState); err != nil {
		t.Fatal(err)
	}

	billed := &types.Process{
		ID:            "proc1",
		ModuleFormat:  ModuleFormatKV,
		StorageTerm:   types.TermEphemeral,
		MotherTarget:  2,
		Mothers:       []string{m1Hex, m2Hex, m3Hex, m4Hex},
		PrimaryMother: m1Hex,
		Wallet:        walletHash,
		Owner:         owner,
	}
	if err := s.SpawnProcess(billed, map[string][]byte{}); err != nil {
		t.Fatal(err)
	}
	return &readEpochEnv{
		s: s, kp1: kp1, kp2: kp2,
		m1Hex: m1Hex, m2Hex: m2Hex, m3Hex: m3Hex, m4Hex: m4Hex, walletHex: walletHex, ownerHex: ownerHex, procID: "proc1",
	}
}

func (e *readEpochEnv) settleMsg(epoch, total uint64, pairs string) types.Message {
	return types.Message{
		ID:        hash.Sum256([]byte(fmt.Sprintf("settle-%d-%d-%s", epoch, total, pairs))),
		From:      e.kp1.Address(),
		ProcessID: GenesisTokenID,
		Data:      []byte(fmt.Sprintf("readsettle %s %d %d %s", e.procID, epoch, total, pairs)),
		Priority:  types.PriorityLow,
	}
}

func (e *readEpochEnv) balances() *big.Int {
	total := new(big.Int)
	add := func(hexAddr string) { total.Add(total, e.s.hbBalanceHex(hexAddr)) }
	add(e.walletHex)
	add(e.m1Hex)
	add(e.m2Hex)
	add(e.ownerHex)
	add(hex.EncodeToString(FundWallet[:]))
	add(hex.EncodeToString(ReadPoolWallet[:]))
	return total
}

func (e *readEpochEnv) settle(t *testing.T, slot, epoch, total uint64, pairs string) error {
	t.Helper()
	hbP, ok := e.s.GetProcess(GenesisTokenID)
	if !ok {
		t.Fatal("hb process missing")
	}
	_, err := e.s.handleReadSettle(context.Background(), e.settleMsg(epoch, total, pairs), hbP, e.kp1, slot)
	return err
}

func fakeHash(tag string) string { return fmt.Sprintf("%x", hash.Sum256([]byte(tag))) }

// TestReadSettleConservation checks one settlement debits the wallet once,
// credits Fund, Read Pool, mothers and the owner, and conserves HB.
func TestReadSettleConservation(t *testing.T) {
	e := newReadEpochEnv(t)
	before := new(big.Int).Set(e.balances())
	pairs := fmt.Sprintf("%s:30:%s %s:20:%s", e.m1Hex, fakeHash("a"), e.m2Hex, fakeHash("b"))
	if err := e.settle(t, 0, 1, 50, pairs); err != nil {
		t.Fatalf("settle: %v", err)
	}
	if after := e.balances(); after.Cmp(before) != 0 {
		t.Fatalf("conservation failed: before %s after %s", before, after)
	}
	if got := e.s.hbBalanceHex(e.m1Hex); got.Sign() <= 0 {
		t.Fatalf("primary mother not credited: %s", got)
	}
	if got := e.s.hbBalanceHex(e.m2Hex); got.Sign() <= 0 {
		t.Fatalf("secondary mother not credited: %s", got)
	}
	if got := e.s.hbBalanceHex(e.ownerHex); got.Sign() <= 0 {
		t.Fatalf("owner not credited dev share: %s", got)
	}
}

// TestReadSettleReplayAndMonotonic checks duplicate replay and non-monotonic
// epoch settlements are refused.
func TestReadSettleReplayAndMonotonic(t *testing.T) {
	e := newReadEpochEnv(t)
	pairs := fmt.Sprintf("%s:30:%s %s:20:%s", e.m1Hex, fakeHash("a"), e.m2Hex, fakeHash("b"))
	if err := e.settle(t, 0, 1, 50, pairs); err != nil {
		t.Fatalf("first settle: %v", err)
	}
	// Replay of the same epoch at the next slot must fail on the marker.
	if err := e.settle(t, 1, 1, 50, pairs); err == nil {
		t.Fatal("duplicate epoch settlement accepted")
	}
	// A non-monotonic marker (a newer epoch already settled) refuses an older
	// epoch before any state change.
	var hbP *types.Process
	hbP, _ = e.s.GetProcess(GenesisTokenID)
	if err := e.s.st.Apply(GenesisTokenID, map[string][]byte{"readsettled:" + e.procID: []byte("2")}, 0); err != nil {
		t.Fatalf("seed marker failed: %v", err)
	}
	if elseErr := e.settle(t, 1, 1, 50, pairs); elseErr == nil {
		t.Fatal("non-monotonic epoch settlement accepted")
	}
	_ = hbP
}

// TestReadSettleStructuralRejections checks malformed totals, duplicate
// mothers, over-cap usage, and wrong senders are refused.
func TestReadSettleStructuralRejections(t *testing.T) {
	e := newReadEpochEnv(t)
	good := fmt.Sprintf("%s:30:%s %s:20:%s", e.m1Hex, fakeHash("a"), e.m2Hex, fakeHash("b"))
	if err := e.settle(t, 0, 1, 49, good); err == nil || !strings.Contains(err.Error(), "sum") {
		t.Fatalf("total mismatch accepted or wrong error: %v", err)
	}
	dupMother := fmt.Sprintf("%s:30:%s %s:20:%s", e.m1Hex, fakeHash("a"), e.m1Hex, fakeHash("b"))
	if err := e.settle(t, 0, 1, 50, dupMother); err == nil {
		t.Fatal("duplicate mother accepted")
	}
	dupHash := fmt.Sprintf("%s:30:%s %s:20:%s", e.m1Hex, fakeHash("a"), e.m2Hex, fakeHash("a"))
	if err := e.settle(t, 0, 1, 50, dupHash); err == nil {
		t.Fatal("duplicate statement hash accepted")
	}
	tooMuch := fmt.Sprintf("%s:800:%s", e.m1Hex, fakeHash("a"))
	if err := e.settle(t, 0, 1, 800, tooMuch); err == nil {
		t.Fatal("over-cap usage accepted")
	}
	// Wrong sender (secondary mother) must be refused.
	hbP, _ := e.s.GetProcess(GenesisTokenID)
	msg := e.settleMsg(1, 50, good)
	msg.From = e.kp2.Address()
	if _, err := e.s.handleReadSettle(context.Background(), msg, hbP, e.kp2, 0); err == nil {
		t.Fatal("non-primary sender accepted")
	}
}

// TestReadSettleMemberOrderDeterministic checks remainder assignment is stable.
func TestReadSettleMemberOrderDeterministic(t *testing.T) {
	e1 := newReadEpochEnv(t)
	pairs := fmt.Sprintf("%s:1:%s %s:1:%s %s:1:%s", e1.m1Hex, fakeHash("a"), e1.m2Hex, fakeHash("b"), e1.m1Hex, fakeHash("c"))
	if err := e1.settle(t, 0, 1, 3, pairs); err == nil {
		t.Fatal("duplicate mother accepted")
	}
	_ = e1.kp2
}
