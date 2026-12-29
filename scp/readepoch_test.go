package scp

import (
	"testing"

	"github.com/harambeeprotocolke/core/types"
)

func TestComputeReadSharesBasic(t *testing.T) {
	mothers := []string{"m1", "m2"}
	bond := map[string]uint64{"m1": 10, "m2": 10}
	shares := ComputeReadShares(mothers, "m1", func(m string) uint64 { return bond[m] },
		func(string) bool { return false }, func(string) bool { return true }, 100)
	if shares["m1"]+shares["m2"] != 100 {
		t.Fatalf("sum = %d, want 100", shares["m1"]+shares["m2"])
	}
	if shares["m1"] < shares["m2"] {
		// remainder goes to primary m1
	}
}

func TestComputeReadSharesPausedZero(t *testing.T) {
	mothers := []string{"m1", "m2"}
	bond := map[string]uint64{"m1": 10, "m2": 10}
	shares := ComputeReadShares(mothers, "m1", func(m string) uint64 { return bond[m] },
		func(m string) bool { return m == "m2" }, func(string) bool { return true }, 100)
	if shares["m2"] != 0 {
		t.Fatalf("paused mother share = %d, want 0", shares["m2"])
	}
	if shares["m1"] != 100 {
		t.Fatalf("primary share = %d, want 100", shares["m1"])
	}
}

func TestComputeReadSharesZeroBond(t *testing.T) {
	mothers := []string{"m1", "m2"}
	shares := ComputeReadShares(mothers, "m1", func(string) uint64 { return 0 },
		func(string) bool { return false }, func(string) bool { return true }, 100)
	if shares["m1"]+shares["m2"] != 100 {
		t.Fatalf("sum = %d, want 100", shares["m1"]+shares["m2"])
	}
}

func TestReadRefillCapConst(t *testing.T) {
	if types.ReadRefillCapMultiple != 2 {
		t.Fatalf("refill cap multiple = %d", types.ReadRefillCapMultiple)
	}
}
