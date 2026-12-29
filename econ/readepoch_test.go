package econ

import "testing"

func TestReadEpochBudgetFloor(t *testing.T) {
	if got := ReadEpochBudget(5); got != 0 {
		t.Fatalf("below floor: got %d", got)
	}
	if got := ReadEpochBudget(ReadReserveFloor + 100); got != 100 {
		t.Fatalf("above floor: got %d, want 100", got)
	}
}
