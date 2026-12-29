package scp

import "testing"

// TestReadSettleIntegrationConservation keeps the named integration check on
// the epoch-bearing wire form.
func TestReadSettleIntegrationConservation(t *testing.T) {
	e := newReadEpochEnv(t)
	pairs := e.m1Hex + ":40:" + fakeHash("x")
	if err := e.settle(t, 0, 1, 40, pairs); err != nil {
		t.Fatalf("handleReadSettle: %v", err)
	}
}
