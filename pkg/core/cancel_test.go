package core

import (
	"context"
	"errors"
	"testing"
)

func TestCancelScanIsProfileScoped(t *testing.T) {
	c := &Core{}

	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelB()

	idA := c.registerActiveScan("profile-a", cancelA)
	idB := c.registerActiveScan("profile-b", cancelB)
	defer c.unregisterActiveScan("profile-a", idA)
	defer c.unregisterActiveScan("profile-b", idB)

	if got := c.CancelScan(WithProfile(context.Background(), "profile-a")); got != 1 {
		t.Fatalf("CancelScan(profile-a) = %d, want 1", got)
	}
	if !errors.Is(ctxA.Err(), context.Canceled) {
		t.Fatalf("profile-a context should be cancelled, got %v", ctxA.Err())
	}
	if ctxB.Err() != nil {
		t.Fatalf("profile-b context must not be cancelled when profile-a stops, got %v", ctxB.Err())
	}
	if got := c.CancelScan(WithProfile(context.Background(), "profile-a")); got != 0 {
		t.Fatalf("second CancelScan(profile-a) = %d, want 0", got)
	}
}
