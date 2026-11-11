package cli

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestProcessSlotWaitsAndHonorsCancellation(t *testing.T) {
	slots := make(chan struct{}, 1)
	release, err := acquireProcessSlot(context.Background(), slots)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := acquireProcessSlot(ctx, slots); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err=%v, want deadline exceeded", err)
	}
	release()
	if release, err := acquireProcessSlot(context.Background(), slots); err != nil {
		t.Fatal(err)
	} else {
		release()
	}
}
