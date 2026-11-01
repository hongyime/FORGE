package server

import (
	"context"
	"testing"
	"time"
)

type fakeMegaSignals struct {
	first        time.Time
	ageKnown     bool
	count        int
	surfaceKnown bool
}

func (f fakeMegaSignals) FirstSeen(context.Context, string) (time.Time, bool) {
	return f.first, f.ageKnown
}

func (f fakeMegaSignals) SubdomainCount(context.Context, string) (int, bool) {
	return f.count, f.surfaceKnown
}

func TestMegaDomainSkipOldLarge(t *testing.T) {
	signals := fakeMegaSignals{first: time.Now().Add(-2 * megadomainOldAge), ageKnown: true, count: megadomainLargeSurface * 5, surfaceKnown: true}
	decision := megaDomainDecide(context.Background(), "old-large.test", signals)
	if !decision.Skip || decision.Reason != "old_and_large" {
		t.Fatalf("decision = %+v, want old_and_large skip", decision)
	}
}

func TestMegaDomainEngageYoung(t *testing.T) {
	signals := fakeMegaSignals{first: time.Now().Add(-30 * 24 * time.Hour), ageKnown: true, count: megadomainLargeSurface * 5, surfaceKnown: true}
	if decision := megaDomainDecide(context.Background(), "young.test", signals); decision.Skip {
		t.Fatalf("young root skipped: %+v", decision)
	}
}

func TestMegaDomainEngageOldSmall(t *testing.T) {
	signals := fakeMegaSignals{first: time.Now().Add(-3 * megadomainOldAge), ageKnown: true, count: 12, surfaceKnown: true}
	if decision := megaDomainDecide(context.Background(), "old-small.test", signals); decision.Skip {
		t.Fatalf("old small root skipped: %+v", decision)
	}
}

func TestMegaDomainNeverStartListAlwaysSkips(t *testing.T) {
	t.Setenv(megadomainNeverStartEnv, "example.com, mega.test")
	for _, root := range []string{"example.com", "app.example.com", "mega.test"} {
		decision := megaDomainDecide(context.Background(), root, nil)
		if !decision.Skip || decision.Reason != "never_start_apex" {
			t.Fatalf("%s decision = %+v, want never_start_apex", root, decision)
		}
	}
	if decision := megaDomainDecide(context.Background(), "other.test", nil); decision.Skip {
		t.Fatalf("unlisted root skipped: %+v", decision)
	}
}

func TestMegaDomainUnknownSignalsFailOpen(t *testing.T) {
	for _, signals := range []megaDomainSignals{
		nil,
		fakeMegaSignals{count: megadomainLargeSurface * 10, surfaceKnown: true},
		fakeMegaSignals{first: time.Now().Add(-10 * megadomainOldAge), ageKnown: true},
	} {
		if decision := megaDomainDecide(context.Background(), "unknown.test", signals); decision.Skip {
			t.Fatalf("unknown-signal decision skipped: %+v", decision)
		}
	}
}
