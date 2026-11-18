package server

import (
	"testing"
	"time"
)

func TestCampaignRankerDryRunTierDistributionAndCutSignals(t *testing.T) {
	now := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	fixtures := []struct {
		name  string
		facts campaignReconFacts
		want  campaignRank
	}{
		{"p0-live-web-known-vulnerability", campaignReconFacts{LiveWeb: true, CVEMatch: true}, campaignRank{Tier: 0, Score: 190}},
		{"p1-live-web-large-surface", campaignReconFacts{LiveWeb: true, APISurface: 3}, campaignRank{Tier: 1, Score: 115}},
		{"p2-resolves-no-web", campaignReconFacts{Resolves: true}, campaignRank{Tier: 2, Score: 0}},
		{"p3-no-recon-facts", campaignReconFacts{}, campaignRank{Tier: 3, Score: 0}},
		{"p3-cut-signals-only", campaignReconFacts{
			Brand:     "Global Critical Bank",
			BugBounty: true,
			OwnInfra:  true,
			Sector:    "critical infrastructure",
		}, campaignRank{Tier: 3, Score: 0}},
	}

	distribution := [4]int{}
	for _, fixture := range fixtures {
		rank := rankCampaignWork(fixture.facts, now)
		if rank != fixture.want {
			t.Errorf("%s rank = %#v, want %#v", fixture.name, rank, fixture.want)
		}
		distribution[rank.Tier]++
	}
	if want := [4]int{1, 1, 1, 2}; distribution != want {
		t.Fatalf("tier distribution P0/P1/P2/P3 = %v, want %v", distribution, want)
	}
	if cutOnly := rankCampaignWork(fixtures[4].facts, now); cutOnly != rankCampaignWork(campaignReconFacts{}, now) {
		t.Fatalf("cut signals changed rank: %#v", cutOnly)
	}
}
