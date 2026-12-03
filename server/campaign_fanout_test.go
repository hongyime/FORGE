package server

import "testing"

func TestCampaignFanoutSlotsFiveTimesActiveTargets(t *testing.T) {
	t.Setenv("FORGE_AUTOPILOT_MAX_ACTIVE_TARGETS", "8")
	t.Setenv("FORGE_CAMPAIGN_P95_WORKER_MEMORY_MB", "0")
	if got := campaignFanoutSlots(); got != 40 {
		t.Fatalf("fanout slots = %d, want 5*8", got)
	}
}
