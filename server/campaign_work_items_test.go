package server

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"forge/db"
	"forge/server/evidence"
)

func campaignWorkFixture(t *testing.T) (*Manager, string) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	prefix := fmt.Sprintf("w3-work-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM campaign_work_items WHERE target LIKE $1`, prefix+"%")
		_ = m.Close()
	})
	return m, prefix
}

func insertCampaignWork(t *testing.T, m *Manager, target, organization string, tier, priority int, status string, attempts int) int64 {
	t.Helper()
	var id int64
	err := m.pg.QueryRow(`INSERT INTO campaign_work_items
(target,kind,status,organization,priority_tier,priority,attempts,payload,leased_until,lease_owner)
VALUES ($1,'work',$2,$3,$4,$5,$6,'{}',CASE WHEN $2='leased' THEN now()-interval '1 minute' END,
CASE WHEN $2='leased' THEN 'test' ELSE '' END) RETURNING id`,
		target, status, organization, tier, priority, attempts).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestCampaignWorkClaimsSkipLockedAndPriorityOrder(t *testing.T) {
	m, prefix := campaignWorkFixture(t)
	ctx := context.Background()
	insertCampaignWork(t, m, prefix+"-p2.test", "two.test", 2, 99, "pending", 0)
	insertCampaignWork(t, m, prefix+"-p0.test", "zero.test", 0, 1, "pending", 0)
	insertCampaignWork(t, m, prefix+"-p1.test", "one.test", 1, 500, "pending", 0)

	first, err := m.claimCampaignWork(ctx, "ordered", time.Minute, 0)
	if err != nil || first == nil {
		t.Fatalf("first claim = %#v, %v", first, err)
	}
	if first.PriorityTier != 0 {
		t.Fatalf("first tier=%d, want P0", first.PriorityTier)
	}

	var wg sync.WaitGroup
	claimed := make(chan *campaignWorkItem, 2)
	errCh := make(chan error, 2)
	for _, owner := range []string{"parallel-a", "parallel-b"} {
		wg.Add(1)
		go func(owner string) {
			defer wg.Done()
			item, err := m.claimCampaignWork(ctx, owner, time.Minute, 0)
			if err != nil {
				errCh <- err
				return
			}
			claimed <- item
		}(owner)
	}
	wg.Wait()
	close(claimed)
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	seen := map[int64]bool{first.ID: true}
	for item := range claimed {
		if item == nil {
			t.Fatal("parallel claimer found no work")
		}
		if seen[item.ID] {
			t.Fatalf("duplicate concurrent claim for item %d", item.ID)
		}
		seen[item.ID] = true
	}
	if len(seen) != 3 {
		t.Fatalf("claimed %d items, want 3", len(seen))
	}
}

func TestCampaignWorkClaimFairnessCap(t *testing.T) {
	m, prefix := campaignWorkFixture(t)
	insertCampaignWork(t, m, prefix+"-a1.test", "one-org", 0, 100, "pending", 0)
	insertCampaignWork(t, m, prefix+"-a2.test", "one-org", 0, 90, "pending", 0)
	insertCampaignWork(t, m, prefix+"-b.test", "other-org", 1, 1, "pending", 0)
	first, err := m.claimCampaignWork(context.Background(), "first", time.Minute, 1)
	if err != nil || first == nil {
		t.Fatalf("first claim = %#v, %v", first, err)
	}
	second, err := m.claimCampaignWork(context.Background(), "second", time.Minute, 1)
	if err != nil || second == nil {
		t.Fatalf("second claim = %#v, %v", second, err)
	}
	if first.Organization == second.Organization {
		t.Fatalf("fairness cap let %q starve other org", first.Organization)
	}
}

func TestCampaignRankerTiersFreshnessYieldAndCutSignals(t *testing.T) {
	now := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		facts campaignReconFacts
		want  int
	}{
		{"p0", campaignReconFacts{LiveWeb: true, CVEMatch: true}, 0},
		{"p1", campaignReconFacts{LiveWeb: true, APISurface: 3}, 1},
		{"p2", campaignReconFacts{Resolves: true}, 2},
		{"p3", campaignReconFacts{}, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := rankCampaignWork(tc.facts, now).Tier; got != tc.want {
				t.Fatalf("tier=%d, want P%d", got, tc.want)
			}
		})
	}
	plain := rankCampaignWork(campaignReconFacts{Resolves: true}, now)
	cut := rankCampaignWork(campaignReconFacts{Resolves: true, Brand: "Acme", BugBounty: true, OwnInfra: true, Sector: "finance"}, now)
	if cut != plain {
		t.Fatalf("cut signals changed rank: %#v -> %#v", plain, cut)
	}
	fresh := rankCampaignWork(campaignReconFacts{LiveWeb: true, RegistrationKnown: true, RegistrationAge: time.Hour, CertificateFirstSeen: now.Add(-time.Hour)}, now)
	if fresh.Tier != 1 || fresh.Score <= rankCampaignWork(campaignReconFacts{LiveWeb: true}, now).Score {
		t.Fatalf("fresh target was not promoted: %#v", fresh)
	}
	high := campaignFindingsPerKToken(evidence.ExecutionManifest{Target: "high", TokenCost: 1000, FindingCount: 10})
	low := campaignFindingsPerKToken(evidence.ExecutionManifest{Target: "low", TokenCost: 100000, FindingCount: 1})
	if rankCampaignWork(campaignReconFacts{Resolves: true, FindingsPerKToken: high}, now).Score <= rankCampaignWork(campaignReconFacts{Resolves: true, FindingsPerKToken: low}, now).Score {
		t.Fatal("high-yield cheap target did not outrank low-yield expensive target")
	}
}

func TestManifestRecordedFromToolRunUpdatesCampaignYield(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)

	// 1. Tool execution via ExecuteTool produces a manifest with real provenance.
	res, err := evidence.ExecuteTool(ctx, "echo", "1.0", "-n", "manifest-yield-test")
	if err != nil {
		t.Fatalf("ExecuteTool: %v", err)
	}

	// 2. Populate real target, real token cost, and real finding count.
	target := "target.yield.test"
	var realTokenCost int64 = 2500
	realFindingCount := 5

	m := res.Manifest
	m.Target = target
	m.TokenCost = realTokenCost
	m.FindingCount = realFindingCount

	if m.CampaignTarget() != target {
		t.Errorf("manifest target = %q, want %q", m.CampaignTarget(), target)
	}
	if m.CampaignTokens() != realTokenCost {
		t.Errorf("manifest tokens = %d, want %d", m.CampaignTokens(), realTokenCost)
	}
	if m.CampaignFindings() != realFindingCount {
		t.Errorf("manifest findings = %d, want %d", m.CampaignFindings(), realFindingCount)
	}

	// 3. Verify ranker calculates findings per kToken and scores it.
	yield := campaignFindingsPerKToken(m)
	expectedYield := float64(realFindingCount) * 1000 / float64(realTokenCost) // 2.0
	if yield != expectedYield {
		t.Errorf("yield = %v, want %v", yield, expectedYield)
	}

	baseRank := rankCampaignWork(campaignReconFacts{Resolves: true}, now)
	yieldRank := rankCampaignWork(campaignReconFacts{Resolves: true, FindingsPerKToken: yield}, now)
	if yieldRank.Score <= baseRank.Score {
		t.Fatalf("yield rank score (%d) did not exceed base rank score (%d)", yieldRank.Score, baseRank.Score)
	}

	// 4. If postgres is available, verify RecordExecutionManifest updates the campaign work queue row.
	t.Run("Postgres", func(t *testing.T) {
		mgr, prefix := campaignWorkFixture(t)
		targetWithPrefix := prefix + "-" + target
		m.Target = targetWithPrefix
		id := insertCampaignWork(t, mgr, targetWithPrefix, "yield-org", 2, 0, "pending", 0)

		if err := mgr.RecordExecutionManifest(ctx, &m); err != nil {
			t.Fatalf("RecordExecutionManifest: %v", err)
		}

		var updatedScore int
		if err := mgr.pg.QueryRow(`SELECT priority FROM campaign_work_items WHERE id=$1`, id).Scan(&updatedScore); err != nil {
			t.Fatalf("query updated priority: %v", err)
		}
		if updatedScore <= 0 {
			t.Fatalf("expected updated campaign work priority > 0, got %d", updatedScore)
		}
	})
}

func TestCampaignFreshnessAndDynamicRerank(t *testing.T) {
	now := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	facts := campaignFreshnessFacts(now.Add(-24*time.Hour), []campaignCTCertificate{
		{ID: "cert", EntryTimestamp: "2026-11-17 01:00:00.000000+00"},
		{ID: "cert", EntryTimestamp: "2026-11-17 02:00:00.000000+00"},
	}, now)
	if facts.RegistrationAge != 24*time.Hour || facts.CertificateFirstSeen.IsZero() {
		t.Fatalf("freshness facts = %#v", facts)
	}
	m, prefix := campaignWorkFixture(t)
	target := prefix + "-rerank.test"
	id := insertCampaignWork(t, m, target, "rerank", 0, 300, "pending", 0)
	if err := m.campaignRecordRecon(context.Background(), target, campaignReconFacts{}); err != nil {
		t.Fatal(err)
	}
	var tier int
	if err := m.pg.QueryRow(`SELECT priority_tier FROM campaign_work_items WHERE id=$1`, id).Scan(&tier); err != nil {
		t.Fatal(err)
	}
	if tier != 0 {
		t.Fatalf("first empty recon demoted to P%d", tier)
	}
	if err := m.campaignRecordRecon(context.Background(), target, campaignReconFacts{}); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.QueryRow(`SELECT priority_tier FROM campaign_work_items WHERE id=$1`, id).Scan(&tier); err != nil {
		t.Fatal(err)
	}
	if tier != 2 {
		t.Fatalf("two empty recons tier=%d, want P2", tier)
	}
	if err := m.campaignRecordRecon(context.Background(), target, campaignReconFacts{OpenPorts: 2}); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.QueryRow(`SELECT priority_tier FROM campaign_work_items WHERE id=$1`, id).Scan(&tier); err != nil {
		t.Fatal(err)
	}
	if tier != 1 {
		t.Fatalf("ports-found recon tier=%d, want P1", tier)
	}
}

func TestCampaignRankerRecordsEvidenceBackedP0Claims(t *testing.T) {
	m, prefix := campaignWorkFixture(t)
	target := prefix + "-p0-claim.test"
	id := insertCampaignWork(t, m, target, "ranker", 3, 0, "pending", 0)
	evidenceRef := "campaign-work:" + target
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM capability_checks WHERE evidence_ref=$1`, evidenceRef)
	})
	if err := m.rankCampaignWork(context.Background(), id, campaignReconFacts{
		LiveWeb:       true,
		CVEClaims:     []campaignP0Claim{{CheckID: "CVE-2026-0001", EvidenceRef: evidenceRef}},
		ExploitClaims: []campaignP0Claim{{CheckID: "exploit/example", EvidenceRef: evidenceRef}},
	}); err != nil {
		t.Fatal(err)
	}

	rows, err := m.pg.Query(`SELECT technique,check_id,evidence_ref FROM capability_checks WHERE evidence_ref=$1 ORDER BY id`, evidenceRef)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var technique, checkID, ref string
		if err := rows.Scan(&technique, &checkID, &ref); err != nil {
			t.Fatal(err)
		}
		got = append(got, technique+":"+checkID+":"+ref)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []string{"cve:CVE-2026-0001:" + evidenceRef, "exploit:exploit/example:" + evidenceRef}
	if !slices.Equal(got, want) {
		t.Fatalf("P0 capability checks = %v, want %v", got, want)
	}
}

func TestCampaignLeaseReaperAndNoSchedulerBlobWrite(t *testing.T) {
	m, prefix := campaignWorkFixture(t)
	pending := insertCampaignWork(t, m, prefix+"-retry.test", "retry", 2, 0, "leased", 0)
	failed := insertCampaignWork(t, m, prefix+"-failed.test", "failed", 2, 0, "leased", 2)
	n, err := m.reapExpiredCampaignWork(context.Background(), 3)
	if err != nil || n != 2 {
		t.Fatalf("reaper=%d, %v", n, err)
	}
	var status string
	var attempts int
	if err := m.pg.QueryRow(`SELECT status,attempts FROM campaign_work_items WHERE id=$1`, pending).Scan(&status, &attempts); err != nil {
		t.Fatal(err)
	}
	if status != "pending" || attempts != 1 {
		t.Fatalf("reclaimed item = %s/%d", status, attempts)
	}
	if err := m.pg.QueryRow(`SELECT status FROM campaign_work_items WHERE id=$1`, failed).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "failed" {
		t.Fatalf("max-attempt item = %s, want failed", status)
	}
	if item, err := m.claimCampaignWork(context.Background(), "retry", time.Minute, 0); err != nil || item == nil || item.ID != pending {
		t.Fatalf("reclaimed claim=%#v, %v", item, err)
	}

	_, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, campaignSchedStateKey)
	t.Setenv(campaignEnabledEnv, "1")
	if ok, reason := m.campaignAdmitTarget(prefix+"-admit.test", 1); !ok {
		t.Fatalf("admit: %s", reason)
	}
	if blob, err := m.pg.GetSchedState(campaignSchedStateKey); err != nil || blob != "" {
		t.Fatalf("scheduler blob written: %q, %v", blob, err)
	}
}

func TestCampaignLeaseReaperReleasesQueuedTaskReservation(t *testing.T) {
	m, prefix := campaignWorkFixture(t)
	target := prefix + "-queued.test"
	itemID := insertCampaignWork(t, m, target, "queued", 2, 0, "leased", 0)
	task, err := m.pg.CreateTaskWithOptions("queued campaign", target, db.TaskCreateOptions{AdmissionSource: db.TaskAdmissionFeed})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.EnqueueTask(strconv.FormatInt(task.ID, 10), "bootstrap"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET queued_at=now()-interval '31 minutes' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE campaign_work_items SET task_id=$1, leased_until=now()+interval '24 hours' WHERE id=$2`, task.ID, itemID); err != nil {
		t.Fatal(err)
	}
	n, err := m.reapExpiredCampaignWork(context.Background(), 3)
	if err != nil || n != 1 {
		t.Fatalf("reaper=%d, %v", n, err)
	}
	var status string
	if err := m.pg.QueryRow(`SELECT status FROM campaign_work_items WHERE id=$1`, itemID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "pending" {
		t.Fatalf("queued reservation status=%q, want pending", status)
	}
}

func TestCampaignLeaseHeartbeatExtendsLease(t *testing.T) {
	m, prefix := campaignWorkFixture(t)
	id := insertCampaignWork(t, m, prefix+"-heartbeat.test", "heartbeat", 2, 0, "leased", 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := m.campaignLeaseHeartbeat(ctx, id, "test", 200*time.Millisecond, 10*time.Millisecond)
	defer stop()
	time.Sleep(100 * time.Millisecond)
	var until time.Time
	var owner, status string
	if err := m.pg.QueryRow(`SELECT leased_until,lease_owner,status FROM campaign_work_items WHERE id=$1`, id).Scan(&until, &owner, &status); err != nil {
		t.Fatal(err)
	}
	if !until.After(time.Now()) {
		t.Fatalf("heartbeat did not extend lease: %s (%s/%s)", until, owner, status)
	}
}
