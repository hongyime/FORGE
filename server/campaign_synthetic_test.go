package server

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	pgdb "forge/db"
)

const (
	syntheticCampaignOrganizations = 50
	syntheticCampaignPerOrgCap     = 2
)

func TestCampaignSyntheticCampaigns(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()

	for _, size := range []int{100, 500, 1000} {
		t.Run(fmt.Sprintf("targets_%d", size), func(t *testing.T) {
			prefix := fmt.Sprintf("synthetic-campaign-%d-%d", size, time.Now().UnixNano())
			t.Cleanup(func() {
				_, _ = m.pg.Exec(`DELETE FROM campaign_work_items WHERE target LIKE $1`, prefix+"%")
			})
			report := runSyntheticCampaign(t, m, prefix, size)
			t.Logf("synthetic campaign targets=%d tiers=P0:%d P1:%d P2:%d P3:%d p0_first=true claims=%d max_org_leases=%d cap=%d elapsed=%s",
				size, report.tiers[0], report.tiers[1], report.tiers[2], report.tiers[3], report.claims,
				report.maxOrgLeases, syntheticCampaignPerOrgCap, report.elapsed)
		})
	}
}

type syntheticCampaignReport struct {
	tiers        [4]int
	claims       int
	maxOrgLeases int
	elapsed      time.Duration
}

func runSyntheticCampaign(t *testing.T, m *Manager, prefix string, size int) syntheticCampaignReport {
	t.Helper()
	ctx := context.Background()
	started := time.Now()
	expected := [4]int{size / 20, size / 5, size / 2, size / 4}
	now := time.Date(2026, time.November, 19, 0, 0, 0, 0, time.UTC)
	perTierOrganization := [4]int{}

	// Admit+rank in one transaction: per-item autocommits dominate wall time
	// on this storage, and the seeded state is identical either way.
	tx, err := m.pg.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < size; i++ {
		facts := syntheticCampaignFacts(i, now)
		rank := rankCampaignWork(facts, now)
		organization := fmt.Sprintf("synthetic-org-%02d", perTierOrganization[rank.Tier]%syntheticCampaignOrganizations)
		perTierOrganization[rank.Tier]++
		id := admitSyntheticCampaignWork(t, ctx, tx, fmt.Sprintf("%s-%04d.test", prefix, i), organization)
		if err := m.rankCampaignWorkExec(ctx, tx, func(c pgdb.CapabilityCheck) error {
			_, err := m.pg.CreateCapabilityCheck(c)
			return err
		}, id, facts); err != nil {
			_ = tx.Rollback()
			t.Fatalf("rank synthetic item %d: %v", i, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	report := syntheticCampaignReport{tiers: syntheticCampaignTierDistribution(t, m, prefix)}
	if report.tiers != expected {
		t.Fatalf("tier distribution = P0:%d P1:%d P2:%d P3:%d, want P0:%d P1:%d P2:%d P3:%d",
			report.tiers[0], report.tiers[1], report.tiers[2], report.tiers[3],
			expected[0], expected[1], expected[2], expected[3])
	}

	claimTiers := make([]int, 0, size)
	for len(claimTiers) < size {
		item, err := m.claimCampaignWork(ctx, fmt.Sprintf("synthetic-%d", len(claimTiers)), time.Minute, syntheticCampaignPerOrgCap)
		if err != nil {
			t.Fatalf("claim synthetic item %d: %v", len(claimTiers), err)
		}
		if item == nil {
			max := assertSyntheticLeaseCaps(t, m, prefix)
			if max > report.maxOrgLeases {
				report.maxOrgLeases = max
			}
			if _, err := m.pg.ExecContext(ctx, `UPDATE campaign_work_items
SET status='done', lease_owner='', leased_until=NULL
WHERE target LIKE $1 AND status='leased'`, prefix+"%"); err != nil {
				t.Fatalf("complete synthetic lease wave: %v", err)
			}
			continue
		}
		claimTiers = append(claimTiers, item.PriorityTier)
	}
	if max := assertSyntheticLeaseCaps(t, m, prefix); max > report.maxOrgLeases {
		report.maxOrgLeases = max
	}
	for i := 0; i < expected[0]; i++ {
		if claimTiers[i] != 0 {
			t.Fatalf("claim %d tier=P%d, want P0 before lower-priority work", i, claimTiers[i])
		}
	}
	report.claims = len(claimTiers)
	report.elapsed = time.Since(started)
	return report
}

func syntheticCampaignFacts(i int, now time.Time) campaignReconFacts {
	switch i % 20 {
	case 0:
		return campaignReconFacts{LiveWeb: true, Resolves: true, CVEMatch: true, OpenPorts: 2, APISurface: 4, FindingLinks: 1}
	case 1, 2, 3, 4:
		return campaignReconFacts{LiveWeb: true, Resolves: true, OpenPorts: 1 + i%3, APISurface: 3 + i%4, ExposedPorts: 2 + i%3, CertificateFirstSeen: now.Add(-time.Duration(i%14+1) * 24 * time.Hour)}
	case 5, 6, 7, 8, 9, 10, 11, 12, 13, 14:
		return campaignReconFacts{Resolves: true, CloudReferences: i % 4, ThreatIntelLink: i%3 == 0}
	default:
		return campaignReconFacts{CloudReferences: i % 3, URLScanProvenance: i%2 == 0}
	}
}

func admitSyntheticCampaignWork(t *testing.T, ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, target, organization string) int64 {
	t.Helper()
	var id int64
	if err := q.QueryRowContext(ctx, `INSERT INTO campaign_work_items
(target,kind,status,organization,payload) VALUES ($1,'synthetic','pending',$2,'{}') RETURNING id`, target, organization).Scan(&id); err != nil {
		t.Fatalf("admit synthetic item %q: %v", target, err)
	}
	return id
}

func syntheticCampaignTierDistribution(t *testing.T, m *Manager, prefix string) (tiers [4]int) {
	t.Helper()
	rows, err := m.pg.Query(`SELECT priority_tier,count(*) FROM campaign_work_items
WHERE target LIKE $1 GROUP BY priority_tier`, prefix+"%")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var tier, count int
		if err := rows.Scan(&tier, &count); err != nil {
			t.Fatal(err)
		}
		if tier < 0 || tier >= len(tiers) {
			t.Fatalf("unexpected tier P%d", tier)
		}
		tiers[tier] = count
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return tiers
}

func assertSyntheticLeaseCaps(t *testing.T, m *Manager, prefix string) int {
	t.Helper()
	rows, err := m.pg.Query(`SELECT organization,count(*) FROM campaign_work_items
WHERE target LIKE $1 AND status='leased' GROUP BY organization`, prefix+"%")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	max := 0
	for rows.Next() {
		var organization string
		var leases int
		if err := rows.Scan(&organization, &leases); err != nil {
			t.Fatal(err)
		}
		if leases > syntheticCampaignPerOrgCap {
			t.Fatalf("organization %q has %d leased items, cap=%d", organization, leases, syntheticCampaignPerOrgCap)
		}
		if leases > max {
			max = leases
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return max
}
