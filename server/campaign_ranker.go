package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	pgdb "forge/db"
	"forge/server/evidence"
)

// campaignReconFacts deliberately contains only observed technical signals.
// Commercial targeting labels are not ranking inputs.
type campaignReconFacts struct {
	LiveWeb           bool
	Resolves          bool
	OpenPorts         int
	CVEMatch          bool // supplied by the CVE matcher when available
	ExploitMatch      bool // supplied by the exploit matcher when available
	CVEClaims         []campaignP0Claim
	ExploitClaims     []campaignP0Claim
	CloudReferences   int
	APISurface        int
	ExposedPorts      int
	CredentialLinks   int
	FindingLinks      int
	ThreatIntelLink   bool
	URLScanProvenance bool
	ManualStar        bool
	// These targeting labels are deliberately ignored; they are not recon facts.
	Brand                string
	BugBounty            bool
	OwnInfra             bool
	Sector               string
	RegistrationAge      time.Duration
	RegistrationKnown    bool
	CertificateFirstSeen time.Time
	FindingsPerKToken    float64
}

// campaignP0Claim identifies the evidence-backed matcher result that promoted work to P0.
type campaignP0Claim struct {
	CheckID     string
	EvidenceRef string
}

type campaignRank struct {
	Tier  int
	Score int
}

const campaignFreshWindow = 30 * 24 * time.Hour

func rankCampaignWork(f campaignReconFacts, now time.Time) campaignRank {
	cveMatch := f.CVEMatch || len(f.CVEClaims) > 0
	exploitMatch := f.ExploitMatch || len(f.ExploitClaims) > 0
	freshRegistration := f.RegistrationKnown && f.RegistrationAge >= 0 && f.RegistrationAge < campaignFreshWindow
	freshCertificate := !f.CertificateFirstSeen.IsZero() && now.Sub(f.CertificateFirstSeen) < campaignFreshWindow
	fresh := freshRegistration || freshCertificate

	tier := 3
	switch {
	case f.LiveWeb && (cveMatch || exploitMatch):
		tier = 0
	case f.LiveWeb && (f.OpenPorts > 0 || f.ExposedPorts >= 3 || f.APISurface >= 3 || fresh):
		tier = 1
	case f.Resolves:
		tier = 2
	}
	score := 0
	if f.LiveWeb {
		score += 100
	}
	if cveMatch {
		score += 90
	}
	if exploitMatch {
		score += 120
	}
	score += minCampaignScore(f.OpenPorts, 20) * 4
	score += minCampaignScore(f.ExposedPorts, 20) * 3
	score += minCampaignScore(f.APISurface, 20) * 5
	score += minCampaignScore(f.CloudReferences, 10) * 4
	score += minCampaignScore(f.CredentialLinks, 10) * 12
	score += minCampaignScore(f.FindingLinks, 10) * 8
	if f.ThreatIntelLink {
		score += 20
	}
	if f.URLScanProvenance {
		score += 12
	}
	if f.ManualStar {
		score += 30
	}
	if freshRegistration {
		score += 25
	}
	if freshCertificate {
		score += 25
	}
	if f.FindingsPerKToken > 0 {
		score += int(math.Min(f.FindingsPerKToken*25, 100))
	}
	return campaignRank{Tier: tier, Score: score}
}

func (f campaignReconFacts) p0CapabilityChecks() ([]pgdb.CapabilityCheck, error) {
	checks := make([]pgdb.CapabilityCheck, 0, len(f.CVEClaims)+len(f.ExploitClaims))
	appendClaims := func(technique string, claims []campaignP0Claim) error {
		for _, claim := range claims {
			if strings.TrimSpace(claim.CheckID) == "" || strings.TrimSpace(claim.EvidenceRef) == "" {
				return fmt.Errorf("%s P0 claim requires check ID and evidence reference", technique)
			}
			checks = append(checks, pgdb.CapabilityCheck{
				Technique: technique, CheckID: claim.CheckID, ReadOnly: true,
				Status: pgdb.CapabilityCheckTested, EvidenceRef: claim.EvidenceRef,
			})
		}
		return nil
	}
	if err := appendClaims("cve", f.CVEClaims); err != nil {
		return nil, err
	}
	if err := appendClaims("exploit", f.ExploitClaims); err != nil {
		return nil, err
	}
	return checks, nil
}

func minCampaignScore(v, ceiling int) int {
	if v < 0 {
		return 0
	}
	if v > ceiling {
		return ceiling
	}
	return v
}

// campaignManifestYield is the W4.2 boundary. Keeping it local means the
// ranker works before the concrete ExecutionManifest type is available.
type campaignManifestYield interface {
	CampaignTarget() string
	CampaignTokens() int64
	CampaignFindings() int
}

func campaignFindingsPerKToken(row campaignManifestYield) float64 {
	if row == nil || row.CampaignTokens() <= 0 || row.CampaignFindings() <= 0 {
		return 0
	}
	return float64(row.CampaignFindings()) * 1000 / float64(row.CampaignTokens())
}

func (m *Manager) campaignRecordManifestYield(ctx context.Context, row campaignManifestYield) error {
	if m == nil || m.pg == nil || row == nil {
		return nil
	}
	var id int64
	if err := m.pg.QueryRowContext(ctx, `SELECT id FROM campaign_work_items WHERE target=$1 ORDER BY id DESC LIMIT 1`, row.CampaignTarget()).Scan(&id); err != nil {
		if err == sql.ErrNoRows {
			return nil
		}
		return err
	}
	return m.rankCampaignWork(ctx, id, campaignReconFacts{FindingsPerKToken: campaignFindingsPerKToken(row)})
}

// RecordExecutionManifest writes the execution manifest to the evidence ledger (if persistent DB is configured)
// and updates campaign work item yield ranking from the manifest's real target, token cost, and finding count.
func (m *Manager) RecordExecutionManifest(ctx context.Context, em *evidence.ExecutionManifest) error {
	if m == nil || em == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if m.pg != nil {
		_ = evidence.EnsureTable(ctx, m.pg)
		if err := em.WriteTx(ctx, m.pg); err != nil {
			return fmt.Errorf("write execution manifest: %w", err)
		}
	}
	return m.campaignRecordManifestYield(ctx, em)
}

// TaskTokenCost returns the real token cost recorded for a task from llm_usage or exploration activity.
// Returns 0 if unavailable or if no LLM calls were recorded for that run.
func (m *Manager) TaskTokenCost(ctx context.Context, taskID string, store *pgdb.ExplorationStore) int64 {
	if m == nil {
		return 0
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var tokens int64
	if m.pg != nil && strings.TrimSpace(taskID) != "" {
		_ = m.pg.QueryRowContext(ctx, `
			SELECT COALESCE(SUM(input_tokens + output_tokens), 0)
			FROM llm_usage
			WHERE task_id = $1
		`, taskID).Scan(&tokens)
		if tokens > 0 {
			return tokens
		}
	}
	if store != nil {
		if usages, err := store.TokenStatsBySession(); err == nil {
			for _, u := range usages {
				tokens += int64(u.InputTokens + u.OutputTokens)
			}
		}
	}
	return tokens
}

// TaskFindingCount returns the real count of findings produced by a task.
// Returns 0 if unavailable or if no findings have been produced.
func (m *Manager) TaskFindingCount(ctx context.Context, taskID string, store *pgdb.ExplorationStore) int {
	if m == nil {
		return 0
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var count int
	if m.pg != nil && strings.TrimSpace(taskID) != "" {
		if tid, err := strconv.ParseInt(taskID, 10, 64); err == nil && tid > 0 {
			_ = m.pg.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE task_id = $1`, tid).Scan(&count)
			if count > 0 {
				return count
			}
		}
	}
	if store != nil {
		if nodes, err := store.ListByKind("finding", 1000); err == nil {
			count = len(nodes)
		}
	}
	return count
}

// rankCampaignWork persists tier and score while preserving the queue payload.
type campaignWorkExec interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (m *Manager) rankCampaignWork(ctx context.Context, id int64, facts campaignReconFacts) error {
	if m == nil || m.pg == nil {
		return nil
	}
	return m.rankCampaignWorkExec(ctx, m.pg, func(c pgdb.CapabilityCheck) error {
		_, err := m.pg.CreateCapabilityCheck(c)
		return err
	}, id, facts)
}

// rankCampaignWorkExec is rankCampaignWork against an explicit executor
// (pool or transaction); capability-check recording stays on record.
func (m *Manager) rankCampaignWorkExec(ctx context.Context, exec campaignWorkExec, record func(pgdb.CapabilityCheck) error, id int64, facts campaignReconFacts) error {
	started := time.Now()
	rank := rankCampaignWork(facts, time.Now().UTC())
	var checks []pgdb.CapabilityCheck
	if rank.Tier == 0 {
		var err error
		checks, err = facts.p0CapabilityChecks()
		if err != nil {
			return err
		}
	}
	raw, err := json.Marshal(map[string]any{"rank_score": rank.Score, "rank_tier": rank.Tier})
	if err != nil {
		return err
	}
	result, err := exec.ExecContext(ctx, `UPDATE campaign_work_items
SET priority_tier=$2, priority=$3, payload=payload || $4::jsonb WHERE id=$1`, id, rank.Tier, rank.Score, raw)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("campaign work item %d not found", id)
	}
	for _, check := range checks {
		check.Duration = time.Since(started)
		if err := record(check); err != nil {
			return fmt.Errorf("record P0 %s claim: %w", check.Technique, err)
		}
	}
	return nil
}

// campaignRecordRecon updates the durable empty-cycle count before ranking.
// Two zero-port cycles intentionally lower a previously web-ranked item.
func (m *Manager) campaignRecordRecon(ctx context.Context, target string, facts campaignReconFacts) error {
	if m == nil || m.pg == nil {
		return nil
	}
	var id int64
	var payload []byte
	if err := m.pg.QueryRowContext(ctx, `SELECT id,payload FROM campaign_work_items
WHERE target=$1 ORDER BY id DESC LIMIT 1`, target).Scan(&id, &payload); err != nil {
		if err == sql.ErrNoRows {
			return nil
		}
		return err
	}
	state := map[string]any{}
	_ = json.Unmarshal(payload, &state)
	cycles, _ := state["empty_recon_cycles"].(float64)
	if facts.OpenPorts > 0 {
		cycles = 0
		facts.Resolves = true
		facts.LiveWeb = true
	} else {
		cycles++
	}
	state["empty_recon_cycles"] = cycles
	if cycles < 2 && facts.OpenPorts == 0 {
		raw, err := json.Marshal(state)
		if err != nil {
			return err
		}
		_, err = m.pg.ExecContext(ctx, `UPDATE campaign_work_items SET payload=$2 WHERE id=$1`, id, raw)
		return err
	}
	if cycles >= 2 && facts.OpenPorts == 0 {
		facts.LiveWeb = false
		facts.Resolves = true
	}
	rank := rankCampaignWork(facts, time.Now().UTC())
	state["rank_score"] = rank.Score
	state["rank_tier"] = rank.Tier
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	_, err = m.pg.ExecContext(ctx, `UPDATE campaign_work_items
SET priority_tier=$2, priority=$3, payload=$4 WHERE id=$1`, id, rank.Tier, rank.Score, raw)
	return err
}
