package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"forge/db"
	"forge/report"
)

const typedReportMaxEvidence = 200

// runTypedReport is the deterministic report phase: it builds the shared report
// model from the task's findings, objective verdict and evidence workspace,
// renders Markdown + HTML, writes both under data/tasks/<id>/, and fills
// findings.report for rows that have no LLM-written report. It never calls an
// LLM and always completes with the artifact, even with zero findings.
func (s *Server) runTypedReport(ctx context.Context, t *Task, kind string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	_ = kind
	taskID := typedReconTaskID(t)
	if taskID <= 0 {
		return nil, fmt.Errorf("typed report: invalid task id")
	}
	if s.m == nil || s.m.dir == "" {
		return nil, fmt.Errorf("typed report: no data directory for the report artifact")
	}

	var notes []string
	findings, dbFindings, note := s.typedReportFindings(t, taskID)
	if note != "" {
		notes = append(notes, note)
	}
	var objective *db.Objective
	var objectiveResult *db.ObjectiveResult
	if s.m.PG() != nil {
		o, res, err := s.m.PG().EvaluateTaskObjective(taskID)
		if err != nil {
			notes = append(notes, "objective unavailable: "+err.Error())
		} else {
			objective, objectiveResult = &o, &res
		}
	} else {
		notes = append(notes, "report generated without database; findings come from the exploration graph")
	}
	if s.m.PG() != nil {
		if missing, cerr := s.m.PG().ValidateCoverageLedger(taskID); cerr == nil && len(missing) > 0 {
			notes = append(notes, "coverage ledger missing: "+strings.Join(missing, ","))
			if t.Store != nil {
				_, _ = t.Store.AddNode(db.KindFact, map[string]any{
					"summary": "coverage ledger incomplete: missing " + strings.Join(missing, ","),
					"kind":    "coverage_ledger", "status": "incomplete",
					"missing": missing, "decision_source": "report", "llm_calls": 0,
				}, 3, "confirmed", "report", nil)
			}
		}
	}

	generatedAt := time.Now().UTC()
	doc := report.Generate(report.GeneratorInput{
		TaskID:          t.ID,
		Title:           firstNonEmpty(t.Name, t.Description, t.Goal, "FORGE engagement report"),
		Operator:        "FORGE",
		GeneratedAt:     generatedAt,
		Findings:        findings,
		Evidence:        s.typedReportEvidence(t),
		Objective:       objective,
		ObjectiveResult: objectiveResult,
		ThreatIntel:     nil,
	})
	markdown := report.MaskSecrets(report.RenderMarkdown(doc))
	htmlBytes, err := report.RenderHTML(doc)
	if err != nil {
		return notes, fmt.Errorf("typed report: render html: %w", err)
	}

	dir := filepath.Join(s.m.dir, "tasks", t.ID)
	if err := os.MkdirAll(dir, workspaceDirMode); err != nil {
		return notes, fmt.Errorf("typed report: create task workspace: %w", err)
	}
	mdPath := filepath.Join(dir, "report.md")
	htmlPath := filepath.Join(dir, "report.html")
	if err := os.WriteFile(mdPath, []byte(markdown), 0o600); err != nil {
		return notes, fmt.Errorf("typed report: write markdown: %w", err)
	}
	if err := os.WriteFile(htmlPath, htmlBytes, 0o600); err != nil {
		return notes, fmt.Errorf("typed report: write html: %w", err)
	}

	populated := s.typedReportPopulateFindingReports(ctx, dbFindings, generatedAt, &notes)
	evidence := []string{
		fmt.Sprintf("report markdown: %s sha256=%s", mdPath, sha256Hex([]byte(markdown))),
		fmt.Sprintf("report html: %s sha256=%s", htmlPath, sha256Hex(htmlBytes)),
		fmt.Sprintf("report findings=%d findings_report=%d llm_calls=0", len(findings), populated),
	}
	if len(findings) == 0 {
		evidence = append(evidence, "report zero findings; generated with a _No findings_ section")
	}
	// Record the foothold outcome so the operator sees at a glance whether the
	// run landed a credential or session. No tactical skip row is written here.
	evidence = append(evidence, typedReportFootholdLine(s, taskID, t))

	// Operator take-home pack. The flow runners keep secrets out of the graph,
	// so the command, credential, and file lists are empty until a runner stores
	// them on the task; the three pack files are still written, carrying the
	// foothold status. This stays model-free -- no LLM call is made here.
	packDir := filepath.Join(dir, "pack")
	if _, perr := writeOperatorPack(packDir, s.typedReportFootholdKind(taskID, t), nil, nil, nil); perr != nil {
		notes = append(notes, "operator pack error: "+perr.Error())
	} else {
		evidence = append(evidence, "operator pack: "+packDir)
		s.notifyOperatorPack(ctx, t, packDir)
	}

	evidence = append(evidence, notes...)
	s.recordTypedReportDecision(t, len(findings), populated)
	return evidence, nil
}

// typedReportFootholdLine reports foothold=present or foothold=absent for the
// report phase, from the same predicate the post gate uses.
func typedReportFootholdLine(s *Server, taskID int64, t *Task) string {
	var facts []*db.Node
	if t != nil && t.Store != nil {
		facts, _ = t.Store.ListByKind(db.KindFact, 500)
	}
	if present, _ := s.typedPostFoothold(taskID, t, facts); present {
		return "foothold=present"
	}
	return "foothold=absent"
}

// typedReportFootholdKind returns the foothold kind for the operator pack:
// credential or session when a foothold fact records it, otherwise session for
// an exploit-evidence foothold with no fact, otherwise "" for no foothold.
func (s *Server) typedReportFootholdKind(taskID int64, t *Task) string {
	var facts []*db.Node
	if t != nil && t.Store != nil {
		facts, _ = t.Store.ListByKind(db.KindFact, 500)
	}
	present, _ := s.typedPostFoothold(taskID, t, facts)
	if !present {
		return ""
	}
	for _, n := range facts {
		if !typedPostPayloadFoothold(n) {
			continue
		}
		if k := footholdFactKind(n); k != "" {
			return k
		}
	}
	return footholdKindSession
}

// notifyOperatorPack logs that the pack is ready and, only when a notification
// channel is enabled, emits one activity event whose message names the pack
// directory. A missing or empty channel list is a quiet skip, never an error,
// and no real email is sent from here.
func (s *Server) notifyOperatorPack(ctx context.Context, t *Task, dir string) {
	log.Printf("[report] operator pack ready: %s", dir)
	if s == nil || s.m == nil || s.m.PG() == nil {
		return
	}
	channels, err := s.m.PG().ListNotificationChannels(ctx)
	if err != nil {
		return
	}
	notice := operatorPackNotice(dir, channels)
	if notice == nil || s.engine == nil {
		return
	}
	s.engine.emitActivity(t, db.Activity{Worker: "report", Kind: "operator_pack", Summary: *notice})
}

// typedReportFindings loads the task's DB findings (with the report column so a
// row that already has an LLM-written report is not overwritten) and falls back
// to the exploration graph when the database is unavailable.
func (s *Server) typedReportFindings(t *Task, taskID int64) ([]report.Finding, []*db.DBFinding, string) {
	if s.m != nil && s.m.PG() != nil {
		rows, err := s.m.PG().ListFindingsForExport(db.FindingFilter{TaskID: t.ID}, nil)
		if err != nil {
			return nil, nil, "database findings unavailable: " + err.Error()
		}
		labels := s.typedReportAssetLabels(taskID)
		out := make([]report.Finding, 0, len(rows))
		for _, f := range rows {
			if f == nil {
				continue
			}
			out = append(out, report.Finding{
				ID:       strconv.FormatInt(f.ID, 10),
				Title:    firstNonEmpty(f.Name, f.VulnClass, "Unclassified"),
				Severity: f.Severity,
				Asset:    firstAssetLabel(f.AssetIDs, labels),
				Summary:  f.Summary,
				Evidence: f.Evidence,
				Verdict:  f.Verdict,
			})
		}
		return out, rows, ""
	}
	nodes := []*db.Node(nil)
	if t.Store != nil {
		if loaded, err := t.Store.ListByKind(db.KindFinding, 200); err == nil {
			nodes = loaded
		}
	}
	return typedReportFindingsFromNodes(nodes), nil, "report generated from the exploration graph (no database findings available)"
}

func (s *Server) typedReportAssetLabels(taskID int64) map[int64]string {
	labels := map[int64]string{}
	if s.engine == nil || s.m == nil || s.m.PG() == nil {
		return labels
	}
	assets, err := s.engine.taskAssets(taskID)
	if err != nil {
		return labels
	}
	for _, a := range assets {
		if a == nil {
			continue
		}
		labels[a.ID] = firstNonEmpty(a.URL, a.Domain, a.IP, a.AppName)
	}
	return labels
}

func firstAssetLabel(ids []int64, labels map[int64]string) string {
	for _, id := range ids {
		if label := strings.TrimSpace(labels[id]); label != "" {
			return label
		}
	}
	return ""
}

func typedReportFindingsFromNodes(nodes []*db.Node) []report.Finding {
	out := make([]report.Finding, 0, len(nodes))
	for _, n := range nodes {
		if n == nil || len(n.Payload) == 0 {
			continue
		}
		var payload struct {
			ID        any    `json:"id"`
			VulnClass string `json:"vulnclass"`
			Name      string `json:"name"`
			Severity  string `json:"severity"`
			Summary   string `json:"summary"`
			Asset     string `json:"asset"`
			Evidence  struct {
				PoC string `json:"poc"`
			} `json:"evidence"`
			Remediation string `json:"remediation"`
			Technique   string `json:"technique"`
		}
		if json.Unmarshal(n.Payload, &payload) != nil {
			continue
		}
		out = append(out, report.Finding{
			ID:          strconv.FormatInt(n.ID, 10),
			Title:       firstNonEmpty(payload.Name, payload.VulnClass, "Unclassified"),
			Severity:    payload.Severity,
			Asset:       payload.Asset,
			Summary:     payload.Summary,
			Evidence:    firstNonEmpty(payload.Evidence.PoC, payload.Summary),
			Remediation: payload.Remediation,
			Technique:   payload.Technique,
		})
	}
	return out
}

// typedReportEvidence lists the task's evidence workspace files (the same scan
// the evidence export uses) for the report appendix, excluding the report
// artifacts themselves.
func (s *Server) typedReportEvidence(t *Task) []report.EvidenceFile {
	if s.m == nil || s.m.dir == "" {
		return nil
	}
	manifest, _, err := s.scanEvidence(t)
	if err != nil {
		return nil
	}
	out := make([]report.EvidenceFile, 0, len(manifest.Files))
	for _, f := range manifest.Files {
		if f.Path == "report.md" || f.Path == "report.html" {
			continue
		}
		kind := strings.TrimPrefix(strings.ToLower(filepath.Ext(f.Path)), ".")
		if kind == "" {
			kind = "file"
		}
		out = append(out, report.EvidenceFile{Path: f.Path, Kind: kind, SHA256: f.SHA256, Size: f.Size})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	if len(out) > typedReportMaxEvidence {
		out = out[:typedReportMaxEvidence]
	}
	return out
}

// typedReportPopulateFindingReports writes deterministic per-finding Markdown
// only for rows without an existing report, so an LLM-written report is never
// replaced.
func (s *Server) typedReportPopulateFindingReports(ctx context.Context, findings []*db.DBFinding, generatedAt time.Time, notes *[]string) int {
	if s.m == nil || s.m.PG() == nil {
		return 0
	}
	populated := 0
	for _, f := range findings {
		if f == nil || f.NodeID == nil || *f.NodeID <= 0 {
			continue
		}
		if strings.TrimSpace(f.Report) != "" {
			continue
		}
		body := report.MaskSecrets(report.SingleFindingMarkdown(f, generatedAt))
		if _, err := s.m.PG().SetFindingReportVersionByNodeID(ctx, *f.NodeID, body, nil); err != nil {
			*notes = append(*notes, fmt.Sprintf("finding %d report write failed: %v", f.ID, err))
			continue
		}
		populated++
	}
	return populated
}

func (s *Server) recordTypedReportDecision(t *Task, findings, populated int) {
	meta := map[string]any{
		"decision_source": "recipe",
		"recipe_id":       "typed-report",
		"phase":           "report",
		"recipe_status":   "completed",
		"findings":        findings,
		"findings_report": populated,
		"llm_calls":       0,
	}
	raw, _ := json.Marshal(meta)
	s.engine.emitActivity(t, db.Activity{
		Worker: "planner", Kind: "decision",
		Summary:  fmt.Sprintf("Deterministic report (%d finding(s), %d per-finding report(s) populated), llm_calls=0", findings, populated),
		Metadata: raw,
	})
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
