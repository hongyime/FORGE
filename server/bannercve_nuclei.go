package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"forge/db"
	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

// banner-exploit-try persistence: nuclei JSONL is parsed and every record is
// classified. Only a confirmed matcher hit (matcher-status true, not a template
// error) becomes a finding. Unconfirmed records and template errors are counted
// and dropped, so a noisy or broken template can never create a "possible"
// finding.
const (
	bannerMaxNucleiFindings = 100
	bannerMaxNucleiBytes    = 1 << 20
	bannerConfirmVulnClass  = "banner-cve"
)

type nucleiFinding struct {
	TemplateID    string `json:"template-id"`
	Type          string `json:"type"`
	Host          string `json:"host"`
	MatchedAt     string `json:"matched-at"`
	MatcherStatus bool   `json:"matcher-status"`
	MatcherName   string `json:"matcher-name"`
	Error         string `json:"error,omitempty"`
	Info          struct {
		Name     string `json:"name"`
		Severity string `json:"severity"`
	} `json:"info"`
}

// confirmedNucleiFindings keeps only confirmed matcher hits. ignored counts
// parsed records that were dropped (template errors, matcher-status false, or a
// missing template id) so the caller can see degradation.
func confirmedNucleiFindings(raw []byte) (hits []nucleiFinding, ignored int) {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64<<10), bannerMaxNucleiBytes)
	seen := map[string]bool{}
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var f nucleiFinding
		if err := json.Unmarshal(line, &f); err != nil {
			ignored++
			continue
		}
		if !f.MatcherStatus || f.TemplateID == "" || strings.EqualFold(f.Type, "template-error") || f.Error != "" {
			ignored++
			continue
		}
		key := f.TemplateID + "\x00" + f.MatchedAt
		if seen[key] {
			continue
		}
		seen[key] = true
		hits = append(hits, f)
		if len(hits) >= bannerMaxNucleiFindings {
			break
		}
	}
	if err := sc.Err(); err != nil {
		// Truncated or oversized output is not evidence of a match.
		return nil, ignored
	}
	return hits, ignored
}

// bannerFindingRecorder is the narrow seam the persistence helper needs;
// *db.ExplorationStore satisfies it.
type bannerFindingRecorder interface {
	RecordFinding(context.Context, db.RecordFindingInput) (*db.RecordedFinding, error)
}

type bannerConfirmReport struct {
	Confirmed int     `json:"confirmed"`
	Ignored   int     `json:"ignored"`
	Recorded  []int64 `json:"recorded"`
}

func recordConfirmedNuclei(ctx context.Context, rec bannerFindingRecorder, taskID int64, host string, assetIDs []int64, raw []byte) (bannerConfirmReport, error) {
	hits, ignored := confirmedNucleiFindings(raw)
	rep := bannerConfirmReport{Confirmed: len(hits), Ignored: ignored, Recorded: []int64{}}
	for _, f := range hits {
		name := strings.TrimSpace(f.Info.Name)
		if name == "" {
			name = f.TemplateID
		}
		matched := strings.TrimSpace(f.MatchedAt)
		if matched == "" {
			matched = strings.TrimSpace(f.Host)
		}
		if matched == "" {
			matched = host
		}
		evidence, _ := json.Marshal(map[string]any{
			"template_id": f.TemplateID,
			"matcher":     f.MatcherName,
			"matched_at":  matched,
			"severity":    f.Info.Severity,
			"host":        f.Host,
		})
		recorded, err := rec.RecordFinding(ctx, db.RecordFindingInput{
			TaskID:        taskID,
			VulnClass:     bannerConfirmVulnClass,
			Name:          name,
			Severity:      nucleiSeverity(f.Info.Severity),
			Summary:       fmt.Sprintf("%s confirmed at %s", f.TemplateID, matched),
			Evidence:      string(evidence),
			Worker:        "recipe",
			AssetIDs:      assetIDs,
			Verdict:       db.VerdictConfirmed,
			VerifierState: "nuclei-match",
			Dedupe:        true,
		})
		if err != nil {
			return rep, err
		}
		rep.Recorded = append(rep.Recorded, recorded.FindingID)
	}
	return rep, nil
}

func nucleiSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case db.SeverityCritical, db.SeverityHigh, db.SeverityMedium, db.SeverityLow:
		return strings.ToLower(strings.TrimSpace(s))
	default:
		// nuclei info/unknown still confirms a finding, but not at a higher tier.
		return db.SeverityLow
	}
}

// bannerExploitConfirmTool reads the nuclei JSONL a recipe step wrote and
// persists confirmed hits for the current task. A missing file means the scan
// produced nothing: zero findings, not an error.
func (s *Server) bannerExploitConfirmTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "banner_exploit_confirm",
		Description: "Persist confirmed nuclei matches for the current task. Reads nuclei JSONL (-jsonl) output and records only matcher-status=true results; " +
			"template errors and unconfirmed records are ignored. A missing output file records nothing. Returns the confirmed/ignored/recorded counts.",
		Schema: objSchema(map[string]any{
			"task_id":       strParam("Current task id (the builtin {task_id} recipe variable)"),
			"findings_file": strParam("Relative path to the nuclei JSONL output file"),
			"host":          strParam("Optional target host for findings that omit matched-at"),
			"asset_ids":     map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Optional affected asset ids"},
		}, "task_id", "findings_file"),
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				TaskID       json.RawMessage `json:"task_id"`
				FindingsFile string          `json:"findings_file"`
				Host         string          `json:"host"`
				AssetIDs     []int64         `json:"asset_ids"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("banner_exploit_confirm: invalid arguments: %v", err)), nil
			}
			taskID := parseProfileID(a.TaskID)
			if taskID <= 0 || s == nil || s.m == nil {
				return actool.Errorf("banner_exploit_confirm: a valid task_id is required"), nil
			}
			t, ok := s.m.Task(fmt.Sprint(taskID))
			if !ok || t.Store == nil {
				return actool.Errorf(fmt.Sprintf("banner_exploit_confirm: task %d not found", taskID)), nil
			}
			path, err := resolveToolPath(tc, a.FindingsFile)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("banner_exploit_confirm: %v", err)), nil
			}
			raw, err := readBoundedFile(path, bannerMaxNucleiBytes)
			if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, io.EOF) {
				return actool.Errorf(fmt.Sprintf("banner_exploit_confirm: read findings: %v", err)), nil
			}
			rep, err := recordConfirmedNuclei(ctx, t.Store, taskID, a.Host, a.AssetIDs, raw)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("banner_exploit_confirm: record finding: %v", err)), nil
			}
			return jsonResult(rep)
		},
	})
}
