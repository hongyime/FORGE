package server

import (
	"context"
	"regexp"
	"strings"

	"forge/db"
	"forge/report"
)

var jwtAlgConfusionLine = regexp.MustCompile(`(?i)(alg(?:orithm)?\s*[:=]\s*none|none\s+algorithm|alg(?:orithm)?\s+confusion|VULNERABLE[^\n]*\balg\b)`)

// parseJWTAlgConfusion reduces jwt_tool output to the lines that prove an
// algorithm-confusion / alg:none acceptance. Deterministic; no LLM.
func parseJWTAlgConfusion(output string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !jwtAlgConfusionLine.MatchString(line) || seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
		if len(out) >= 20 {
			break
		}
	}
	return out
}

// recordJWTAlgConfusion stores one candidate finding per distinct proof line.
// Cookie/token values are masked before they reach evidence.
func (s *Server) recordJWTAlgConfusion(ctx context.Context, taskID int64, output string) (int, error) {
	if s == nil || s.m == nil || taskID <= 0 {
		return 0, nil
	}
	task, ok := s.m.Task(formatInt64(taskID))
	if !ok || task.Store == nil {
		return 0, nil
	}
	var assetIDs []int64
	if as := s.m.Assets(); as != nil {
		if assets, aerr := as.QueryByTask(taskID, "", 100, 0); aerr == nil {
			assetIDs = typedReconAnchors(assets)
		}
	}
	count := 0
	for _, line := range parseJWTAlgConfusion(output) {
		_, err := task.Store.RecordFinding(ctx, db.RecordFindingInput{
			TaskID: taskID, VulnClass: "jwt-alg-confusion",
			Name:     "JWT algorithm confusion accepted",
			Severity: db.SeverityHigh,
			Summary:  "jwt_tool reported an algorithm-confusion / alg:none acceptance",
			Evidence: report.MaskSecrets(line), Worker: "jwt_tool",
			AssetIDs: assetIDs,
		})
		if err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

func formatInt64(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// browserCheckSkipped reports whether a browser recipe step recorded the
// missing-binary/browser skip marker.
func browserCheckSkipped(output string) bool {
	lower := strings.ToLower(output)
	return strings.Contains(lower, "browser_skipped=") || strings.Contains(lower, "browser=absent")
}
