package report

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// CVSSAssessment is the analyst/calculator record attached to a finding. The
// vectors are the source of truth; scores and labels are never inferred from
// scanner output.
type CVSSAssessment struct {
	Vector                string   `json:"vector"`
	BaseScore             *float64 `json:"base_score,omitempty"`
	BaseSeverity          string   `json:"base_severity,omitempty"`
	EnvironmentalVector   string   `json:"environmental_vector,omitempty"`
	EnvironmentalScore    *float64 `json:"environmental_score,omitempty"`
	EnvironmentalSeverity string   `json:"environmental_severity,omitempty"`
}

// BaseMetric returns one base metric value from the parsed vector.
func (v CVSSVector) BaseMetric(name string) string {
	for _, m := range v.Base {
		if m.Key == name {
			return m.Value
		}
	}
	return ""
}

// Effective returns the environmental override for a base metric when present,
// otherwise the base value.
func (v CVSSVector) Effective(name string) string {
	for _, m := range v.Environmental {
		if m.Key == "M"+name {
			return m.Value
		}
	}
	return v.BaseMetric(name)
}

// Overrides lists environmental metric names in deterministic order.
func (v CVSSVector) Overrides() []string {
	out := make([]string, 0, len(v.Environmental))
	for _, m := range v.Environmental {
		if environmentalMetric(m.Key) {
			out = append(out, m.Key)
		}
	}
	sort.Strings(out)
	return out
}

func environmentalMetric(name string) bool {
	switch name {
	case "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA", "CR", "IR", "AR":
		return true
	}
	return false
}

// Severity returns the environmental label, then the base label, then a label
// derived from a supplied score. Empty when the assessment carries no basis.
func (c *CVSSAssessment) Severity() string {
	if c == nil {
		return ""
	}
	if c.EnvironmentalSeverity != "" {
		return c.EnvironmentalSeverity
	}
	if c.BaseSeverity != "" {
		return c.BaseSeverity
	}
	if c.EnvironmentalScore != nil {
		return SeverityForScore(*c.EnvironmentalScore)
	}
	if c.BaseScore != nil {
		return SeverityForScore(*c.BaseScore)
	}
	return ""
}

// Problems validates vectors and scores. Missing scores/labels are fine: the
// vector alone is a valid assessment.
func (c *CVSSAssessment) Problems() []string {
	if c == nil {
		return nil
	}
	var out []string
	if strings.TrimSpace(c.Vector) == "" {
		out = append(out, "CVSS v4.0 base vector is required")
	} else if _, err := ParseCVSSv4(c.Vector); err != nil {
		out = append(out, err.Error())
	}
	if strings.TrimSpace(c.EnvironmentalVector) != "" {
		if _, err := ParseCVSSv4(c.EnvironmentalVector); err != nil {
			out = append(out, "environmental: "+err.Error())
		}
	}
	for _, s := range []struct {
		label string
		score *float64
	}{{"base", c.BaseScore}, {"environmental", c.EnvironmentalScore}} {
		if s.score != nil && (*s.score < 0 || *s.score > 10) {
			out = append(out, fmt.Sprintf("CVSS %s score %.1f is outside 0..10", s.label, *s.score))
		}
	}
	sort.Strings(out)
	return out
}

// SeverityForScore maps a CVSS v4.0 score to its standard severity band.
func SeverityForScore(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0:
		return "low"
	default:
		return "none"
	}
}

func scoreString(score *float64) string {
	if score == nil {
		return ""
	}
	return strconv.FormatFloat(*score, 'f', 1, 64)
}
