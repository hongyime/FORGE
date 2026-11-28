package report

import (
	"strings"
	"testing"
	"time"

	"forge/db"
)

var (
	testTime = time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	shaA     = strings.Repeat("a", 64)
	shaB     = strings.Repeat("b", 64)
	shaC     = strings.Repeat("c", 64)
	shaD     = strings.Repeat("d", 64)
	shaE     = strings.Repeat("e", 64)
)

func floatPtr(v float64) *float64 { return &v }

func completeFinding() Finding {
	return Finding{
		ID:       "F-1",
		Title:    "Authentication bypass",
		Severity: "critical",
		Asset:    "https://target.example/login",
		Summary:  "A crafted header bypasses authentication.",
		Evidence: "POST /login -> 200 with admin session",
		PoC: &PoC{
			CleanState: "Fresh unauthenticated browser session, no cookies.",
			Request:    "curl -s -H 'X-Admin: 1' https://target.example/login",
			Before:     "GET /admin -> 302 /login",
			After:      "GET /admin -> 200 admin dashboard",
		},
		Artifacts: []EvidenceArtifact{
			{Kind: "transcript", Path: "http/login.har", SHA256: shaA, Size: 1200, CapturedAt: testTime},
			{Kind: "output", Path: "logs/admin.txt", SHA256: shaB, Size: 64, CapturedAt: testTime},
		},
		Custody: []CustodyEntry{
			{At: testTime, Actor: "worker-1", Action: "captured", ArtifactSHA256: shaA},
			{At: testTime, Actor: "reporter", Action: "hashed", ArtifactSHA256: shaB},
		},
		Verification: Verification{
			ReRun:           &ControlRun{At: testTime, ArtifactSHA256: shaC, Reproduced: true},
			NegativeControl: &ControlRun{At: testTime, ArtifactSHA256: shaD, Blocked: true},
		},
		CVSS: &CVSSAssessment{
			Vector:       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
			BaseScore:    floatPtr(9.3),
			BaseSeverity: "critical",
		},
	}
}

func TestReportGeneratorCompletePoCPassesGate(t *testing.T) {
	doc := Generate(GeneratorInput{
		TaskID:      "task-34",
		Title:       "Assurance fixture",
		GeneratedAt: testTime,
		Findings:    []Finding{completeFinding()},
	})
	f := doc.Findings[0]
	if f.Status != FindingStatusConfirmed {
		t.Fatalf("status = %q, reasons = %v", f.Status, f.GateReasons)
	}
	if len(f.GateReasons) != 0 {
		t.Fatalf("unexpected gate reasons: %v", f.GateReasons)
	}
	md := RenderMarkdown(doc)
	for _, want := range []string{
		"**Status**: Confirmed",
		"**Proof of concept (clean state):**",
		"**Minimal request or command:**",
		"**Before:**",
		"**After:**",
		"**Evidence bundle:**",
		"**Chain of custody:**",
		"Independent re-run: reproduced=true",
		"Negative control: blocked=true",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
	if strings.Contains(md, "False-positive gate:") {
		t.Error("confirmed finding rendered gate failures")
	}
}

func TestReportGeneratorMissingPoCAndEvidenceFails(t *testing.T) {
	f := Finding{ID: "F-2", Title: "Unverified", Severity: "high"}
	doc := Generate(GeneratorInput{GeneratedAt: testTime, Findings: []Finding{f}})
	got := doc.Findings[0]
	if got.Status != FindingStatusUnconfirmed {
		t.Fatalf("status = %q, want unconfirmed", got.Status)
	}
	for _, want := range []string{
		"clean-state reproduction steps are required",
		"the minimal request or command is required",
		"before evidence is required",
		"after evidence is required",
		"no evidence artifacts recorded",
		"independent re-run is not recorded",
		"negative control is not recorded",
	} {
		if !contains(got.GateReasons, want) {
			t.Errorf("gate reasons missing %q: %v", want, got.GateReasons)
		}
	}
}

func TestReportGeneratorNegativeControlAbsentIsUnconfirmed(t *testing.T) {
	f := completeFinding()
	f.Verification.NegativeControl = nil
	doc := Generate(GeneratorInput{GeneratedAt: testTime, Findings: []Finding{f}})
	got := doc.Findings[0]
	if got.Status != FindingStatusUnconfirmed {
		t.Fatalf("status = %q, want unconfirmed", got.Status)
	}
	if !contains(got.GateReasons, "negative control is not recorded") {
		t.Fatalf("missing negative-control reason: %v", got.GateReasons)
	}
}

func TestReportGeneratorCVSSv4VectorAndEnvironmental(t *testing.T) {
	base := "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	m, err := ParseCVSSv4(base)
	if err != nil {
		t.Fatalf("parse base: %v", err)
	}
	if got := m.BaseMetric("AV"); got != "N" {
		t.Errorf("AV = %q, want N", got)
	}
	env, err := ParseCVSSv4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MAV:P/MVC:N/MVI:N/MVA:N")
	if err != nil {
		t.Fatalf("parse environmental: %v", err)
	}
	if got := env.Effective("AV"); got != "P" {
		t.Errorf("effective AV = %q, want environmental P override", got)
	}
	if overrides := env.Overrides(); !contains(overrides, "MAV") {
		t.Errorf("overrides = %v, want MAV", overrides)
	}
	if _, err := ParseCVSSv4("CVSS:4.0/AV:Z"); err == nil {
		t.Error("invalid AV value parsed without error")
	}

	f := completeFinding()
	f.CVSS.EnvironmentalVector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MAV:P/MVC:N/MVI:N/MVA:N"
	f.CVSS.EnvironmentalScore = floatPtr(6.9)
	f.CVSS.EnvironmentalSeverity = "medium"
	doc := Generate(GeneratorInput{GeneratedAt: testTime, Findings: []Finding{f}})
	md := RenderMarkdown(doc)
	for _, want := range []string{
		"**CVSS v4.0**: `" + base + "` (base 9.3 Critical)",
		"CVSS v4.0 environmental",
		"(score 6.9 Medium)",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
}

type fixtureIntel map[string]ThreatIntel

func (f fixtureIntel) Lookup(cve string) (ThreatIntel, bool) {
	t, ok := f[cve]
	return t, ok
}

func TestReportGeneratorEPSSKEVContext(t *testing.T) {
	f := completeFinding()
	f.CVE = "CVE-2026-0001"
	doc := Generate(GeneratorInput{
		GeneratedAt: testTime,
		Findings:    []Finding{f},
		ThreatIntel: fixtureIntel{"CVE-2026-0001": {
			CVE: "CVE-2026-0001", EPSS: 0.912, Percentile: 0.95,
			KEV: true, KEVDueDate: "2026-11-20", Source: "fixture",
		}},
	})
	md := RenderMarkdown(doc)
	for _, want := range []string{
		"**EPSS (CVE-2026-0001)**: 0.912 (percentile 0.95)",
		"**CISA KEV**: listed (due 2026-11-20)",
		"**Threat intel source**: fixture",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
}

func TestReportGeneratorGoalMetAndNotMet(t *testing.T) {
	objective := db.Objective{Kind: db.ObjectiveKindConfirmedSeverityPerAsset, MinSeverity: db.SeverityHigh, PerAsset: 1}
	met := Generate(GeneratorInput{
		GeneratedAt:     testTime,
		Objective:       &objective,
		ObjectiveResult: &db.ObjectiveResult{Met: true, Reason: "all 2 assets have at least 1 confirmed high-or-higher finding(s)"},
	})
	mdMet := RenderMarkdown(met)
	for _, want := range []string{"## Goal", "- **Verdict**: MET", "all 2 assets"} {
		if !strings.Contains(mdMet, want) {
			t.Errorf("met report missing %q", want)
		}
	}
	notMet := Generate(GeneratorInput{
		GeneratedAt:     testTime,
		Objective:       &objective,
		ObjectiveResult: &db.ObjectiveResult{Met: false, Reason: "asset 4 has 0 confirmed high-or-higher findings; need 1"},
	})
	mdNotMet := RenderMarkdown(notMet)
	for _, want := range []string{"- **Verdict**: NOT MET", "asset 4 has 0 confirmed"} {
		if !strings.Contains(mdNotMet, want) {
			t.Errorf("not-met report missing %q", want)
		}
	}
}

func TestReportGeneratorMasksCredentialValues(t *testing.T) {
	f := completeFinding()
	f.Evidence = "login response leaked password=SuperSecret123!"
	f.PoC.Request = "curl -H 'Authorization: Bearer sk-live-ABCDEF123456' https://target.example/login"
	f.PoC.After = "session_token=abcdef0123456789"
	doc := Generate(GeneratorInput{GeneratedAt: testTime, Findings: []Finding{f}})
	md := RenderMarkdown(doc)
	for _, raw := range []string{"SuperSecret123!", "sk-live-ABCDEF123456", "abcdef0123456789"} {
		if strings.Contains(md, raw) {
			t.Errorf("report leaked raw secret %q", raw)
		}
	}
	for _, want := range []string{"Supe...123! (len=15)", "...3456 (len=", "...6789 (len="} {
		if !strings.Contains(md, want) {
			t.Errorf("report missing masked form %q:\n%s", want, md)
		}
	}
}

func contains(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}
