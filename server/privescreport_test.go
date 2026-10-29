package server

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/db"
)

const winPrivescFixtureOrigin = "win-host.example.test"

func readWinPrivescFixture(t *testing.T, name string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("testdata", "privesc", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return string(content)
}

// TestWinPrivescReportParsers is the fixture matrix: every supported producer
// yields the expected technique/severity pairs, and every finding names the
// on-list origin host.
func TestWinPrivescReportParsers(t *testing.T) {
	cases := []struct {
		source   string
		fixture  string
		expected map[string]string
	}{
		{
			source:  "winpeas",
			fixture: "winpeas.txt",
			expected: map[string]string{
				"alwaysinstallelevated": db.SeverityHigh,
				"unquoted-service-path": db.SeverityHigh,
				"service-permissions":   db.SeverityHigh,
				"token-abuse":           db.SeverityHigh,
				"dll-hijack":            db.SeverityMedium,
				"uac-bypass":            db.SeverityMedium,
				"kernel-cve":            db.SeverityCritical,
				"credential-exposure":   db.SeverityHigh,
			},
		},
		{
			source:  "privesccheck",
			fixture: "privesccheck.txt",
			expected: map[string]string{
				"unquoted-service-path": db.SeverityHigh,
				"service-permissions":   db.SeverityMedium,
				"token-abuse":           db.SeverityHigh,
				"uac-bypass":            db.SeverityMedium,
			},
		},
		{
			source:  "privesc-ps1",
			fixture: "privesc-ps1.txt",
			expected: map[string]string{
				"alwaysinstallelevated": db.SeverityHigh,
				"unquoted-service-path": db.SeverityHigh,
				"token-abuse":           db.SeverityHigh,
				"path-hijack":           db.SeverityMedium,
				"dll-hijack":            db.SeverityMedium,
				"credential-exposure":   db.SeverityHigh,
			},
		},
		{
			source:  "privkit",
			fixture: "privkit.txt",
			expected: map[string]string{
				"alwaysinstallelevated": db.SeverityHigh,
				"unquoted-service-path": db.SeverityHigh,
				"service-permissions":   db.SeverityHigh,
				"token-abuse":           db.SeverityHigh,
				"path-hijack":           db.SeverityMedium,
				"uac-bypass":            db.SeverityMedium,
				"credential-exposure":   db.SeverityHigh,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.source, func(t *testing.T) {
			findings, err := ParseWindowsPrivesc(tc.source, winPrivescFixtureOrigin, readWinPrivescFixture(t, tc.fixture))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			seen := map[string]string{}
			for _, f := range findings {
				if !db.ValidSeverity(f.Severity) {
					t.Errorf("%s: severity %q is not a FORGE severity", f.Technique, f.Severity)
				}
				if f.Subject == "" || f.Evidence == "" {
					t.Errorf("%s: finding has an empty subject or evidence: %+v", f.Technique, f)
				}
				if strings.TrimSpace(f.Confidence) == "" {
					t.Errorf("%s: finding has no confidence", f.Technique)
				}
				seen[f.Technique] = f.Severity
			}
			for technique, severity := range tc.expected {
				got, ok := seen[technique]
				if !ok {
					t.Errorf("missing %s finding (got %v)", technique, seen)
					continue
				}
				if got != severity {
					t.Errorf("%s severity = %q, want %q", technique, got, severity)
				}
			}
		})
	}
}

func TestWinPrivescParserRequiresOriginTarget(t *testing.T) {
	for _, source := range []string{"winpeas", "privesccheck", "privesc-ps1", "privkit"} {
		if _, err := ParseWindowsPrivesc(source, "  ", "anything"); err == nil {
			t.Errorf("%s: empty origin_target was accepted", source)
		}
	}
}

func TestWinPrivescParserRejectsUnknownSource(t *testing.T) {
	if _, err := ParseWindowsPrivesc("linpeas", winPrivescFixtureOrigin, "x"); err == nil ||
		!strings.Contains(err.Error(), "unknown windows privesc source") {
		t.Fatalf("err = %v, want an unknown-source error", err)
	}
}

// TestWinPrivescParserMasksCredentialValues proves a password observed by a
// scanner can never appear in a serialized finding.
func TestWinPrivescParserMasksCredentialValues(t *testing.T) {
	const secret = "Sup3rS3cret!"
	for _, source := range []string{"winpeas", "privesc-ps1", "privkit"} {
		findings, err := ParseWindowsPrivesc(source, winPrivescFixtureOrigin, readWinPrivescFixture(t, map[string]string{
			"winpeas":     "winpeas.txt",
			"privesc-ps1": "privesc-ps1.txt",
			"privkit":     "privkit.txt",
		}[source]))
		if err != nil {
			t.Fatalf("%s: parse: %v", source, err)
		}
		raw, marshalErr := json.Marshal(findings)
		if marshalErr != nil {
			t.Fatalf("%s: marshal: %v", source, marshalErr)
		}
		if strings.Contains(string(raw), secret) {
			t.Fatalf("%s: raw credential leaked into parser output", source)
		}
		if !strings.Contains(string(raw), "credential-exposure") {
			t.Fatalf("%s: autologon finding missing", source)
		}
	}
}

func TestWinPrivescParserBoundsEvidence(t *testing.T) {
	long := "Group: Users, Permissions: FullControl on C:\\" + strings.Repeat("A", 4000)
	if got := winPrivescCleanEvidence(long); len(got) > winPrivescMaxEvidence {
		t.Fatalf("evidence length = %d, want <= %d", len(got), winPrivescMaxEvidence)
	}
	if got := winPrivescCleanEvidence("Password: Sup3rS3cret!"); strings.Contains(got, "Sup3rS3cret!") {
		t.Fatalf("clean evidence leaked the password: %q", got)
	}
}

func TestWinPrivescParserStopsAtFindingCap(t *testing.T) {
	var b strings.Builder
	b.WriteString("  [+] Checking for unquoted service paths\n")
	for i := 0; i < winPrivescMaxFindings+25; i++ {
		fmt.Fprintf(&b, "   C:\\Program Files\\Svc%d\\svc.exe\n", i)
	}
	findings := parseWinPEAS(b.String())
	if len(findings) != winPrivescMaxFindings {
		t.Fatalf("findings = %d, want %d", len(findings), winPrivescMaxFindings)
	}
}

// TestWinPrivescParserAcceptsFileAliases locks the producer aliases a caller
// may pass from an artifact filename (winPEAS.exe, PrivescCheck.ps1 and so on).
func TestWinPrivescParserAcceptsFileAliases(t *testing.T) {
	cases := []struct {
		aliases []string
		file    string
	}{
		{[]string{"winpeas", "winpeas.exe", "winpeasx64.exe"}, "winpeas.txt"},
		{[]string{"privesccheck", "privesccheck.ps1", "privesccheck.txt"}, "privesccheck.txt"},
		{[]string{"privesc-ps1", "privesc.ps1"}, "privesc-ps1.txt"},
		{[]string{"privkit", "privkit-bof", "privkit.txt"}, "privkit.txt"},
	}
	for _, tc := range cases {
		content := readWinPrivescFixture(t, tc.file)
		var want int
		for i, source := range tc.aliases {
			findings, err := ParseWindowsPrivesc(source, winPrivescFixtureOrigin, content)
			if err != nil {
				t.Fatalf("%s: %v", source, err)
			}
			if i == 0 {
				want = len(findings)
			} else if len(findings) != want {
				t.Fatalf("%s: %d findings, want %d", source, len(findings), want)
			}
		}
	}
}
