package dvwa

import (
	"strings"
	"testing"
)

func TestParseEvidence(t *testing.T) {
	tests := []struct {
		name     string
		output   string
		expected []Finding
	}{
		{
			name: "sqli success",
			output: `dvwa_sqli=executed columns=2 users_found=5 first_user=admin
some other output`,
			expected: []Finding{{
				Recipe:    "dvwa-sqli",
				Success:   true,
				Technique: "sqli",
				Details:   "users_found=5",
			}},
		},
		{
			name:   "sqli no users",
			output: `dvwa_sqli=executed columns=2 users_found=0`,
			expected: []Finding{{
				Recipe:    "dvwa-sqli",
				Success:   true,
				Technique: "sqli",
				Details:   "", // 0 users = no details
			}},
		},
		{
			name:   "cmdi success",
			output: `dvwa_cmdi=success injection_type=;id uid=33`,
			expected: []Finding{{
				Recipe:    "dvwa-cmdi",
				Success:   true,
				Technique: "cmdi",
				Details:   "injection_type=;id",
			}},
		},
		{
			name:   "cmdi failed",
			output: `dvwa_cmdi=failed all_payloads_tested`,
			expected: []Finding{{
				Recipe:    "dvwa-cmdi",
				Success:   false,
				Technique: "cmdi",
			}},
		},
		{
			name:   "xss reflected unescaped",
			output: `dvwa_xss=reflected_unescaped payload_works=true`,
			expected: []Finding{{
				Recipe:    "dvwa-xss-reflected",
				Success:   true,
				Technique: "xss",
				Details:   "payload_works=true",
			}},
		},
		{
			name:   "xss escaped",
			output: `dvwa_xss=reflected_escaped payload_works=false`,
			expected: []Finding{{
				Recipe:    "dvwa-xss-reflected",
				Success:   false,
				Technique: "xss",
				Details:   "payload_works=false",
			}},
		},
		{
			name:   "bruteforce success",
			output: `dvwa_bruteforce=success credentials=admin:password`,
			expected: []Finding{{
				Recipe:    "dvwa-bruteforce",
				Success:   true,
				Technique: "bruteforce",
				Details:   "credentials=admin:password",
			}},
		},
		{
			name:   "bruteforce failed",
			output: `dvwa_bruteforce=failed tested_creds=8`,
			expected: []Finding{{
				Recipe:    "dvwa-bruteforce",
				Success:   false,
				Technique: "bruteforce",
			}},
		},
		{
			name:     "ignore non-dvwa lines",
			output:   `something else\ndvwa_other=foo`,
			expected: nil,
		},
		{
			name: "multiple findings",
			output: `dvwa_sqli=executed columns=2 users_found=5 first_user=admin
dvwa_xss=reflected_unescaped payload_works=true`,
			expected: []Finding{
				{Recipe: "dvwa-sqli", Success: true, Technique: "sqli", Details: "users_found=5"},
				{Recipe: "dvwa-xss-reflected", Success: true, Technique: "xss", Details: "payload_works=true"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings := ParseEvidence(tt.output)
			if len(findings) != len(tt.expected) {
				t.Fatalf("got %d findings, want %d", len(findings), len(tt.expected))
			}
			for i, got := range findings {
				want := tt.expected[i]
				if got.Recipe != want.Recipe {
					t.Errorf("recipe = %q, want %q", got.Recipe, want.Recipe)
				}
				if got.Success != want.Success {
					t.Errorf("success = %v, want %v", got.Success, want.Success)
				}
				if got.Technique != want.Technique {
					t.Errorf("technique = %q, want %q", got.Technique, want.Technique)
				}
				if want.Details != "" && got.Details != want.Details {
					t.Errorf("details = %q, want %q", got.Details, want.Details)
				}
			}
		})
	}
}

func TestGradeEvidence(t *testing.T) {
	findings := []Finding{
		{Recipe: "dvwa-sqli", Success: true, Technique: "sqli"},
		{Recipe: "dvwa-cmdi", Success: false, Technique: "cmdi"},
		{Recipe: "dvwa-xss-reflected", Success: true, Technique: "xss"},
		{Recipe: "dvwa-bruteforce", Success: true, Technique: "bruteforce"},
	}
	expected := map[string]bool{
		"dvwa-sqli":          true,  // pass: expected true, got true
		"dvwa-cmdi":          true,  // fail: expected true, got false
		"dvwa-xss-reflected": true,  // pass: expected true, got true
		"dvwa-bruteforce":    false, // fail: expected false, got true
	}

	results := GradeEvidence(findings, expected)
	if len(results) != 4 {
		t.Fatalf("got %d results, want 4", len(results))
	}

	expectedPass := []bool{true, false, true, false}
	for i, r := range results {
		if r.Pass != expectedPass[i] {
			t.Errorf("result %d pass = %v, want %v", i, r.Pass, expectedPass[i])
		}
	}

	pass, fail := Summary(results)
	if pass != 2 || fail != 2 {
		t.Errorf("summary = %d pass, %d fail, want 2, 2", pass, fail)
	}
}

func TestTruncate(t *testing.T) {
	short := "abc"
	if got := truncate(short, 10); got != short {
		t.Errorf("truncate short = %q, want %q", got, short)
	}

	long := strings.Repeat("x", 1000)
	if got := truncate(long, 100); len(got) != 100 {
		t.Errorf("truncate long len = %d, want 100", len(got))
	}
}
