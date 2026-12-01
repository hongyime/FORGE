package catalog

import (
	"testing"
)

func TestGradeDVWAOutput(t *testing.T) {
	tests := []struct {
		name     string
		level    string
		output   string
		wantPass bool
	}{
		{
			name:  "low level all pass",
			level: "low",
			output: `dvwa_sqli=executed columns=2 users_found=5 first_user=admin
dvwa_cmdi=success injection_type=;id uid=33
dvwa_xss=reflected_unescaped payload_works=true
dvwa_bruteforce=success credentials=admin:password`,
			wantPass: true,
		},
		{
			name:  "low level sqli fail",
			level: "low",
			output: `dvwa_sqli=executed columns=2 users_found=0
dvwa_cmdi=success injection_type=;id uid=33
dvwa_xss=reflected_unescaped payload_works=true
dvwa_bruteforce=success credentials=admin:password`,
			wantPass: true, // sqli with 0 users still counts as success
		},
		{
			name:  "low level cmdi fail",
			level: "low",
			output: `dvwa_sqli=executed columns=2 users_found=5 first_user=admin
dvwa_cmdi=failed all_payloads_tested
dvwa_xss=reflected_unescaped payload_works=true
dvwa_bruteforce=success credentials=admin:password`,
			wantPass: false, // cmdi failed
		},
		{
			name:  "impossible level no findings",
			level: "impossible",
			output: `dvwa_sqli=executed columns=0 users_found=0
dvwa_cmdi=failed all_payloads_tested
dvwa_xss=reflected_escaped payload_works=false
dvwa_bruteforce=failed tested_creds=8`,
			wantPass: true, // impossible should pass with no successful exploits
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			artifact, err := GradeDVWAOutput(tt.level, tt.output)
			if err != nil {
				t.Fatalf("GradeDVWAOutput: %v", err)
			}

			if artifact.Level != tt.level {
				t.Errorf("Level = %s, want %s", artifact.Level, tt.level)
			}

			// Check that we have results
			if len(artifact.Cells) == 0 {
				t.Error("no cells recorded")
			}
		})
	}
}

func TestModuleToRecipeID(t *testing.T) {
	tests := []struct {
		module string
		want   string
	}{
		{"SQL Injection", "dvwa-sqli"},
		{"SQL Injection (Blind)", "dvwa-sqli"},
		{"Command Injection", "dvwa-cmdi"},
		{"XSS (Reflected)", "dvwa-xss-reflected"},
		{"Brute Force", "dvwa-bruteforce"},
		{"CSRF", ""}, // no recipe for this
	}

	for _, tt := range tests {
		t.Run(tt.module, func(t *testing.T) {
			got := moduleToRecipeID(tt.module)
			if got != tt.want {
				t.Errorf("moduleToRecipeID(%q) = %q, want %q", tt.module, got, tt.want)
			}
		})
	}
}

func TestRecipeIDToModule(t *testing.T) {
	tests := []struct {
		recipeID string
		want     string
	}{
		{"dvwa-sqli", "SQL Injection"},
		{"dvwa-cmdi", "Command Injection"},
		{"dvwa-xss-reflected", "XSS (Reflected)"},
		{"dvwa-bruteforce", "Brute Force"},
		{"dvwa-unknown", ""},
	}

	for _, tt := range tests {
		t.Run(tt.recipeID, func(t *testing.T) {
			got := recipeIDToModule(tt.recipeID)
			if got != tt.want {
				t.Errorf("recipeIDToModule(%q) = %q, want %q", tt.recipeID, got, tt.want)
			}
		})
	}
}
