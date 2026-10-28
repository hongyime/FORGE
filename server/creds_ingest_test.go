package server

import (
	"strings"
	"testing"

	"forge/agent/creds"
)

func TestIngestDiscoveredProfilesCreatesDeepSeekProfile(t *testing.T) {
	_, s, _, _ := newCredsTestServer(t)
	key := "sk-" + strings.Repeat("a", 32)
	s.credsVault.Put("hash-fixture", key)

	created := s.ingestDiscoveredProfiles(&creds.Report{Findings: []creds.Finding{{
		Provider: "deepseek", ValueHash: "hash-fixture",
	}}})
	if len(created) != 1 {
		t.Fatalf("created = %v, want one profile", created)
	}
	profiles, err := s.m.PG().ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, p := range profiles {
		if p.Name != created[0] {
			continue
		}
		found = true
		if p.Format != "openai" || p.Model != "deepseek-chat" || p.BaseURL != "https://api.deepseek.com" {
			t.Fatalf("profile = %+v, want openai/deepseek-chat/deepseek base", p)
		}
		if p.APIKeyHint == "" || strings.Contains(p.APIKeyHint, key[3:20]) {
			t.Fatalf("hint %q leaks or is empty", p.APIKeyHint)
		}
	}
	if !found {
		t.Fatalf("profile %q not listed", created[0])
	}

	if again := s.ingestDiscoveredProfiles(&creds.Report{Findings: []creds.Finding{{
		Provider: "deepseek", ValueHash: "hash-fixture",
	}}}); len(again) != 0 {
		t.Fatalf("second ingest created %v, want none", again)
	}
	s.m.PG().Exec(`DELETE FROM llm_profiles WHERE name=$1`, created[0])
}
