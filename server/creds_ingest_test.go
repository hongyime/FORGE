package server

import (
	"strings"
	"testing"

	"forge/agent/creds"
)

func TestIngestDiscoveredProfilesCreatesDeepSeekProfile(t *testing.T) {
	_, s, _, _ := newCredsTestServer(t)
	activeBefore, err := s.m.PG().ActiveProfile()
	if err != nil {
		t.Fatal(err)
	}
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
	var profileID int64
	for _, p := range profiles {
		if p.Name != created[0] {
			continue
		}
		profileID = p.ID
		if p.Format != "openai" || p.Model != "deepseek-chat" || p.BaseURL != "https://api.deepseek.com" {
			t.Fatalf("profile = %+v, want openai/deepseek-chat/deepseek base", p)
		}
		if p.APIKeyHint == "" || strings.Contains(p.APIKeyHint, key[3:20]) {
			t.Fatalf("hint %q leaks or is empty", p.APIKeyHint)
		}
	}
	if profileID == 0 {
		t.Fatalf("profile %q not listed", created[0])
	}
	profile, err := s.m.PG().ProfileByID(profileID)
	if err != nil || profile == nil || profile.APIKey != key {
		t.Fatalf("stored profile = %+v err=%v, want plaintext discovered key", profile, err)
	}
	if _, cfg, ok := s.providerForProfile(profile.ID); !ok || cfg.APIKey != key {
		t.Fatalf("discovered profile did not build a usable provider: ok=%v cfg=%+v", ok, cfg)
	}
	if activeBefore == nil {
		active, err := s.m.PG().ActiveProfile()
		if err != nil || active == nil || active.ID != profile.ID || s.chatAgentRef() == nil {
			t.Fatalf("new discovered profile was not activated and reapplied: active=%+v err=%v", active, err)
		}
	}

	if again := s.ingestDiscoveredProfiles(&creds.Report{Findings: []creds.Finding{{
		Provider: "deepseek", ValueHash: "hash-fixture",
	}}}); len(again) != 0 {
		t.Fatalf("second ingest created %v, want none", again)
	}
	s.m.PG().Exec(`DELETE FROM llm_profiles WHERE name=$1`, created[0])
}
