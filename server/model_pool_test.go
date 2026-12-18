package server

import (
	"context"
	"testing"

	"forge/agent/cli"
	"forge/db"
)

func TestCLIModelPoolsSeedsOpenCodeFreeModels(t *testing.T) {
	m, s, _, _ := newCredsTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	id, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: uniqueProfileName("opencode-pool"), Kind: "cli", CLIAdapter: "opencode",
		CredentialSourceRef: "opencode-main", Model: "opencode/big-pickle",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(id) })
	profiles, err := m.pg.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	rows := []cli.Discovery{{Name: "opencode", Models: []string{"opencode/a-free", "opencode/b-paid", "opencode/b-free"}}}

	pools := s.cliModelPools(context.Background(), rows, profiles)
	var got []string
	for _, pool := range pools {
		if pool["profile_id"] != id {
			continue
		}
		for _, e := range pool["models"].([]db.ModelPoolEntry) {
			got = append(got, e.Model)
		}
	}
	if len(got) != 2 || got[0] != "opencode/a-free" || got[1] != "opencode/b-free" {
		t.Fatalf("pool models = %v, want exactly the two free models", got)
	}
	again := s.cliModelPools(context.Background(), rows, profiles)
	for _, pool := range again {
		if pool["profile_id"] == id && len(pool["models"].([]db.ModelPoolEntry)) != 2 {
			t.Fatalf("second sync changed the pool: %+v", pool)
		}
	}
}
