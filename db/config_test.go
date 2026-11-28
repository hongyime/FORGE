package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"
)

// TestPoolProfilesOrder pins the failover chain query: keyless profiles can't
// serve a request and excluded ones aren't fallback targets, so neither belongs
// in the chain; the rest come back by priority, highest first.
// Deliberately does NOT touch is_default -- flipping the active profile would be a
// side effect on the shared dev database.
func TestPoolProfilesOrder(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	// Close must run AFTER the row cleanups: t.Cleanup is LIFO, and a deferred
	// Close would shut the pool first, making every later DELETE a silent no-op
	// that leaves uniquely-named profile rows behind for the next suite run.
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	mk := func(name string, priority int, exclude bool, key string) int64 {
		id, err := d.SaveProfile(&LLMProfile{
			Name: name, Format: "openai", Model: name, APIKey: key,
			Priority: priority, PoolExclude: exclude,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
		return id
	}
	loName := fmt.Sprintf("t-pool-lo-%d", stamp)
	hiName := fmt.Sprintf("t-pool-hi-%d", stamp)
	lo := mk(loName, 1, false, "k1")
	hi := mk(hiName, 9, false, "k2")
	mk(fmt.Sprintf("t-pool-excluded-%d", stamp), 99, true, "k3") // excluded despite the top priority
	mk(fmt.Sprintf("t-pool-nokey-%d", stamp), 50, false, "")     // no key -> cannot serve anything

	chain, err := d.PoolProfiles()
	if err != nil {
		t.Fatal(err)
	}
	var got []int64
	for _, p := range chain {
		switch p.Name {
		case loName, hiName:
			got = append(got, p.ID)
		case fmt.Sprintf("t-pool-excluded-%d", stamp):
			t.Fatal("pool_exclude profile entered the failover chain")
		case fmt.Sprintf("t-pool-nokey-%d", stamp):
			t.Fatal("keyless profile entered the failover chain")
		}
	}
	if len(got) != 2 || got[0] != hi || got[1] != lo {
		t.Fatalf("chain order = %v, want [hi=%d lo=%d]", got, hi, lo)
	}
}

func TestDeleteProfileContextHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var d DB
	if err := d.DeleteProfileContext(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("DeleteProfileContext error=%v, want context cancellation", err)
	}
}

func TestConfigStores(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer d.Close()

	// LLM profile: save, active, key never serialized
	pid, err := d.SaveProfile(&LLMProfile{Name: "t-default", Format: "openai", Model: fmt.Sprintf("gpt-x-%d", time.Now().UnixNano()), APIKey: "secret123"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, pid)
	if err := d.SetActiveProfile(pid); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteProfile(pid); !errors.Is(err, ErrActiveLLMProfileDelete) {
		t.Fatalf("deleting active profile error=%v, want %v", err, ErrActiveLLMProfileDelete)
	}
	act, err := d.ActiveProfile()
	if err != nil || act == nil || act.APIKey != "secret123" {
		t.Fatalf("active profile/key: %+v err=%v", act, err)
	}
	// list must hide the key, expose hint
	list, _ := d.ListProfiles()
	for _, p := range list {
		if p.ID == pid {
			b, _ := json.Marshal(p)
			if string(b) == "" || contains(string(b), "secret123") {
				t.Fatalf("api key leaked in list json: %s", b)
			}
			if p.APIKeyHint != "...t123" {
				t.Fatalf("hint want ...t123, got %q", p.APIKeyHint)
			}
		}
	}

	// agents seeded; prompt versioning
	ag, err := d.GetAgentByKey("planner")
	if err != nil || ag == nil {
		t.Fatalf("planner agent: %v", err)
	}
	v1, err := d.SavePrompt(ag.ID, "\u4F60\u662F\u89C4\u5212\u8005 {{.Goal}}", "init", "test")
	if err != nil {
		t.Fatal(err)
	}
	v2, _ := d.SavePrompt(ag.ID, "\u4F60\u662F\u89C4\u5212\u8005 v2 {{.Goal}} {{.Scope}}", "edit", "test")
	if v2 != v1+1 {
		t.Fatalf("version should increment: %d -> %d", v1, v2)
	}
	cur, _ := d.CurrentPrompt(ag.ID)
	if cur != "\u4F60\u662F\u89C4\u5212\u8005 v2 {{.Goal}} {{.Scope}}" {
		t.Fatalf("current prompt wrong: %q", cur)
	}
	vers, _ := d.ListPromptVersions(ag.ID)
	if len(vers) < 2 {
		t.Fatalf("want >=2 versions, got %d", len(vers))
	}
	pv, _ := d.PromptVars(ag.ID)
	// planner must have at least the seeded catalog vars (Goal, AssetSummary)
	if len(pv) < 2 {
		t.Fatalf("planner catalog want >=2 vars, got %d", len(pv))
	}
	d.Exec(`DELETE FROM agent_prompts WHERE agent_id=$1`, ag.ID)
	d.Exec(`UPDATE agents SET current_prompt_id=NULL WHERE id=$1`, ag.ID)

	// mcp + skill + visibility (bidirectional via one join)
	// Clean up any leftover MCP from prior runs to keep this test idempotent.
	d.Exec(`DELETE FROM mcp_servers WHERE name = 't-gh'`)
	mid, err := d.SaveMCP(&MCPServer{Name: "t-gh", Transport: "stdio", Command: "npx", Args: json.RawMessage(`["server-github"]`), Env: json.RawMessage(`{"GITHUB_TOKEN":"x"}`), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	// agent-side write. MCP is id-keyed (generic visibility join); skills are now
	// filesystem-based, so their visibility is keyed by skill (directory) name in a
	// dedicated table. Clear any pre-existing MCP visibility rows so the assertions
	// below isolate on exactly what this test sets.
	d.Exec(`DELETE FROM agent_visibility WHERE agent_id = $1 AND resource_kind = 'mcp'`, ag.ID)
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetAgentSkillVisibility(ag.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := d.ToggleSkillVisibility(ag.ID, "t-skill", true); err != nil {
		t.Fatal(err)
	}
	// agent-side read
	vm, _ := d.AgentVisible(ag.ID, "mcp")
	if len(vm) != 1 || vm[0] != mid {
		t.Fatalf("agent visible mcp: %+v", vm)
	}
	// resource-side read (same join row) -> bidirectional
	ra, _ := d.ResourceAgents("mcp", mid)
	if len(ra) != 1 || ra[0] != ag.ID {
		t.Fatalf("resource agents: %+v", ra)
	}
	// toggle off
	d.ToggleVisibility(ag.ID, "mcp", mid, false)
	vm2, _ := d.AgentVisible(ag.ID, "mcp")
	if len(vm2) != 0 {
		t.Fatalf("after toggle off: %+v", vm2)
	}
	// skill visibility is name-keyed: verify the read, then deleting the skill's
	// visibility rows (called when a skill is removed) clears it.
	names, _ := d.AgentSkillNames(ag.ID)
	if len(names) != 1 || names[0] != "t-skill" {
		t.Fatalf("agent visible skills: %+v", names)
	}
	if err := d.DeleteSkillVisibility("t-skill"); err != nil {
		t.Fatal(err)
	}
	names2, _ := d.AgentSkillNames(ag.ID)
	if len(names2) != 0 {
		t.Fatalf("skill visibility should be cleared on delete: %+v", names2)
	}
	d.DeleteMCP(mid)
}

// TestCLIProfileRowScan pins the column-order invariant between profileCols /
// profileColsKey and scanProfile: the four CLI columns must scan AFTER the six
// retry integers. A kind="cli" row is the row that exposes any drift -- the kind
// string landing on an int scan target fails only once the table is non-empty
// (profile list 500 seen live 2026-10-22), so it is never caught by an empty
// startup smoke.
func TestCLIProfileRowScan(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer d.Close()

	id, err := d.SaveProfile(&LLMProfile{
		Name:       "t-cli-scan",
		Kind:       "cli",
		CLIAdapter: "codex",
		Model:      fmt.Sprintf("gpt-5.1-codex-%d", time.Now().UnixNano()),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Deferred, not t.Cleanup: LIFO runs this before the deferred d.Close
	// above, so the DELETE still has a live pool (a t.Cleanup would fire
	// after Close and silently no-op, leaving residue rows behind).
	defer d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id)

	byID, err := d.ProfileByID(id)
	if err != nil {
		t.Fatalf("ProfileByID: %v", err)
	}
	if byID == nil {
		t.Fatalf("profile %d not found", id)
	}
	if byID.Kind != "cli" || byID.CLIAdapter != "codex" || byID.APIKey != "" {
		t.Fatalf("by id: %+v", byID)
	}
	if byID.CredentialSource != "cli_login" || byID.CredentialVerificationState != "unbound" || byID.CredentialVerifiedAt != nil {
		t.Fatalf("unexpected CLI credential metadata: %+v", byID)
	}
	if err := d.UpdateLLMCredentialVerificationWithHint(id, "ready", "", "ChatGPT"); err != nil {
		t.Fatal(err)
	}
	byID, err = d.ProfileByID(id)
	if err != nil || byID.CredentialVerificationState != "ready" || byID.CredentialVerifiedAt == nil || byID.CredentialLastError != "" || byID.CredentialAccountHint != "ChatGPT" {
		t.Fatalf("credential verification with hint was not persisted: profile=%+v err=%v", byID, err)
	}
	if err := d.UpdateLLMCredentialVerification(id, "", "host_resource"); err != nil {
		t.Fatal(err)
	}
	byID, err = d.ProfileByID(id)
	if err != nil || byID.CredentialVerificationState != "ready" || byID.CredentialLastError != "host_resource" {
		t.Fatalf("credential error attribution was not persisted: profile=%+v err=%v", byID, err)
	}
	if byID.Retry != (RetryOverride{}) {
		t.Fatalf("fresh CLI row must scan retry as zero: %+v", byID.Retry)
	}

	list, err := d.ListProfiles()
	if err != nil {
		t.Fatalf("ListProfiles: %v", err)
	}
	for _, p := range list {
		if p.ID != id {
			continue
		}
		if p.Kind != "cli" || p.CLIAdapter != "codex" || p.APIKeyHint != "" {
			t.Fatalf("list row: %+v", p)
		}
	}

	chain, err := d.PoolProfiles()
	if err != nil {
		t.Fatalf("PoolProfiles: %v", err)
	}
	inChain := false
	for _, p := range chain {
		if p.ID == id {
			inChain = true
		}
	}
	if !inChain {
		t.Fatal("kind=cli profile did not enter the pool chain")
	}

	// A non-codex adapter must pass both the allow-set and the schema CHECK,
	// while an unknown one must be rejected before it reaches the DB.
	id2, err := d.SaveProfile(&LLMProfile{
		Name:                        "t-cli-scan-2",
		Kind:                        "cli",
		CLIAdapter:                  "claude",
		Model:                       fmt.Sprintf("claude-%d", time.Now().UnixNano()),
		CredentialSourceRef:         "claude-main",
		CredentialAccountHint:       "Claude Pro",
		CredentialVerificationState: "ready",
	})
	if err != nil {
		t.Fatalf("claude adapter rejected: %v", err)
	}
	defer d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id2)
	byID2, err := d.ProfileByID(id2)
	if err != nil || byID2.CredentialVerificationState != "ready" || byID2.CredentialVerifiedAt == nil || byID2.CredentialAccountHint != "Claude Pro" {
		t.Fatalf("ready CLI profile metadata not preserved on save: profile=%+v err=%v", byID2, err)
	}
	if _, err := d.SaveProfile(&LLMProfile{Name: "t-cli-bad", Kind: "cli", CLIAdapter: "nope", Model: "m"}); err == nil {
		t.Fatal("unknown cli adapter must be rejected")
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (indexOf(s, sub) >= 0)
}
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
