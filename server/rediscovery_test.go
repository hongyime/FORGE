package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/agent/recipes"
	"forge/db"
)

const rediscoveryCRTShYAML = `id: crtsh-subdomain-discovery
notes: "Rediscovery fixture for {domain}."
steps:
  - tool: bash
    params:
      command: 'curl -sS "https://crt.sh/?q=%25.{domain}&output=json"'
    needs_llm: false
    timeout_seconds: 5
    continue_on_error: true
    transport: proxy
`

const rediscoveryTLSYAML = `id: tls-san-expansion
notes: "Rediscovery TLS fixture for {host}."
steps:
  - tool: bash
    params:
      command: 'openssl s_client -connect {host}:443'
    needs_llm: false
    timeout_seconds: 5
    continue_on_error: true
    transport: proxy
`

func rediscoveryFixture(t *testing.T, root string) (*Server, *Manager, string) {
	t.Helper()
	allowFeedTestTargets(t)
	s, m := newCreationTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	dnsSet := writeTypedRecipePack(t, "dns-intel-recipes", rediscoveryCRTShYAML)
	webSet := writeTypedRecipePack(t, "web-discovery-recipes", rediscoveryTLSYAML)
	s.engine.recipeSetFn = func(skill string) (*recipes.Set, error) {
		switch skill {
		case "dns-intel-recipes":
			return dnsSet, nil
		case "web-discovery-recipes":
			return webSet, nil
		}
		return nil, os.ErrNotExist
	}
	feedPath := filepath.Join(t.TempDir(), "targets.txt")
	t.Setenv(feedEnv, feedPath)
	t.Setenv(campaignEnabledEnv, "")
	t.Setenv(rediscoveryIntervalEnv, "")
	s.rediscoveryTasksFn = func() ([]*db.Task, error) {
		return []*db.Task{{ID: 1, Goal: root, Status: "done"}}, nil
	}
	return s, m, feedPath
}

func feedTargetList(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

func TestRediscoveryEnqueuesNewSubdomains(t *testing.T) {
	root := uniqueLeaseTarget("rediscover")
	known := "known." + root
	newHost := "new." + root
	s, m, feedPath := rediscoveryFixture(t, root)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM target_leases WHERE target = ANY($1)`, []string{known, newHost})
		_, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, rediscoveryCursorKey(root))
	})
	if _, err := m.pg.ClaimTargetLease(known, "subdomain"); err != nil {
		t.Fatal(err)
	}
	calls := &typedEnumToolCalls{out: func(cmd string) string {
		if strings.HasPrefix(cmd, "curl") {
			return known + "\n" + newHost + "\n"
		}
		return ""
	}}
	s.rediscoveryInvokerFn = func(context.Context) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}

	scanned, err := s.rediscoveryTick(context.Background())
	if err != nil || scanned != 1 {
		t.Fatalf("scanned=%d err=%v, want 1", scanned, err)
	}
	targets := feedTargetList(t, feedPath)
	if len(targets) != 1 || targets[0] != newHost {
		t.Fatalf("feed targets = %v, want only the new host %q", targets, newHost)
	}
	cursor, err := m.pg.GetSchedState(rediscoveryCursorKey(root))
	if err != nil || strings.TrimSpace(cursor) == "" {
		t.Fatalf("cursor = %q err=%v, want persisted", cursor, err)
	}
	t.Logf("scanned=%d feed=%v cursor=%s", scanned, targets, cursor)
}

func TestRediscoverySkipsDeadLetteredRoot(t *testing.T) {
	root := uniqueLeaseTarget("rediscover-dead")
	s, m, feedPath := rediscoveryFixture(t, root)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, targetFailureKey("root_domain", root))
		_, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, rediscoveryCursorKey(root))
	})
	for i := 0; i < targetFailureLimit; i++ {
		if err := m.recordTargetFailure("root_domain", root); err != nil {
			t.Fatal(err)
		}
	}
	invoked := false
	s.rediscoveryInvokerFn = func(context.Context) (recipes.ToolInvoker, func()) {
		invoked = true
		return (&typedEnumToolCalls{}).invoker(t), func() {}
	}

	scanned, err := s.rediscoveryTick(context.Background())
	if err != nil || scanned != 0 {
		t.Fatalf("scanned=%d err=%v, want the dead-lettered root skipped", scanned, err)
	}
	if invoked {
		t.Fatal("dead-lettered root still ran the recipes")
	}
	if targets := feedTargetList(t, feedPath); len(targets) != 0 {
		t.Fatalf("feed targets = %v, want none", targets)
	}
	if cursor, _ := m.pg.GetSchedState(rediscoveryCursorKey(root)); cursor != "" {
		t.Fatalf("dead-lettered root wrote a cursor: %q", cursor)
	}
}

func TestRediscoveryRespectsCooldown(t *testing.T) {
	root := uniqueLeaseTarget("rediscover-cool")
	s, m, feedPath := rediscoveryFixture(t, root)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, rediscoveryCursorKey(root))
	})
	calls := &typedEnumToolCalls{out: func(string) string { return "" }}
	s.rediscoveryInvokerFn = func(context.Context) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}
	if scanned, err := s.rediscoveryTick(context.Background()); err != nil || scanned != 1 {
		t.Fatalf("first scan=%d err=%v, want 1", scanned, err)
	}
	if scanned, err := s.rediscoveryTick(context.Background()); err != nil || scanned != 0 {
		t.Fatalf("second scan=%d err=%v, want 0 inside the cooldown", scanned, err)
	}
	if targets := feedTargetList(t, feedPath); len(targets) != 0 {
		t.Fatalf("feed targets = %v, want none", targets)
	}
}

func TestRediscoveryStopsWhenCampaignDisabled(t *testing.T) {
	root := uniqueLeaseTarget("rediscover-off")
	s, m, feedPath := rediscoveryFixture(t, root)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingCampaignEnabled)
		_, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, rediscoveryCursorKey(root))
	})
	if err := m.pg.SetBool(settingCampaignEnabled, false); err != nil {
		t.Fatal(err)
	}
	invoked := false
	s.rediscoveryInvokerFn = func(context.Context) (recipes.ToolInvoker, func()) {
		invoked = true
		return (&typedEnumToolCalls{}).invoker(t), func() {}
	}
	scanned, err := s.rediscoveryTick(context.Background())
	if err != nil || scanned != 0 {
		t.Fatalf("scanned=%d err=%v, want 0 while the campaign is off", scanned, err)
	}
	if invoked {
		t.Fatal("campaign-off rediscovery still ran recipes")
	}
	if targets := feedTargetList(t, feedPath); len(targets) != 0 {
		t.Fatalf("feed targets = %v, want none", targets)
	}
}
