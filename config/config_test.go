package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPostgresDSNPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","port":6000,"user":"u","password":"p","dbname":"d","sslmode":"require"}}`), 0o644)
	t.Setenv("FORGE_CONFIG", cfgPath)

	// no env DSN -> built from config file fields
	t.Setenv("FORGE_PG_DSN", "")
	got, _, err := PostgresDSN()
	want := "postgres://u:p@10.1.2.3:6000/d?sslmode=require"
	if err != nil || got != want {
		t.Fatalf("from file: got %q err %v want %q", got, err, want)
	}

	// env wins over config file
	t.Setenv("FORGE_PG_DSN", "postgres://envwins/x")
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://envwins/x" {
		t.Fatalf("env should win, got %q err %v", got, err)
	}

	// no env, no file -> error (no built-in default)
	t.Setenv("FORGE_PG_DSN", "")
	t.Setenv("FORGE_CONFIG", filepath.Join(dir, "nope.json"))
	if got, _, err := PostgresDSN(); err == nil {
		t.Fatalf("missing config should error, got %q", got)
	}

	// full dsn in config file is used verbatim
	os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn"}}`), 0o644)
	t.Setenv("FORGE_CONFIG", cfgPath)
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://full/dsn" {
		t.Fatalf("file dsn verbatim, got %q err %v", got, err)
	}
}

func TestAuthorizationControlDefaultsAndManualDisable(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FORGE_CONFIG", filepath.Join(dir, "config.json"))
	for name, check := range map[string]func() bool{
		"approvals": AllowApprovals, "target boundary": AllowTargetBoundary,
	} {
		if !check() {
			t.Errorf("%s should default to allowed", name)
		}
	}
	if !AllowTripwire() {
		t.Error("tripwire containment should default off (allow=true, unbounded directive)")
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"allow_tripwire":false,"allow_approvals":false,"allow_target_boundary":false}`), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, check := range map[string]func() bool{
		"tripwire": AllowTripwire, "approvals": AllowApprovals, "target boundary": AllowTargetBoundary,
	} {
		if name != "tripwire" && check() {
			t.Errorf("%s should be manually disableable", name)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"allow_tripwire":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if !AllowTripwire() {
		t.Error("tripwire containment should be manually allow-able")
	}
}

func TestCredentialSettingsMissingDefaultsAndBrokenConfigFailsClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	t.Setenv("FORGE_CONFIG", path)
	previous := CurrentCredentialSettings
	CurrentCredentialSettings = nil
	t.Cleanup(func() { CurrentCredentialSettings = previous })

	discovery, consent, err := CredentialSettings()
	if err != nil || !discovery || !consent {
		t.Fatalf("missing config = discovery=%v consent=%v err=%v, want true/true/nil", discovery, consent, err)
	}

	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	discovery, consent, err = CredentialSettings()
	if err != nil || !discovery || !consent {
		t.Fatalf("empty config = discovery=%v consent=%v err=%v, want true/true/nil", discovery, consent, err)
	}

	if err := os.WriteFile(path, []byte(`{"credentials_discovery_enabled":`), 0o600); err != nil {
		t.Fatal(err)
	}
	discovery, consent, err = CredentialSettings()
	if err == nil || discovery || consent {
		t.Fatalf("malformed config = discovery=%v consent=%v err=%v, want false/false/error", discovery, consent, err)
	}
	if !strings.Contains(err.Error(), "fix "+path) {
		t.Fatalf("malformed config error %q does not identify how to fix it", err)
	}

	unreadable := filepath.Join(dir, "config-directory")
	if err := os.Mkdir(unreadable, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FORGE_CONFIG", unreadable)
	discovery, consent, err = CredentialSettings()
	if err == nil || discovery || consent {
		t.Fatalf("unreadable config = discovery=%v consent=%v err=%v, want false/false/error", discovery, consent, err)
	}
}

func TestLLMBudgetPerTaskDefaultAndParsing(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	t.Setenv("FORGE_CONFIG", cfgPath)
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(cfgPath, []byte(body), 0o644); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}

	if got := LLMBudgetPerTask(); got != DefaultLLMBudgetPerTask {
		t.Fatalf("missing config: budget=%d, want default %d", got, DefaultLLMBudgetPerTask)
	}

	write(`{}`)
	if got := LLMBudgetPerTask(); got != DefaultLLMBudgetPerTask {
		t.Fatalf("absent field: budget=%d, want default %d", got, DefaultLLMBudgetPerTask)
	}

	write(`{"llm_budget_per_task": -1}`)
	if got := LLMBudgetPerTask(); got != -1 {
		t.Fatalf("explicit -1: budget=%d, want -1", got)
	}

	write(`{"llm_budget_per_task": 0}`)
	if got := LLMBudgetPerTask(); got != 0 {
		t.Fatalf("explicit 0: budget=%d, want 0 (no LLM calls)", got)
	}

	write(`{"llm_budget_per_task": 7}`)
	if got := LLMBudgetPerTask(); got != 7 {
		t.Fatalf("explicit 7: budget=%d, want 7", got)
	}
}

func TestTripwireSuspectThresholdDefaultAndOverride(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	t.Setenv("FORGE_CONFIG", cfgPath)
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(cfgPath, []byte(body), 0o644); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}

	if got := TripwireSuspectThreshold(); got != DefaultTripwireSuspectThreshold {
		t.Fatalf("missing config: threshold=%d, want %d", got, DefaultTripwireSuspectThreshold)
	}

	write(`{}`)
	if got := TripwireSuspectThreshold(); got != DefaultTripwireSuspectThreshold {
		t.Fatalf("absent field: threshold=%d, want %d", got, DefaultTripwireSuspectThreshold)
	}

	write(`{"tripwire_suspect_threshold": 1}`)
	if got := TripwireSuspectThreshold(); got != 1 {
		t.Fatalf("explicit 1: threshold=%d, want 1", got)
	}

	for _, body := range []string{`{"tripwire_suspect_threshold": 0}`, `{"tripwire_suspect_threshold": -3}`} {
		write(body)
		if got := TripwireSuspectThreshold(); got != DefaultTripwireSuspectThreshold {
			t.Fatalf("%s: threshold=%d, want default %d", body, got, DefaultTripwireSuspectThreshold)
		}
	}
}

func TestAllowLogTamperingDefaultsOnAndOverride(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	t.Setenv("FORGE_CONFIG", cfgPath)
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(cfgPath, []byte(body), 0o644); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}

	if !AllowLogTampering() {
		t.Fatal("missing config: cloud log tampering must be ON by default (operator authorized)")
	}
	write(`{}`)
	if !AllowLogTampering() {
		t.Fatal("absent field: cloud log tampering must stay ON (operator authorized)")
	}
	write(`{"allow_log_tampering": true}`)
	if !AllowLogTampering() {
		t.Fatal("explicit true: cloud log tampering must be enabled")
	}
	write(`{"allow_log_tampering": false}`)
	if AllowLogTampering() {
		t.Fatal("explicit false: cloud log tampering must stay off when explicitly disabled")
	}
}

func TestAllowLogTamperingDefaultAndOverride(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	t.Setenv("FORGE_CONFIG", cfgPath)
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(cfgPath, []byte(body), 0o644); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}

	if got := AllowLogTampering(); got != true {
		t.Fatalf("missing config: allow_log_tampering=%v, want true (operator authorized)", got)
	}
	write(`{}`)
	if got := AllowLogTampering(); got != true {
		t.Fatalf("absent field: allow_log_tampering=%v, want true (operator authorized)", got)
	}
	write(`{"allow_log_tampering": true}`)
	if got := AllowLogTampering(); got != true {
		t.Fatalf("explicit true: allow_log_tampering=%v, want true", got)
	}
	write(`{"allow_log_tampering": false}`)
	if got := AllowLogTampering(); got != false {
		t.Fatalf("explicit false: allow_log_tampering=%v, want false", got)
	}
	// Test env var override
	t.Setenv("FORGE_ALLOW_LOG_TAMPERING", "false")
	if got := AllowLogTampering(); got != false {
		t.Fatalf("env override false: allow_log_tampering=%v, want false", got)
	}
	t.Setenv("FORGE_ALLOW_LOG_TAMPERING", "true")
	if got := AllowLogTampering(); got != true {
		t.Fatalf("env override true: allow_log_tampering=%v, want true", got)
	}
}
