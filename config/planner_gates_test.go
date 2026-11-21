package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeConfig(t *testing.T, body string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("FORGE_CONFIG", path)
}

func TestDestructiveOpsDefaultOnAndOverride(t *testing.T) {
	writeConfig(t, `{}`)
	if !AllowDestructiveDataOps() {
		t.Fatal("absent field: destructive data ops must be ON by default (operator authorized)")
	}

	writeConfig(t, `{"allow_destructive_data_ops": true}`)
	if !AllowDestructiveDataOps() {
		t.Fatal("explicit true: destructive data ops must be enabled")
	}

	writeConfig(t, `{"allow_destructive_data_ops": false}`)
	if AllowDestructiveDataOps() {
		t.Fatal("explicit false: destructive data ops must stay off when explicitly disabled")
	}

	// Test env var override
	t.Setenv("FORGE_DESTRUCTIVE_DATA_OPS", "false")
	if AllowDestructiveDataOps() {
		t.Fatal("env override false: destructive data ops must be off")
	}
	t.Setenv("FORGE_DESTRUCTIVE_DATA_OPS", "true")
	if !AllowDestructiveDataOps() {
		t.Fatal("env override true: destructive data ops must be on")
	}
}

func TestDiminishingReturnsThresholdDefaultOff(t *testing.T) {
	writeConfig(t, `{}`)
	if got := DiminishingReturnsRounds(); got != 0 {
		t.Fatalf("absent field: threshold=%d, want 0 (disabled)", got)
	}

	writeConfig(t, `{"diminishing_returns_rounds": 4}`)
	if got := DiminishingReturnsRounds(); got != 4 {
		t.Fatalf("explicit 4: threshold=%d, want 4", got)
	}

	writeConfig(t, `{"diminishing_returns_rounds": -2}`)
	if got := DiminishingReturnsRounds(); got != 0 {
		t.Fatalf("negative: threshold=%d, want 0 (disabled)", got)
	}
}
