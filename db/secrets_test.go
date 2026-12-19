package db

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"
)

func testSecretCodec() SecretCodec {
	const tag = "test-"
	return SecretCodec{
		Seal: func(s string) (string, error) {
			return SealedSecretPrefix + tag + base64.StdEncoding.EncodeToString([]byte(s)), nil
		},
		Open: func(s string) (string, error) {
			raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, SealedSecretPrefix+tag))
			return string(raw), err
		},
	}
}

func TestAPIKeySealedAtRest(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()
	d.SetSecretCodec(testSecretCodec())

	p := &LLMProfile{
		Name:    "sealed-at-rest",
		Format:  "openai",
		Model:   fmt.Sprintf("gpt-sealed-%d", time.Now().UnixNano()),
		BaseURL: "https://example.invalid/v1",
		APIKey:  "sk-plain-1234",
	}
	id, err := d.SaveProfile(p)
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	defer d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id)

	var stored string
	if err := d.QueryRow(`SELECT api_key FROM llm_profiles WHERE id=$1`, id).Scan(&stored); err != nil {
		t.Fatalf("read raw: %v", err)
	}
	if !strings.HasPrefix(stored, SealedSecretPrefix) || strings.Contains(stored, "sk-plain-1234") {
		t.Fatalf("api key not sealed at rest: %q", stored)
	}

	got, err := d.ProfileByID(id)
	if err != nil || got == nil || got.APIKey != "sk-plain-1234" {
		t.Fatalf("open on read: err=%v profile=%+v", err, got)
	}

	if _, err := d.Exec(`UPDATE llm_profiles SET api_key='sk-legacy-5678' WHERE id=$1`, id); err != nil {
		t.Fatalf("seed legacy: %v", err)
	}
	if n, err := d.SealLegacyAPIKeys(); err != nil || n != 1 {
		t.Fatalf("sweep = %d, %v; want 1, nil", n, err)
	}
	if n, err := d.SealLegacyAPIKeys(); err != nil || n != 0 {
		t.Fatalf("second sweep = %d, %v; want 0, nil", n, err)
	}
	if got, _ := d.ProfileByID(id); got == nil || got.APIKey != "sk-legacy-5678" {
		t.Fatalf("legacy key did not round-trip: %+v", got)
	}
}

func TestOpenSealedWithoutCodecFails(t *testing.T) {
	d := &DB{}
	if _, err := d.openSecret(SealedSecretPrefix + "abc"); err == nil {
		t.Fatal("opening a sealed credential without a codec must fail")
	}
}

func TestAPIKeyWithSealedPrefixStillSealed(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()
	d.SetSecretCodec(testSecretCodec())

	plain := SealedSecretPrefix + "looks-sealed-but-is-not"
	p := &LLMProfile{
		Name:   "sealed-prefix-collision",
		Format: "openai",
		Model:  fmt.Sprintf("gpt-collision-%d", time.Now().UnixNano()),
		APIKey: plain,
	}
	id, err := d.SaveProfile(p)
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	defer d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id)

	var stored string
	if err := d.QueryRow(`SELECT api_key FROM llm_profiles WHERE id=$1`, id).Scan(&stored); err != nil {
		t.Fatalf("read raw: %v", err)
	}
	if stored == plain {
		t.Fatal("a plaintext key with the sealed prefix was stored unsealed")
	}
	got, err := d.ProfileByID(id)
	if err != nil || got == nil || got.APIKey != plain {
		t.Fatalf("collision key did not round-trip: err=%v profile=%+v", err, got)
	}
}

func TestRoleOverridesSealKeysAndProfileAdmission(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()
	d.SetSecretCodec(testSecretCodec())
	id, err := d.SaveProfile(&LLMProfile{
		Name:          "role-admission",
		Format:        "openai",
		Model:         fmt.Sprintf("gpt-role-%d", time.Now().UnixNano()),
		APIKey:        "base-key-1234",
		MaxConcurrent: 2,
	})
	if err != nil {
		t.Fatalf("save profile: %v", err)
	}
	defer d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id)
	if err := d.ReplaceRoleOverrides(id, []LLMRoleOverride{{Role: "worker", BaseURL: "https://worker.example/v1", APIKey: "worker-key-5678"}}); err != nil {
		t.Fatalf("replace role overrides: %v", err)
	}
	var stored string
	if err := d.QueryRow(`SELECT api_key FROM llm_role_overrides WHERE profile_id=$1 AND role='worker'`, id).Scan(&stored); err != nil {
		t.Fatalf("read raw override: %v", err)
	}
	if !strings.HasPrefix(stored, SealedSecretPrefix) || strings.Contains(stored, "worker-key-5678") {
		t.Fatalf("role key not sealed at rest: %q", stored)
	}
	override, err := d.RoleOverride(id, "worker")
	if err != nil || override == nil || override.APIKey != "worker-key-5678" || override.BaseURL != "https://worker.example/v1" {
		t.Fatalf("opened override=%+v err=%v", override, err)
	}
	profile, err := d.ProfileByID(id)
	if err != nil || profile == nil || profile.MaxConcurrent != 2 {
		t.Fatalf("profile admission=%+v err=%v", profile, err)
	}
	listed, err := d.ListRoleOverrides(id)
	if err != nil || len(listed) != 1 || listed[0].APIKey != "" || listed[0].APIKeyHint != "...5678" {
		t.Fatalf("safe override list=%+v err=%v", listed, err)
	}
}
