package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"forge/agent/creds"
	"forge/config"
)

const fakeDiscoveredKey = "sk-ant-api03-W7discoveryFixture000111222333444555666"

func newCredsTestServer(t *testing.T) (*Manager, *Server, http.Handler, string) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping credential profile test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping credential profile test")
	}
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	previousCredentialSettings := config.CurrentCredentialSettings
	s := New(ctx, m, td, td, td, "")
	t.Cleanup(func() { config.CurrentCredentialSettings = previousCredentialSettings })
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return m, s, s.Handler(), tok
}

func credsRequest(t *testing.T, h http.Handler, tok, method, path string, body any) (int, []byte) {
	t.Helper()
	var r *http.Request
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request body: %v", err)
		}
		r = httptest.NewRequest(method, path, bytes.NewReader(b))
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	r.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec.Code, rec.Body.Bytes()
}

func writeCredsFixtureHome(t *testing.T, raw string) string {
	t.Helper()
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".env"), []byte("ANTHROPIC_API_KEY="+raw+"\n"), 0o600); err != nil {
		t.Fatalf("write .env fixture: %v", err)
	}
	return home
}

func uniqueProfileName(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
}

func TestCredsProfileFromDiscovery(t *testing.T) {
	m, s, h, tok := newCredsTestServer(t)
	s.credsHome = writeCredsFixtureHome(t, fakeDiscoveredKey)

	name := uniqueProfileName("creds-disc")
	previousActive := int64(0)
	if active, err := m.pg.ActiveProfile(); err == nil && active != nil {
		previousActive = active.ID
	}
	t.Cleanup(func() {
		m.pg.Exec(`DELETE FROM llm_profiles WHERE name=$1`, name)
		if previousActive != 0 {
			m.pg.SetActiveProfile(previousActive)
		}
	})

	code, body := credsRequest(t, h, tok, "GET", "/api/system/creds/discover", nil)
	if code != 200 {
		t.Fatalf("GET creds/discover = %d: %s", code, body)
	}
	if bytes.Contains(body, []byte(fakeDiscoveredKey)) {
		t.Fatal("discovery response leaked the raw key")
	}
	t.Logf("discover 200 (masked report): %s", bytes.TrimSpace(body))
	var rep creds.Report
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatalf("decode discovery report: %v", err)
	}
	if rep.Found != 1 || len(rep.Findings) != 1 {
		t.Fatalf("discovery found=%d findings=%d, want 1/1: %s", rep.Found, len(rep.Findings), body)
	}
	handle := rep.Findings[0].ValueHash
	m.pg.Exec(`DELETE FROM llm_profiles WHERE name=$1`, "discovered-anthropic-"+shortHash(handle))
	if len(handle) != 16 {
		t.Fatalf("finding handle = %q, want 16 hex chars", handle)
	}
	if s.credsVault.Len() != 1 {
		t.Fatalf("vault len after discovery = %d, want 1", s.credsVault.Len())
	}
	t.Logf("discovery: found=%d handle=%s response_leaks_raw=%v", rep.Found, handle, bytes.Contains(body, []byte(fakeDiscoveredKey)))

	code, body = credsRequest(t, h, tok, "POST", "/api/system/creds/profile", map[string]any{
		"value_hash": handle,
		"name":       name,
		"provider":   "anthropic",
		"model":      "claude-opus-4-8",
	})
	if code != 200 {
		t.Fatalf("POST creds/profile = %d: %s", code, body)
	}
	if bytes.Contains(body, []byte(fakeDiscoveredKey)) {
		t.Fatal("profile create response leaked the raw key")
	}
	t.Logf("create 200: %s", bytes.TrimSpace(body))
	var created struct {
		ID        int64  `json:"id"`
		Name      string `json:"name"`
		Hint      string `json:"hint"`
		Activated bool   `json:"activated"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if created.ID == 0 || created.Name != name || !created.Activated {
		t.Fatalf("unexpected create response: %s", body)
	}
	wantHint := "..." + fakeDiscoveredKey[len(fakeDiscoveredKey)-4:]
	if created.Hint != wantHint {
		t.Fatalf("create hint = %q, want %q", created.Hint, wantHint)
	}
	if s.credsVault.Len() != 0 {
		t.Fatalf("vault len after redeem = %d, want consumed", s.credsVault.Len())
	}
	t.Logf("created profile: id=%d name=%q hint=%q activated=%v response_leaks_raw=%v", created.ID, created.Name, created.Hint, created.Activated, bytes.Contains(body, []byte(fakeDiscoveredKey)))

	code, body = credsRequest(t, h, tok, "GET", "/api/llm/profiles", nil)
	if code != 200 {
		t.Fatalf("GET llm/profiles = %d: %s", code, body)
	}
	if bytes.Contains(body, []byte(fakeDiscoveredKey)) {
		t.Fatal("profile list leaked a raw key")
	}
	var profileEnvelope struct {
		Profiles []map[string]json.RawMessage `json:"profiles"`
	}
	if err := json.Unmarshal(body, &profileEnvelope); err != nil {
		t.Fatalf("decode profile list fields: %v", err)
	}
	for _, row := range profileEnvelope.Profiles {
		if _, exists := row["api_key"]; exists {
			t.Fatal("profile list exposed an api_key field")
		}
	}
	type profileRow struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		APIKeyHint string `json:"api_key_hint"`
		IsDefault  bool   `json:"is_default"`
	}
	var list struct {
		Profiles []profileRow `json:"profiles"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("decode profile list: %v", err)
	}
	var found *profileRow
	for i := range list.Profiles {
		if list.Profiles[i].Name == name {
			found = &list.Profiles[i]
		}
	}
	if found == nil {
		t.Fatalf("created profile missing from list: %s", body)
	}
	if found.APIKeyHint != wantHint || !found.IsDefault {
		t.Fatalf("listed hint/default = %q/%v, want %q/true", found.APIKeyHint, found.IsDefault, wantHint)
	}
	t.Logf("list row: id=%s name=%q api_key_hint=%q is_default=%v list_leaks_api_key=%v", found.ID, found.Name, found.APIKeyHint, found.IsDefault, bytes.Contains(body, []byte(fakeDiscoveredKey)))
	t.Logf("list row JSON: {\"id\":%q,\"name\":%q,\"api_key_hint\":%q,\"is_default\":%v}", found.ID, found.Name, found.APIKeyHint, found.IsDefault)
	rowJSON, err := json.Marshal(found)
	if err != nil {
		t.Fatalf("marshal listed row: %v", err)
	}
	t.Logf("profile list row (masked): %s", rowJSON)

	active, err := m.pg.ActiveProfile()
	if err != nil || active == nil || active.ID != created.ID || active.Name != name {
		t.Fatalf("active profile after create does not match id=%d name=%s", created.ID, name)
	}
	s.cfgMu.Lock()
	on, profileName, model := s.llmOn, s.llmProf, s.llmCfg.Model
	s.cfgMu.Unlock()
	if !on || profileName != name || model != "claude-opus-4-8" {
		t.Fatalf("hot-apply did not observe the new profile: on=%v profile=%q model=%q", on, profileName, model)
	}
	t.Logf("reload: active=%q llm_on=%v llm_profile=%q llm_model=%q", active.Name, on, profileName, model)
	chain, err := m.pg.PoolProfiles()
	if err != nil {
		t.Fatalf("read pool chain: %v", err)
	}
	inChain := false
	for _, p := range chain {
		if p.ID == created.ID {
			inChain = true
		}
	}
	if !inChain {
		t.Fatal("the hot-applied failover chain does not contain the discovered profile")
	}
	t.Logf("hot-apply: llm_on=%v profile=%q model=%q active_id=%d pool_chain_contains=%v", on, profileName, model, created.ID, inChain)

	code, body = credsRequest(t, h, tok, "POST", "/api/system/creds/profile", map[string]any{
		"value_hash": handle,
		"name":       name + "-reuse",
		"provider":   "anthropic",
		"model":      "claude-opus-4-8",
	})
	if code != 400 {
		t.Fatalf("second redeem = %d, want 400: %s", code, body)
	}
	if !bytes.Contains(body, []byte("credential handle not found or expired")) {
		t.Fatalf("second redeem message = %s", body)
	}
	t.Logf("replayed handle: status=%d body=%s", code, bytes.TrimSpace(body))
	if bytes.Contains(body, []byte(fakeDiscoveredKey)) {
		t.Fatal("second redeem response leaked the raw key")
	}
	var count int
	if err := m.pg.QueryRow(`SELECT count(*) FROM llm_profiles WHERE name LIKE $1`, name+"%").Scan(&count); err != nil {
		t.Fatalf("count profiles: %v", err)
	}
	if count != 1 {
		t.Fatalf("profiles named %s* = %d, want only the first", name, count)
	}
	t.Logf("second redeem: status=%d body=%s", code, body)
	m.pg.Exec(`DELETE FROM llm_profiles WHERE name=$1`, name+"-reuse")
}

func TestCredsDiscoverDisabledRefuses(t *testing.T) {
	m, s, h, tok := newCredsTestServer(t)
	if err := m.pg.SetBool(settingCredentialsDiscoveryEnabled, false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingCredentialsDiscoveryEnabled) })
	s.credsHome = writeCredsFixtureHome(t, fakeDiscoveredKey)

	code, body := credsRequest(t, h, tok, "GET", "/api/system/creds/discover", nil)
	if code != 403 {
		t.Fatalf("disabled discovery = %d, want 403: %s", code, body)
	}
	firstStatus := code
	if !bytes.Contains(body, []byte("disabled")) {
		t.Fatalf("disabled message = %s, want a clear reason", body)
	}
	t.Logf("disabled discover: status=%d body=%s", code, bytes.TrimSpace(body))
	if bytes.Contains(body, []byte(fakeDiscoveredKey)) {
		t.Fatal("disabled response leaked the raw key")
	}
	if s.credsVault.Len() != 0 {
		t.Fatalf("disabled discovery stored %d vault entries", s.credsVault.Len())
	}

	s.credsHome = filepath.Join(t.TempDir(), "missing-home")
	code, body = credsRequest(t, h, tok, "GET", "/api/system/creds/discover", nil)
	if code != 403 {
		t.Fatalf("disabled discovery with missing home = %d, want 403 before any read: %s", code, body)
	}
	t.Logf("disabled gate: status=%d vault_len=%d missing_home_status=%d message=%s", firstStatus, s.credsVault.Len(), code, body)
	if s.credsVault.Len() != 0 {
		t.Fatalf("disabled discovery stored %d vault entries", s.credsVault.Len())
	}
}

func TestCredentialSettingsRuntimeOverrideTakesEffectWithoutRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"credentials_discovery_enabled":false,"credentials_browser_consent":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FORGE_CONFIG", path)
	m, s, h, tok := newCredsTestServer(t)
	s.credsHome = t.TempDir()

	restore := func(key string) {
		t.Helper()
		value, set, err := m.pg.GetSetting(key)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if set {
				_ = m.pg.SetSetting(key, value)
			} else {
				_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, key)
			}
		})
		if _, err := m.pg.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
			t.Fatal(err)
		}
	}
	restore(settingCredentialsDiscoveryEnabled)
	restore(settingCredentialsBrowserConsent)

	code, body := credsRequest(t, h, tok, http.MethodGet, "/api/system/creds/discover", nil)
	if code != http.StatusForbidden {
		t.Fatalf("file-disabled discovery = %d, want 403: %s", code, body)
	}
	code, body = credsRequest(t, h, tok, http.MethodPut, "/api/settings", map[string]any{
		"credentials_discovery_enabled": true,
	})
	if code != http.StatusOK {
		t.Fatalf("enable runtime discovery = %d: %s", code, body)
	}
	var settings struct {
		Discovery bool `json:"credentials_discovery_enabled"`
		Consent   bool `json:"credentials_browser_consent"`
	}
	if err := json.Unmarshal(body, &settings); err != nil {
		t.Fatal(err)
	}
	if !settings.Discovery || !settings.Consent {
		t.Fatalf("runtime settings=%+v, want discovery and consent enabled", settings)
	}
	code, body = credsRequest(t, h, tok, http.MethodGet, "/api/system/creds/discover", nil)
	if code != http.StatusOK {
		t.Fatalf("runtime-enabled discovery = %d, want 200: %s", code, body)
	}
	code, body = credsRequest(t, h, tok, http.MethodPut, "/api/settings", map[string]any{
		"credentials_browser_consent": false,
	})
	if code != http.StatusOK {
		t.Fatalf("disable runtime browser consent = %d: %s", code, body)
	}
	if err := json.Unmarshal(body, &settings); err != nil {
		t.Fatal(err)
	}
	if !settings.Discovery || settings.Consent {
		t.Fatalf("partial runtime override=%+v, want discovery=true consent=false", settings)
	}
}

func TestCredsDiscoverBrokenConfigFailsClosed(t *testing.T) {
	_, s, h, tok := newCredsTestServer(t)
	s.credsHome = writeCredsFixtureHome(t, fakeDiscoveredKey)
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"credentials_discovery_enabled":`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FORGE_CONFIG", path)
	previous := config.CurrentCredentialSettings
	config.CurrentCredentialSettings = nil
	t.Cleanup(func() { config.CurrentCredentialSettings = previous })

	code, body := credsRequest(t, h, tok, "GET", "/api/system/creds/discover", nil)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("broken config discover = %d, want %d: %s", code, http.StatusServiceUnavailable, body)
	}
	if !bytes.Contains(body, []byte("configuration is broken")) || !bytes.Contains(body, []byte("fix "+path)) {
		t.Fatalf("broken config response lacks remediation: %s", body)
	}
	if s.credsVault.Len() != 0 {
		t.Fatalf("broken config stored %d vault entries", s.credsVault.Len())
	}
}

func TestCredsProfileHandleErrors(t *testing.T) {
	m, s, h, tok := newCredsTestServer(t)
	name := uniqueProfileName("creds-neg")
	t.Cleanup(func() { m.pg.Exec(`DELETE FROM llm_profiles WHERE name LIKE $1`, name+"%") })

	code, body := credsRequest(t, h, tok, "POST", "/api/system/creds/profile", map[string]any{
		"value_hash": "0000000000000000",
		"name":       name,
		"provider":   "anthropic",
		"model":      "claude-opus-4-8",
	})
	if code != 400 || !bytes.Contains(body, []byte("credential handle not found or expired")) {
		t.Fatalf("unknown handle = %d: %s, want 400 not-found", code, body)
	}
	t.Logf("unknown handle: status=%d body=%s", code, bytes.TrimSpace(body))

	sum := sha256.Sum256([]byte(fakeDiscoveredKey))
	fullHash := hex.EncodeToString(sum[:])
	s.credsVault = creds.NewVaultWithLimits(10*time.Millisecond, 4)
	s.credsVault.Put(fullHash, fakeDiscoveredKey)
	time.Sleep(20 * time.Millisecond)

	code, body = credsRequest(t, h, tok, "POST", "/api/system/creds/profile", map[string]any{
		"value_hash": fullHash,
		"name":       name,
		"provider":   "anthropic",
		"model":      "claude-opus-4-8",
	})
	if code != 400 || !bytes.Contains(body, []byte("credential handle not found or expired")) {
		t.Fatalf("expired handle = %d: %s, want 400 not-found", code, body)
	}
	t.Logf("expired handle: status=%d body=%s", code, bytes.TrimSpace(body))
	if bytes.Contains(body, []byte(fakeDiscoveredKey)) {
		t.Fatal("expired-handle response leaked the raw key")
	}
	var count int
	if err := m.pg.QueryRow(`SELECT count(*) FROM llm_profiles WHERE name=$1`, name).Scan(&count); err != nil {
		t.Fatalf("count profiles: %v", err)
	}
	if count != 0 {
		t.Fatalf("failed redeems created %d profiles, want 0", count)
	}
	t.Logf("handle failures: unknown_status=400 expired_status=%d profiles_created=%d body=%s", code, count, body)
}
