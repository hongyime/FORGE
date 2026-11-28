package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"forge/db"
)

func TestLLMManagementRequestsRejectOversizedBodies(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) -- skipping LLM management request limit test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable -- skipping LLM management request limit test")
	}
	defer m.Close()

	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := New(ctx, m, td, td, td, "")
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	body := `{"name":"` + strings.Repeat("x", maxLLMManagementRequestBytes+1) + `"}`
	for _, endpoint := range []string{"/api/llm/profiles", "/api/llm/cli-probe"} {
		t.Run(endpoint, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+tok)
			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("status=%d, want %d: %s", rec.Code, http.StatusRequestEntityTooLarge, rec.Body.String())
			}
		})
	}
}

func TestProfileDedupConflict(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) -- skipping profile dedup test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable -- skipping profile dedup test")
	}
	defer m.Close()
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := New(ctx, m, td, td, td, "")
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	post := func(body map[string]any) (int, []byte) {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(b))
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code, rec.Body.Bytes()
	}

	stamp := time.Now().UnixNano()
	firstName := fmt.Sprintf("dedup-http-a-%d", stamp)
	first := map[string]any{
		"name": firstName, "format": "openai", "model": fmt.Sprintf("dedup-http-model-%d", stamp),
		"base_url": "https://Example.COM/v1/", "api_key": "sk-http-dedup-1234",
	}
	code, body := post(first)
	if code != 200 {
		t.Fatalf("first save = %d: %s", code, body)
	}
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(body, &created); err != nil || created.ID == 0 {
		t.Fatalf("decode first save: %v: %s", err, body)
	}
	t.Cleanup(func() { m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, created.ID) })

	second := map[string]any{}
	for k, v := range first {
		second[k] = v
	}
	second["name"] = fmt.Sprintf("dedup-http-b-%d", stamp)
	second["base_url"] = " https://example.com/v1 "
	code, body = post(second)
	if code != 409 {
		t.Fatalf("duplicate save = %d, want 409: %s", code, body)
	}
	if !bytes.Contains(body, []byte(firstName)) {
		t.Fatalf("409 body does not name the existing profile: %s", body)
	}
	t.Logf("duplicate save: status=%d body=%s", code, bytes.TrimSpace(body))
}

func TestProfileSaveValidatesBeforePersistence(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) -- skipping profile validation test", err)
	}
	defer m.Close()
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := New(ctx, m, td, td, td, "")
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	post := func(body map[string]any) int {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(b))
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, r)
		return rec.Code
	}

	stamp := time.Now().UnixNano()
	if code := post(map[string]any{"name": fmt.Sprintf("invalid-profile-%d", stamp), "format": "openai", "model": "m", "api_key": "sk-test", "proxy": "missing-scheme"}); code != http.StatusBadRequest {
		t.Fatalf("invalid create status=%d, want 400", code)
	}
	profiles, err := m.pg.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range profiles {
		if p.Name == fmt.Sprintf("invalid-profile-%d", stamp) {
			t.Fatal("invalid profile was persisted")
		}
	}

	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: fmt.Sprintf("active-profile-%d", stamp), Format: "openai", Model: "before", APIKey: "sk-test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`UPDATE llm_profiles SET is_default=false WHERE id=$1`, id)
		_ = m.pg.DeleteProfile(id)
	})
	if err := m.pg.SetActiveProfile(id); err != nil {
		t.Fatal(err)
	}
	s.reapplyActiveProfile()
	if code := post(map[string]any{"id": id, "name": fmt.Sprintf("active-profile-%d", stamp), "format": "openai", "model": "after", "proxy": "missing-scheme"}); code != http.StatusBadRequest {
		t.Fatalf("invalid active update status=%d, want 400", code)
	}
	p, err := m.pg.ProfileByID(id)
	if err != nil || p == nil || p.Model != "before" || p.Proxy != "" {
		t.Fatalf("invalid active update changed persisted profile=%+v err=%v", p, err)
	}
	s.cfgMu.Lock()
	activeModel, activeProxy := s.llmCfg.Model, s.llmCfg.Proxy
	s.cfgMu.Unlock()
	if activeModel != "before" || activeProxy != "" {
		t.Fatalf("invalid active update changed runtime config model=%q proxy=%q", activeModel, activeProxy)
	}
}
