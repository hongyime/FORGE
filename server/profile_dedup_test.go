package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProfileDedupConflict(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) — skipping profile dedup test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable — skipping profile dedup test")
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
