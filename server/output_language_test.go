package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"forge/config"
)

// TestOutputLanguagePinnedToEnglish pins the English-only contract: the cached
// output language resolves to "en" no matter what, PUT accepts "en", and every
// other value is a 400 that leaves the setting untouched.
func TestOutputLanguagePinnedToEnglish(t *testing.T) {
	t.Setenv("FORGE_LANG", "")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer m.Close()
	prev, hadPrev, _ := m.pg.GetSetting(settingOutputLanguage)
	t.Cleanup(func() { config.CurrentLanguage = nil })
	// defer (not t.Cleanup) so the restore runs before the deferred m.Close.
	defer func() {
		if hadPrev {
			_ = m.pg.SetSetting(settingOutputLanguage, prev)
		} else {
			_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingOutputLanguage)
		}
	}()
	_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingOutputLanguage)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir(), "")
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}
	errOf := func(rec *httptest.ResponseRecorder) string {
		var v struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &v)
		return v.Error
	}

	if got := s.outputLanguage(); got != "en" {
		t.Fatalf("default output language = %q, want en", got)
	}

	for _, lang := range []string{"ko", "zh", "es", "ja", "fr"} {
		rec := do(http.MethodPut, "/api/settings", map[string]any{"output_language": lang})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("PUT output_language=%s status=%d body=%s, want 400", lang, rec.Code, rec.Body.String())
		}
		if got := errOf(rec); got != errOutputLanguageInvalid {
			t.Fatalf("PUT output_language=%s error = %q, want %q", lang, got, errOutputLanguageInvalid)
		}
		if _, ok, _ := m.pg.GetSetting(settingOutputLanguage); ok {
			t.Fatalf("PUT output_language=%s must not persist a setting", lang)
		}
		if got := s.outputLanguage(); got != "en" {
			t.Fatalf("after rejected %s the cached language = %q, want en", lang, got)
		}
	}

	if rec := do(http.MethodPut, "/api/settings", map[string]any{"output_language": "en"}); rec.Code != http.StatusOK {
		t.Fatalf("set en status=%d body=%s", rec.Code, rec.Body.String())
	}
	var settings struct {
		OutputLanguage string `json:"output_language"`
	}
	_ = json.Unmarshal(do(http.MethodGet, "/api/settings", nil).Body.Bytes(), &settings)
	if settings.OutputLanguage != "en" {
		t.Fatalf("GET /api/settings output_language = %q, want en", settings.OutputLanguage)
	}
}
