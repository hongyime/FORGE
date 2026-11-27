package server

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"net/http"
	"net/url"
	"strings"

	"forge/agent/oauth"
	"forge/db"
	"forge/internal/norma/llm"
)

// oauthProfileStore is the only bridge between direct adapters and persisted
// tokens. db receives vault functions, never a server import or cipher key.
type oauthProfileStore struct {
	load func() ([]byte, error)
	save func([]byte) error
}

func (s oauthProfileStore) Load() ([]byte, error) { return s.load() }
func (s oauthProfileStore) Save(raw []byte) error { return s.save(raw) }

func (s *Server) oauthStore(profileID int64) oauthProfileStore {
	return oauthProfileStore{
		load: func() ([]byte, error) {
			raw, err := s.m.pg.LoadOAuthTokenBundle(profileID, s.vault().open)
			if err != nil {
				return nil, err
			}
			return []byte(raw), nil
		},
		save: func(raw []byte) error { return s.m.pg.SaveOAuthTokenBundle(profileID, string(raw), s.vault().seal) },
	}
}

func (s *Server) oauthProviderForProfile(p *db.LLMProfile) (llm.Provider, error) {
	if p == nil || p.Kind != "oauth" || p.CredentialVerificationState != "ready" {
		return nil, db.ErrOAuthReLoginRequired
	}
	client, err := oauthHTTPClient(p.Proxy)
	if err != nil {
		return nil, err
	}
	store := s.oauthStore(p.ID)
	switch p.CredentialSourceRef {
	case "claude":
		return oauth.NewClaude(oauth.ClaudeConfig{Model: p.Model, ThinkingType: p.ThinkingType, ReasoningEffort: p.ReasoningEffort, APIBase: p.BaseURL, HTTPClient: client, Store: store})
	case "codex":
		return oauth.NewCodex(oauth.CodexConfig{Model: p.Model, ReasoningEffort: p.ReasoningEffort, APIBase: p.BaseURL, HTTPClient: client, Store: store})
	case "gemini":
		return oauth.NewGemini(oauth.GeminiConfig{Model: p.Model, APIBase: p.BaseURL, HTTPClient: client, Store: store})
	case "copilot":
		return oauth.NewCopilot(oauth.CopilotConfig{Model: p.Model, APIBase: p.BaseURL, HTTPClient: client, Store: store})
	default:
		return nil, db.ErrOAuthReLoginRequired
	}
}

func oauthHTTPClient(proxy string) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if strings.TrimSpace(proxy) == "" {
		transport.Proxy = http.ProxyFromEnvironment
		return &http.Client{Transport: transport}, nil
	}
	u, err := url.Parse(proxy)
	if err != nil || u.Scheme == "" {
		return nil, errors.New("invalid OAuth proxy")
	}
	transport.Proxy = http.ProxyURL(u)
	return &http.Client{Transport: transport}, nil
}

// reloginProvider is deliberately a provider instead of a resolver fallback:
// a pinned or bound expired OAuth profile must fail at its selected precedence
// level and never route a request to an API-key or CLI profile.
type reloginProvider struct{}

func (reloginProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) { yield(llm.StreamEvent{}, db.ErrOAuthReLoginRequired) }
}
func (reloginProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, db.ErrOAuthReLoginRequired
}

type oauthEnrollRequest struct {
	ID          int64           `json:"id"`
	Name        string          `json:"name"`
	Model       string          `json:"model"`
	BaseURL     string          `json:"base_url"`
	Flow        string          `json:"flow"`
	TokenBundle json.RawMessage `json:"token_bundle"`
}

// pgOAuthEnroll imports the result of an explicit browser-PKCE or device-code
// enrollment. It receives an already-completed OAuth bundle and returns only a
// profile id and non-secret state; it never starts a CLI or accepts an API key.
func (s *Server) pgOAuthEnroll(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	provider := r.PathValue("provider")
	if provider != "claude" && provider != "codex" && provider != "gemini" && provider != "copilot" {
		writeErr(w, 404, "unknown OAuth provider")
		return
	}
	var req oauthEnrollRequest
	if !decodeLLMManagementRequest(w, r, &req) {
		return
	}
	if req.Flow != "browser-pkce" && req.Flow != "device-code" && req.Flow != "import" {
		writeErr(w, 400, "OAuth enrollment flow must be browser-pkce, device-code, or import")
		return
	}
	if len(req.TokenBundle) == 0 {
		writeErr(w, 400, "OAuth token bundle is required")
		return
	}
	var valid error
	switch provider {
	case "claude":
		valid = oauth.ValidateClaudeBundle(req.TokenBundle)
	case "codex":
		valid = oauth.ValidateCodexAuthJSON(req.TokenBundle)
	case "gemini":
		valid = oauth.ValidateGeminiBundle(req.TokenBundle)
	case "copilot":
		valid = oauth.ValidateCopilotBundle(req.TokenBundle)
	}
	if valid != nil {
		writeErr(w, 400, "OAuth token bundle requires re-login")
		return
	}
	p := &db.LLMProfile{ID: req.ID, Name: strings.TrimSpace(req.Name), Model: strings.TrimSpace(req.Model), BaseURL: strings.TrimSpace(req.BaseURL), Kind: "oauth", CredentialSourceRef: provider, CredentialVerificationState: "ready", Streaming: true}
	if provider == "claude" {
		p.Format = "anthropic"
	} else {
		p.Format = "openai-responses"
	}
	if p.Name == "" || p.Model == "" {
		writeErr(w, 400, "OAuth profile name and model are required")
		return
	}
	if p.ID > 0 {
		existing, err := pg.ProfileByID(p.ID)
		if err != nil || existing == nil || existing.Kind != "oauth" || existing.CredentialSourceRef != provider {
			writeErr(w, 404, "OAuth profile not found")
			return
		}
	}
	id, err := pg.SaveProfile(p)
	if err == nil {
		err = pg.SaveOAuthTokenBundle(id, string(req.TokenBundle), s.vault().seal)
	}
	if err != nil {
		writeErr(w, 500, "could not save OAuth enrollment")
		return
	}
	s.invalidateProfileAgents()
	s.reapplyActiveProfile()
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "state": "ready", "provider": provider})
}

func (s *Server) pgOAuthCredentialAction(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "invalid profile id")
		return
	}
	p, err := pg.ProfileByID(id)
	if err != nil || p == nil || p.Kind != "oauth" {
		writeErr(w, 404, "OAuth profile not found")
		return
	}
	switch r.PathValue("action") {
	case "status":
		writeJSON(w, http.StatusOK, map[string]any{"state": p.CredentialVerificationState, "provider": p.CredentialSourceRef, "verified_at": p.CredentialVerifiedAt})
	case "verify":
		raw, loadErr := s.oauthStore(id).Load()
		if loadErr == nil {
			switch p.CredentialSourceRef {
			case "claude":
				loadErr = oauth.ValidateClaudeBundle(raw)
			case "codex":
				loadErr = oauth.ValidateCodexAuthJSON(raw)
			case "gemini":
				loadErr = oauth.ValidateGeminiBundle(raw)
			case "copilot":
				loadErr = oauth.ValidateCopilotBundle(raw)
			default:
				loadErr = db.ErrOAuthReLoginRequired
			}
		}
		if loadErr != nil {
			_, _ = pg.Exec(`UPDATE llm_profiles SET credential_verification_state='expired',credential_verified_at=NULL,credential_last_error='auth' WHERE id=$1 AND kind='oauth'`, id)
			s.invalidateProfileAgents()
			writeErr(w, http.StatusConflict, "OAuth profile requires re-login")
			return
		}
		_, err = pg.Exec(`UPDATE llm_profiles SET credential_verification_state='ready',credential_verified_at=now(),credential_last_error='' WHERE id=$1 AND kind='oauth'`, id)
		if err != nil {
			writeErr(w, 500, "could not verify OAuth profile")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"state": "ready"})
	case "revoke":
		if _, err = pg.Exec(`DELETE FROM oauth_token_bundles WHERE profile_id=$1`, id); err == nil {
			_, err = pg.Exec(`UPDATE llm_profiles SET credential_verification_state='unbound',credential_verified_at=NULL,credential_last_error='' WHERE id=$1 AND kind='oauth'`, id)
		}
		if err != nil {
			writeErr(w, 500, "could not revoke OAuth profile")
			return
		}
		s.invalidateProfileAgents()
		writeJSON(w, http.StatusOK, map[string]any{"state": "unbound"})
	default:
		writeErr(w, 404, "unknown OAuth credential action")
	}
}
