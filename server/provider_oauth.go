package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/url"
	"strings"
	"time"

	"forge/agent/oauth"
	"forge/agent/provider"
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
	desc, ok := provider.Lookup(p.CredentialSourceRef)
	if !ok || desc.NewOAuth == nil {
		return nil, db.ErrOAuthReLoginRequired
	}
	return desc.NewOAuth(provider.OAuthConfig{
		Model: p.Model, ThinkingType: p.ThinkingType, ReasoningEffort: p.ReasoningEffort,
		BaseURL: p.BaseURL, HTTPClient: client, Store: s.oauthStore(p.ID),
	})
}

func oauthHTTPClient(proxy string) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if strings.TrimSpace(proxy) == "" {
		transport.Proxy = http.ProxyFromEnvironment
		return &http.Client{Transport: transport, Timeout: 30 * time.Second}, nil
	}
	u, err := url.Parse(proxy)
	if err != nil || u.Scheme == "" {
		return nil, errors.New("invalid OAuth proxy")
	}
	transport.Proxy = http.ProxyURL(u)
	return &http.Client{Transport: transport, Timeout: 30 * time.Second}, nil
}

func (s *Server) probeProfile(ctx context.Context, p *db.LLMProfile) oauth.ProbeResult {
	client, err := oauthHTTPClient(p.Proxy)
	if err != nil {
		return oauth.ProbeResult{Detail: "request failed", Err: err}
	}
	cfg := oauth.ProbeConfig{Provider: p.Format, BaseURL: p.BaseURL, Model: p.Model, APIKey: p.APIKey, HTTPClient: client}
	if p.Kind == "oauth" {
		cfg.Provider, cfg.Store = p.CredentialSourceRef, s.oauthStore(p.ID)
	}
	return oauth.Probe(ctx, cfg)
}

// preflightTaskLLM probes exactly the profile each task role would select. A
// failed OAuth profile is marked unavailable before dispatch, so a pinned OAuth
// identity cannot silently consume a paid API-key fallback.
func (s *Server) preflightTaskLLM(ctx context.Context, t *Task) error {
	if s == nil || s.m == nil || s.m.pg == nil || t == nil {
		return nil
	}
	state := t.llmStateSnapshot()
	ids := map[int64]struct{}{}
	for _, role := range []string{"goals", "planner", "worker", "mainagent"} {
		if id := s.effectiveProfileForAgent(role, nil); id != nil {
			ids[*id] = struct{}{}
			continue
		}
		if state.ActiveID != nil {
			ids[*state.ActiveID] = struct{}{}
		}
	}
	if len(ids) == 0 {
		active, err := s.m.pg.ActiveProfile()
		if err != nil || active == nil {
			return nil
		}
		ids[active.ID] = struct{}{}
	}
	for id := range ids {
		p, err := s.m.pg.ProfileByID(id)
		if err != nil || p == nil || p.Kind == "cli" {
			continue
		}
		result := s.probeProfile(ctx, p)
		if result.Healthy {
			continue
		}
		if p.Kind == "oauth" {
			state, class := "failed", "probe"
			if errors.Is(result.Err, oauth.ErrReLoginRequired) || result.Status == http.StatusUnauthorized {
				state, class = "expired", "auth"
			}
			_, _ = s.m.pg.Exec(`UPDATE llm_profiles SET credential_verification_state=$2,credential_verified_at=NULL,credential_last_error=$3 WHERE id=$1 AND kind='oauth'`, p.ID, state, class)
			s.invalidateProfileAgents()
			if errors.Is(result.Err, oauth.ErrReLoginRequired) {
				return db.ErrOAuthReLoginRequired
			}
		}
		return fmt.Errorf("LLM profile health probe failed: %s", result.Detail)
	}
	return nil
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
	name := r.PathValue("provider")
	desc, ok := provider.Lookup(name)
	if !ok || desc.NewOAuth == nil || desc.ValidateBundle == nil {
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
	if err := desc.ValidateBundle(req.TokenBundle); err != nil {
		writeErr(w, 400, "OAuth token bundle requires re-login")
		return
	}
	s.saveOAuthProfile(w, pg, req, desc)
}

func (s *Server) saveOAuthProfile(w http.ResponseWriter, pg *db.DB, req oauthEnrollRequest, desc provider.Descriptor) {
	p := &db.LLMProfile{ID: req.ID, Name: strings.TrimSpace(req.Name), Model: strings.TrimSpace(req.Model), BaseURL: strings.TrimSpace(req.BaseURL), Kind: "oauth", CredentialSourceRef: desc.Name, Format: desc.Format, CredentialVerificationState: "ready", Streaming: true}
	if p.Name == "" || p.Model == "" {
		writeErr(w, 400, "OAuth profile name and model are required")
		return
	}
	if p.ID > 0 {
		existing, err := pg.ProfileByID(p.ID)
		if err != nil || existing == nil || existing.Kind != "oauth" || existing.CredentialSourceRef != desc.Name {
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
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "state": "ready", "provider": desc.Name})
}

const oauthSessionCookie = "forge_oauth_session"

const codexOAuthTokenURL = "https://auth.openai.com/oauth/token"

// The exchange and metadata functions are swapped in tests so no test reaches
// a live token endpoint.
var (
	codexExchange       = oauth.ExchangeCodexCode
	claudeExchange      = oauth.ExchangeClaudeCode
	claudeClientIDFetch = oauth.FetchClaudeClientID
)

// deviceAuthProviders holds only verified RFC 8628 contracts; it stays empty until one is verified.
type deviceAuthProvider struct {
	DeviceAuthURL string
	TokenURL      string
	ClientID      string
	Scope         string
	Bundle        func(oauth.DeviceToken) ([]byte, error)
}

var deviceAuthProviders = map[string]deviceAuthProvider{}

func (s *Server) pgOAuthDeviceStart(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	name := r.PathValue("provider")
	cfg, ok := deviceAuthProviders[name]
	if !ok {
		writeErr(w, 404, "in-app device sign-in is not supported for this provider")
		return
	}
	var req struct {
		ProfileID int64 `json:"profile_id"`
	}
	if !decodeLLMManagementRequest(w, r, &req) {
		return
	}
	client, err := oauthHTTPClient("")
	if err != nil {
		writeErr(w, 500, "could not start device sign-in")
		return
	}
	dc, err := oauth.BeginDeviceCode(r.Context(), client, cfg.DeviceAuthURL, cfg.ClientID, cfg.Scope)
	if err != nil {
		writeErr(w, 502, "could not start device sign-in")
		return
	}
	nonce, err := oauthSessionNonce(w, r)
	if err != nil {
		writeErr(w, 500, "could not start device sign-in")
		return
	}
	state, err := oauth.NewLoginState()
	if err != nil {
		writeErr(w, 500, "could not start device sign-in")
		return
	}
	ttl := time.Duration(dc.ExpiresIn) * time.Second
	if ttl > 15*time.Minute {
		ttl = 15 * time.Minute
	}
	if err := pg.CreateOAuthLoginState(state, db.OAuthLoginState{Provider: name, ProfileID: req.ProfileID, SessionNonce: nonce, ClientID: cfg.ClientID, DeviceCode: dc.DeviceCode}, ttl, 5); err != nil {
		writeErr(w, 500, "could not start device sign-in")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"state": state, "user_code": dc.UserCode, "verification_uri": dc.VerificationURI,
		"verification_uri_complete": dc.VerificationURIComplete, "expires_in": int(ttl.Seconds()), "interval": dc.Interval,
	})
}

// pgOAuthDevicePoll performs one RFC 8628 poll; the device code stays server-side.
func (s *Server) pgOAuthDevicePoll(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	name := r.PathValue("provider")
	cfg, ok := deviceAuthProviders[name]
	if !ok {
		writeErr(w, 404, "in-app device sign-in is not supported for this provider")
		return
	}
	var req struct {
		ID      int64  `json:"id"`
		Name    string `json:"name"`
		Model   string `json:"model"`
		BaseURL string `json:"base_url"`
		State   string `json:"state"`
	}
	if !decodeLLMManagementRequest(w, r, &req) {
		return
	}
	if req.State == "" {
		writeErr(w, 400, "state is required")
		return
	}
	cookie, err := r.Cookie(oauthSessionCookie)
	if err != nil || cookie.Value == "" {
		writeErr(w, 400, "OAuth session cookie is missing; restart the sign-in")
		return
	}
	pending, err := pg.PeekOAuthLoginState(req.State, name, cookie.Value)
	if err != nil {
		writeErr(w, 400, "OAuth login state is invalid or expired; restart the sign-in")
		return
	}
	if pending.DeviceCode == "" {
		writeErr(w, 400, "OAuth login state is not a device sign-in")
		return
	}
	if pending.ProfileID != 0 && req.ID != 0 && pending.ProfileID != req.ID {
		writeErr(w, 400, "OAuth login profile mismatch")
		return
	}
	if req.ID == 0 {
		req.ID = pending.ProfileID
	}
	client, err := oauthHTTPClient("")
	if err != nil {
		writeErr(w, 500, "could not complete device sign-in")
		return
	}
	token, err := oauth.PollDeviceToken(r.Context(), client, cfg.TokenURL, cfg.ClientID, pending.DeviceCode)
	switch {
	case errors.Is(err, oauth.ErrDevicePending):
		writeJSON(w, http.StatusOK, map[string]any{"status": "pending"})
		return
	case errors.Is(err, oauth.ErrDeviceSlowDown):
		writeJSON(w, http.StatusOK, map[string]any{"status": "slow_down"})
		return
	case errors.Is(err, oauth.ErrDeviceExpired), errors.Is(err, oauth.ErrDeviceDenied):
		_ = pg.CancelOAuthLoginState(req.State, name, cookie.Value)
		status := "expired"
		if errors.Is(err, oauth.ErrDeviceDenied) {
			status = "denied"
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": status})
		return
	case err != nil:
		writeErr(w, 502, "device sign-in failed")
		return
	}
	bundle, err := cfg.Bundle(token)
	if err != nil {
		writeErr(w, 400, "device sign-in returned an unusable bundle")
		return
	}
	if _, err := pg.ConsumeOAuthLoginState(req.State, name, cookie.Value); err != nil {
		writeErr(w, 400, "OAuth login state is invalid or expired; restart the sign-in")
		return
	}
	desc, ok := provider.Lookup(name)
	if !ok || desc.NewOAuth == nil {
		writeErr(w, 404, "unknown OAuth provider")
		return
	}
	s.saveOAuthProfile(w, pg, oauthEnrollRequest{ID: req.ID, Name: req.Name, Model: req.Model, BaseURL: req.BaseURL, Flow: "device-code", TokenBundle: bundle}, desc)
}

func (s *Server) pgOAuthDeviceCancel(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	name := r.PathValue("provider")
	var req struct {
		State string `json:"state"`
	}
	if !decodeLLMManagementRequest(w, r, &req) {
		return
	}
	cookie, err := r.Cookie(oauthSessionCookie)
	if err != nil || cookie.Value == "" {
		writeErr(w, 400, "OAuth session cookie is missing; restart the sign-in")
		return
	}
	if err := pg.CancelOAuthLoginState(req.State, name, cookie.Value); err != nil {
		writeErr(w, 500, "could not cancel device sign-in")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "cancelled"})
}

func oauthSessionNonce(w http.ResponseWriter, r *http.Request) (string, error) {
	if c, err := r.Cookie(oauthSessionCookie); err == nil && len(c.Value) >= 16 {
		return c.Value, nil
	}
	nonce, err := randomToken(32)
	if err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{Name: oauthSessionCookie, Value: nonce, Path: "/api/llm/oauth", MaxAge: 600, HttpOnly: true, Secure: r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https", SameSite: http.SameSiteLaxMode})
	return nonce, nil
}

func (s *Server) pgOAuthLogin(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	name := r.PathValue("provider")
	if name != "codex" && name != "claude" {
		writeErr(w, 404, "in-app OAuth login is not supported for this provider")
		return
	}
	var req struct {
		ProfileID   int64  `json:"profile_id"`
		RedirectURI string `json:"redirect_uri"`
		ClientID    string `json:"client_id"`
	}
	if !decodeLLMManagementRequest(w, r, &req) {
		return
	}
	pkce, err := oauth.NewPKCE()
	if err != nil {
		writeErr(w, 500, "could not start OAuth login")
		return
	}
	state, err := oauth.NewLoginState()
	if err != nil {
		writeErr(w, 500, "could not start OAuth login")
		return
	}
	var authURL string
	switch name {
	case "codex":
		if req.RedirectURI == "" {
			req.RedirectURI = "http://127.0.0.1:1455/auth/callback"
		}
		if req.ClientID == "" {
			req.ClientID = "dynamic_agent_client"
		}
		authURL, err = oauth.CodexAuthorizeURL(pkce.Challenge, state, req.RedirectURI, req.ClientID)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	case "claude":
		req.RedirectURI = oauth.ClaudeLoginRedirect
		client, cerr := oauthHTTPClient("")
		if cerr != nil {
			writeErr(w, 500, "could not start OAuth login")
			return
		}
		req.ClientID, err = claudeClientIDFetch(r.Context(), client, oauth.ClaudeClientMetadataURL)
		if err != nil {
			writeErr(w, 502, "could not fetch claude client metadata")
			return
		}
		authURL, err = oauth.ClaudeAuthorizeURL(req.ClientID, pkce.Challenge, state)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	nonce, err := oauthSessionNonce(w, r)
	if err != nil {
		writeErr(w, 500, "could not start OAuth login")
		return
	}
	if err := pg.CreateOAuthLoginState(state, db.OAuthLoginState{Provider: name, ProfileID: req.ProfileID, SessionNonce: nonce, CodeVerifier: pkce.Verifier, RedirectURI: req.RedirectURI, ClientID: req.ClientID}, 10*time.Minute, 5); err != nil {
		writeErr(w, 500, "could not start OAuth login")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"authorize_url": authURL, "state": state, "expires_in": 600})
}

// pgOAuthComplete exchanges the authorization code and enrolls the profile. The
// pending state is bound to the browser-session cookie and is single use.
func (s *Server) pgOAuthComplete(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	name := r.PathValue("provider")
	if name != "codex" && name != "claude" {
		writeErr(w, 404, "in-app OAuth login is not supported for this provider")
		return
	}
	var req struct {
		ID      int64  `json:"id"`
		Name    string `json:"name"`
		Model   string `json:"model"`
		BaseURL string `json:"base_url"`
		State   string `json:"state"`
		Code    string `json:"code"`
	}
	if !decodeLLMManagementRequest(w, r, &req) {
		return
	}
	if req.State == "" || req.Code == "" {
		writeErr(w, 400, "state and code are required")
		return
	}
	cookie, err := r.Cookie(oauthSessionCookie)
	if err != nil || cookie.Value == "" {
		writeErr(w, 400, "OAuth session cookie is missing; restart the sign-in")
		return
	}
	pending, err := pg.ConsumeOAuthLoginState(req.State, name, cookie.Value)
	if err != nil {
		writeErr(w, 400, "OAuth login state is invalid or expired; restart the sign-in")
		return
	}
	if pending.DeviceCode != "" {
		writeErr(w, 400, "device sign-in must be completed through the device poll endpoint")
		return
	}
	if pending.ProfileID != 0 && req.ID != 0 && pending.ProfileID != req.ID {
		writeErr(w, 400, "OAuth login profile mismatch")
		return
	}
	if req.ID == 0 {
		req.ID = pending.ProfileID
	}
	client, err := oauthHTTPClient("")
	if err != nil {
		writeErr(w, 500, "could not complete OAuth login")
		return
	}
	var bundle []byte
	switch name {
	case "codex":
		token, xerr := codexExchange(r.Context(), client, codexOAuthTokenURL, req.Code, pending.CodeVerifier, pending.RedirectURI, pending.ClientID)
		if xerr != nil {
			writeErr(w, 400, "OAuth token exchange failed; restart the sign-in")
			return
		}
		bundle, err = oauth.CodexAuthBundle(token)
	case "claude":
		token, xerr := claudeExchange(r.Context(), client, oauth.ClaudeTokenURL, req.Code, pending.CodeVerifier, pending.ClientID)
		if xerr != nil {
			writeErr(w, 400, "OAuth token exchange failed; restart the sign-in")
			return
		}
		bundle, err = oauth.ClaudeAuthBundle(token)
	}
	if err != nil {
		writeErr(w, 400, "OAuth token exchange returned an unusable bundle")
		return
	}
	desc, ok := provider.Lookup(name)
	if !ok || desc.NewOAuth == nil {
		writeErr(w, 404, "unknown OAuth provider")
		return
	}
	s.saveOAuthProfile(w, pg, oauthEnrollRequest{ID: req.ID, Name: req.Name, Model: req.Model, BaseURL: req.BaseURL, Flow: "browser-pkce", TokenBundle: bundle}, desc)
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
		result := s.probeProfile(r.Context(), p)
		if !result.Healthy {
			state, class, message := "failed", "probe", "OAuth profile verification failed"
			if errors.Is(result.Err, oauth.ErrReLoginRequired) || result.Status == http.StatusUnauthorized {
				state, class, message = "expired", "auth", "OAuth profile requires re-login"
			}
			_, _ = pg.Exec(`UPDATE llm_profiles SET credential_verification_state=$2,credential_verified_at=NULL,credential_last_error=$3 WHERE id=$1 AND kind='oauth'`, id, state, class)
			s.invalidateProfileAgents()
			writeErr(w, http.StatusConflict, message)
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
