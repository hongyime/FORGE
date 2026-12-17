package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ErrLoginUnsupported means this provider has no verified in-app authorize
// contract in the codebase; import a completed bundle or use the host CLI
// broker instead of guessing endpoints.
var ErrLoginUnsupported = errors.New("OAuth login is not supported for this provider; import a bundle or use the host CLI broker")

// CodexAuthorizeBase is the verified ChatGPT sign-in endpoint.
const CodexAuthorizeBase = "https://auth.openai.com/api/accounts/authorize"

// CodexScope is the scope set the Codex CLI sign-in uses.
const CodexScope = "openid profile email offline_access"

// Claude sign-in constants extracted from the installed Claude Code artifact.
const (
	ClaudeAuthorizeBase     = "https://claude.com/cai/oauth/authorize"
	ClaudeClientMetadataURL = "https://claude.ai/oauth/claude-code-client-metadata"
	ClaudeLoginRedirect     = "https://platform.claude.com/oauth/code/callback"
	ClaudeTokenURL          = "https://platform.claude.com/v1/oauth/token"
	ClaudeLoginScope        = "org:create_api_key user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload"
)

// PKCE is one verifier/challenge pair (RFC 7636, S256).
type PKCE struct {
	Verifier  string
	Challenge string
}

func randomURLToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// NewPKCE returns a fresh verifier and its S256 challenge.
func NewPKCE() (PKCE, error) {
	verifier, err := randomURLToken()
	if err != nil {
		return PKCE{}, err
	}
	sum := sha256.Sum256([]byte(verifier))
	return PKCE{Verifier: verifier, Challenge: base64.RawURLEncoding.EncodeToString(sum[:])}, nil
}

// NewLoginState returns an unguessable OAuth state value.
func NewLoginState() (string, error) { return randomURLToken() }

var (
	reCodexState     = regexp.MustCompile(`^[\w-]{16,128}$`)
	reCodexChallenge = regexp.MustCompile(`^[\w-]{43}$`)
	reCodexRedirect  = regexp.MustCompile(`^http://127\.0\.0\.1:[1-9]\d{0,4}/auth/callback$`)
	reCodexClientID  = regexp.MustCompile(`^(dynamic_agent_client|oaiapp_[\w-]+)$`)
)

// CodexAuthorizeURL builds the ChatGPT sign-in URL. Every input is validated
// with the same rules the Codex CLI applies to its callback.
func CodexAuthorizeURL(challenge, state, redirectURI, clientID string) (string, error) {
	switch {
	case !reCodexChallenge.MatchString(challenge):
		return "", errors.New("codex authorize: invalid code challenge")
	case !reCodexState.MatchString(state):
		return "", errors.New("codex authorize: invalid state")
	case !reCodexRedirect.MatchString(redirectURI):
		return "", errors.New("codex authorize: redirect must be http://127.0.0.1:<port>/auth/callback")
	case !reCodexClientID.MatchString(clientID):
		return "", errors.New("codex authorize: invalid client id")
	}
	u, err := url.Parse(CodexAuthorizeBase)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", CodexScope)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("state", state)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// CodexToken is one parsed token response. It is never formatted.
type CodexToken struct {
	AccessToken  string
	IDToken      string
	RefreshToken string
}

// ExchangeCodexCode swaps an authorization code for tokens. Errors carry only
// the status or the missing field names, never the response body.
func ExchangeCodexCode(ctx context.Context, client *http.Client, tokenURL, code, verifier, redirectURI, clientID string) (CodexToken, error) {
	if client == nil {
		client = http.DefaultClient
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", clientID)
	form.Set("code_verifier", verifier)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return CodexToken{}, err
	}
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	req.Header.Set("accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return CodexToken{}, fmt.Errorf("codex token exchange: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return CodexToken{}, fmt.Errorf("codex token exchange failed (HTTP %d)", resp.StatusCode)
	}
	var payload struct {
		AccessToken  string `json:"access_token"`
		IDToken      string `json:"id_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return CodexToken{}, errors.New("codex token exchange returned malformed JSON")
	}
	var missing []string
	for name, v := range map[string]string{"access_token": payload.AccessToken, "id_token": payload.IDToken, "refresh_token": payload.RefreshToken} {
		if v == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return CodexToken{}, fmt.Errorf("codex token exchange missing fields: %s", strings.Join(missing, ", "))
	}
	return CodexToken{AccessToken: payload.AccessToken, IDToken: payload.IDToken, RefreshToken: payload.RefreshToken}, nil
}

// CodexAuthBundle builds the auth.json shape the existing Codex adapter reads
// and validates it before it can reach the token store.
func CodexAuthBundle(t CodexToken) ([]byte, error) {
	raw, err := json.Marshal(map[string]any{
		"auth_mode": "chatgpt",
		"tokens": map[string]any{
			"access_token":  t.AccessToken,
			"refresh_token": t.RefreshToken,
			"id_token":      t.IDToken,
		},
	})
	if err != nil {
		return nil, err
	}
	if err := ValidateCodexAuthJSON(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// ClaudeToken is one parsed Claude token response. It is never formatted.
type ClaudeToken struct {
	AccessToken  string
	RefreshToken string
	ExpiresAt    int64
}

// FetchClaudeClientID reads the public client id from Anthropic's metadata
// document; the id is deliberately never hard-coded.
func FetchClaudeClientID(ctx context.Context, client *http.Client, metadataURL string) (string, error) {
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metadataURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("claude client metadata: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("claude client metadata failed (HTTP %d)", resp.StatusCode)
	}
	var meta struct {
		ClientID string `json:"client_id"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&meta); err != nil || meta.ClientID == "" {
		return "", errors.New("claude client metadata returned no client id")
	}
	return meta.ClientID, nil
}

// ClaudeAuthorizeURL builds the Claude Code sign-in URL.
func ClaudeAuthorizeURL(clientID, challenge, state string) (string, error) {
	switch {
	case strings.TrimSpace(clientID) == "":
		return "", errors.New("claude authorize: client id required")
	case !reCodexChallenge.MatchString(challenge):
		return "", errors.New("claude authorize: invalid code challenge")
	case !reCodexState.MatchString(state):
		return "", errors.New("claude authorize: invalid state")
	}
	u, err := url.Parse(ClaudeAuthorizeBase)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("client_id", clientID)
	q.Set("response_type", "code")
	q.Set("redirect_uri", ClaudeLoginRedirect)
	q.Set("scope", ClaudeLoginScope)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("state", state)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// ExchangeClaudeCode swaps the pasted authorization code for tokens. The
// Claude token endpoint takes a JSON body.
func ExchangeClaudeCode(ctx context.Context, client *http.Client, tokenURL, code, verifier, clientID string) (ClaudeToken, error) {
	if client == nil {
		client = http.DefaultClient
	}
	payload, err := json.Marshal(map[string]string{
		"grant_type": "authorization_code", "code": code,
		"redirect_uri": ClaudeLoginRedirect, "client_id": clientID, "code_verifier": verifier,
	})
	if err != nil {
		return ClaudeToken{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(string(payload)))
	if err != nil {
		return ClaudeToken{}, err
	}
	req.Header.Set("content-type", "application/json")
	req.Header.Set("accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return ClaudeToken{}, fmt.Errorf("claude token exchange: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ClaudeToken{}, fmt.Errorf("claude token exchange failed (HTTP %d)", resp.StatusCode)
	}
	var out struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return ClaudeToken{}, errors.New("claude token exchange returned malformed JSON")
	}
	if out.AccessToken == "" || out.RefreshToken == "" {
		return ClaudeToken{}, errors.New("claude token exchange missing access_token or refresh_token")
	}
	if out.ExpiresIn <= 0 {
		out.ExpiresIn = 3600
	}
	return ClaudeToken{AccessToken: out.AccessToken, RefreshToken: out.RefreshToken, ExpiresAt: time.Now().Add(time.Duration(out.ExpiresIn) * time.Second).Unix()}, nil
}

// ClaudeAuthBundle builds the credentials shape the Claude adapter validates.
func ClaudeAuthBundle(t ClaudeToken) ([]byte, error) {
	raw, err := json.Marshal(map[string]any{"claudeAiOauth": map[string]any{
		"accessToken": t.AccessToken, "refreshToken": t.RefreshToken, "expiresAt": t.ExpiresAt,
	}})
	if err != nil {
		return nil, err
	}
	if err := ValidateClaudeBundle(raw); err != nil {
		return nil, err
	}
	return raw, nil
}
