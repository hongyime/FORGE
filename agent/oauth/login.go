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
)

// ErrLoginUnsupported means this provider has no verified in-app authorize
// contract in the codebase; import a completed bundle or use the host CLI
// broker instead of guessing endpoints.
var ErrLoginUnsupported = errors.New("OAuth login is not supported for this provider; import a bundle or use the host CLI broker")

// CodexAuthorizeBase is the verified ChatGPT sign-in endpoint.
const CodexAuthorizeBase = "https://auth.openai.com/api/accounts/authorize"

// CodexScope is the scope set the Codex CLI sign-in uses.
const CodexScope = "openid profile email offline_access"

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
