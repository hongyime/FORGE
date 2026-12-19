package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// ---------- LLM profiles ----------

type LLMProfile struct {
	ID            int64   `json:"id"`
	Name          string  `json:"name"`
	Format        string  `json:"format"`
	BaseURL       string  `json:"base_url,omitempty"`
	Proxy         string  `json:"proxy,omitempty"`
	Model         string  `json:"model"`
	APIKey        string  `json:"-"` // never serialized to UI
	APIKeyHint    string  `json:"api_key_hint,omitempty"`
	RatePerSecond float64 `json:"rate_per_second"`
	RatePerMinute float64 `json:"rate_per_minute"`
	// MaxConcurrent caps in-flight requests for this provider instance. Zero
	// retains the historical unlimited behavior.
	MaxConcurrent int `json:"max_concurrent"`
	// ContextWindowK is the model's context window in K tokens, used to size
	// compaction thresholds. 0 = use a 200K default; capped at 1000 (1M).
	ContextWindowK int `json:"context_window_k"`

	ThinkingType string `json:"thinking_type"`

	ReasoningEffort string `json:"reasoning_effort"`
	IsDefault       bool   `json:"is_default"`
	// Priority orders the failover chain: higher goes first. The ACTIVE profile
	// (IsDefault) always heads the chain regardless of this value.
	Priority int `json:"priority"`
	// PoolExclude=true keeps this profile out of the failover chain -- it stays
	// usable when an agent/task binds it explicitly, it just never gets picked up
	// as a fallback target.
	PoolExclude bool `json:"pool_exclude"`
	// Streaming selects the wire protocol: true (default) = streaming (SSE);
	// false = real non-streaming (stream:false, single JSON response via
	// Provider.Complete). Non-streaming sidesteps flaky gateway SSE at the cost of
	// live in-run progress. Maps to agent.Config.Stream.
	Streaming bool `json:"streaming"`
	// MaxTokens caps a single reply's output in tokens. 0 = send no cap and let
	// the endpoint's own default apply (the historical behaviour). Unlike
	// ContextWindowK -- the model's total capacity, used locally to size compaction
	// -- this value travels with every request.
	MaxTokens int `json:"max_tokens"`
	// MaxTokensField picks the request key carrying MaxTokens, for format
	// "openai" only: "" = max_tokens (default); "max_completion_tokens" = the
	// newer key, which OpenAI's reasoning models require and whose budget covers
	// reasoning tokens plus visible output. Ignored by anthropic and
	// openai-responses, which name the field themselves.
	MaxTokensField string `json:"max_tokens_field"`
	// SessionHeaderKey, when non-empty, names a custom HTTP header sent on every
	// request built from this profile; its value is the current run's session id
	// (chat conversation / worker intent). For gateways that key prompt caching
	// or sticky routing off a session-id header. "" = not sent. Maps to
	// agent.Config.SessionHeaderKey.
	SessionHeaderKey string `json:"session_header_key"`
	// Kind selects the provider category: "" / "http" (zero value) = the
	// historical HTTP-compatible endpoint path; "cli" = a locally installed CLI
	// adapter; "oauth" = a direct OAuth adapter whose token bundle is stored
	// separately and encrypted. An explicit category, NOT a disguised base URL.
	// Old databases scan as http via COALESCE in profileCols.
	Kind string `json:"kind"`
	// CLIAdapter names the CLI backend when Kind=="cli"; empty for HTTP profiles.
	// DB CHECK llm_profiles_kind_check pins the (kind, cli_adapter) pairs.
	CLIAdapter string `json:"cli_adapter"`
	// CLIExePath optionally overrides the CLI executable the adapter spawns
	// (design section 8 editor field, cli-adapter-codex-design.md). Empty = LookPath("codex").
	CLIExePath string `json:"cli_exe_path"`
	// CLIHome is retained only to scrub historical rows; profiles no longer
	// serialize or use a user-supplied credentials path.
	CLIHome string `json:"-"`
	// Credential metadata is non-secret. OAuth bundles stay in their dedicated
	// encrypted table and never serialize with a profile.
	CredentialSource            string     `json:"credential_source"`
	CredentialSourceRef         string     `json:"credential_source_ref,omitempty"`
	AllowUnverifiedDispatch     bool       `json:"allow_unverified_dispatch"`
	CredentialAccountHint       string     `json:"credential_account_hint,omitempty"`
	CredentialVerificationState string     `json:"credential_verification_state"`
	CredentialVerifiedAt        *time.Time `json:"credential_verified_at,omitempty"`
	CredentialLastError         string     `json:"credential_last_error,omitempty"`
	// Retry overrides this profile's share of the retry ladder. Zero value =
	// inherit the global policy (LLMRetryPolicy), so an untouched profile behaves
	// exactly as before. See RetryOverride.
	Retry RetryOverride `json:"retry"`
}

// RetryOverride is one profile's optional override of the three retry layers

// (stream). Each rule's zero value means "inherit the global policy"; see
// RetryRule for the -1 / 0 / >0 semantics.
type RetryOverride struct {
	Connect RetryRule `json:"connect"`
	Empty   RetryRule `json:"empty"`
	Stream  RetryRule `json:"stream"`
}

// profileCols is the read column list (hint variant, no api key) shared by the
// list query; profileColsKey is the same with api_key for the single-row loads.
const profileRetryCols = `COALESCE(retry_connect_attempts,0),COALESCE(retry_connect_interval_ms,0),COALESCE(retry_empty_attempts,0),COALESCE(retry_empty_interval_ms,0),COALESCE(retry_stream_attempts,0),COALESCE(retry_stream_interval_ms,0)`
const profileCols = `id,name,format,COALESCE(base_url,''),COALESCE(proxy,''),model,COALESCE(api_key_hint,''),rate_per_second,rate_per_minute,COALESCE(max_concurrent,0),context_window_k,COALESCE(reasoning_effort,''),is_default,priority,pool_exclude,COALESCE(thinking_type,''),COALESCE(streaming,true),COALESCE(max_tokens,0),COALESCE(max_tokens_field,''),COALESCE(session_header_key,''),` + profileRetryCols + `,COALESCE(kind,'http'),COALESCE(cli_adapter,''),COALESCE(cli_exe_path,''),COALESCE(cli_home,''),COALESCE(credential_source,''),COALESCE(credential_source_ref,''),COALESCE(allow_unverified_dispatch,false),COALESCE(credential_account_hint,''),COALESCE(credential_verification_state,'unverified'),credential_verified_at,COALESCE(credential_last_error,'')`
const profileColsKey = `id,name,format,COALESCE(base_url,''),COALESCE(proxy,''),model,COALESCE(api_key,''),rate_per_second,rate_per_minute,COALESCE(max_concurrent,0),context_window_k,COALESCE(reasoning_effort,''),is_default,priority,pool_exclude,COALESCE(thinking_type,''),COALESCE(streaming,true),COALESCE(max_tokens,0),COALESCE(max_tokens_field,''),COALESCE(session_header_key,''),` + profileRetryCols + `,COALESCE(kind,'http'),COALESCE(cli_adapter,''),COALESCE(cli_exe_path,''),COALESCE(cli_home,''),COALESCE(credential_source,''),COALESCE(credential_source_ref,''),COALESCE(allow_unverified_dispatch,false),COALESCE(credential_account_hint,''),COALESCE(credential_verification_state,'unverified'),credential_verified_at,COALESCE(credential_last_error,'')`

// scanProfile reads one row in the profileCols / profileColsKey column order. The
// 7th column lands in APIKeyHint or APIKey depending on which list the caller used.

// fixed END of both column lists -- AFTER the six retry integers, because scanProfile
// reads the retry targets before the string targets. The kind column holds a string
// ("cli"/"http"): if these ever drift before the retry block, the int scan targets
// receive "cli" and every non-empty table scan fails (profile list 500, seen live
// 2026-10-22). Keep both sorts of positions in sync when touching either side.
func scanProfile(sc interface{ Scan(...any) error }, into *string, p *LLMProfile) error {
	return sc.Scan(&p.ID, &p.Name, &p.Format, &p.BaseURL, &p.Proxy, &p.Model, into,
		&p.RatePerSecond, &p.RatePerMinute, &p.MaxConcurrent, &p.ContextWindowK, &p.ReasoningEffort, &p.IsDefault, &p.Priority, &p.PoolExclude, &p.ThinkingType, &p.Streaming,
		&p.MaxTokens, &p.MaxTokensField, &p.SessionHeaderKey,
		&p.Retry.Connect.Attempts, &p.Retry.Connect.IntervalMS,
		&p.Retry.Empty.Attempts, &p.Retry.Empty.IntervalMS,
		&p.Retry.Stream.Attempts, &p.Retry.Stream.IntervalMS,
		&p.Kind, &p.CLIAdapter, &p.CLIExePath, &p.CLIHome,
		&p.CredentialSource, &p.CredentialSourceRef, &p.AllowUnverifiedDispatch, &p.CredentialAccountHint, &p.CredentialVerificationState,
		&p.CredentialVerifiedAt, &p.CredentialLastError)
}

func (d *DB) ListProfiles() ([]*LLMProfile, error) {
	rows, err := d.Query(`SELECT ` + profileCols + ` FROM llm_profiles WHERE merged_into IS NULL ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*LLMProfile
	for rows.Next() {
		var p LLMProfile
		if err := scanProfile(rows, &p.APIKeyHint, &p); err != nil {
			return nil, err
		}
		out = append(out, &p)
	}
	return out, rows.Err()
}

// ActiveProfile returns the default (active) profile with its api key, or nil.
func (d *DB) ActiveProfile() (*LLMProfile, error) {
	var p LLMProfile
	err := scanProfile(d.QueryRow(`SELECT `+profileColsKey+` FROM llm_profiles WHERE is_default AND merged_into IS NULL LIMIT 1`), &p.APIKey, &p)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if p.APIKey, err = d.openSecret(p.APIKey); err != nil {
		return nil, fmt.Errorf("profile %d api key: %w", p.ID, err)
	}
	return &p, nil
}

// ProfileByID returns one profile with its api key by id, or nil if not found.
// Used to run a task on a specific (non-default) LLM profile. A folded duplicate
// resolves to its canonical row so existing bindings keep working.
func (d *DB) ProfileByID(id int64) (*LLMProfile, error) {
	var p LLMProfile
	err := scanProfile(d.QueryRow(`SELECT `+profileColsKey+` FROM llm_profiles
WHERE id = COALESCE((SELECT merged_into FROM llm_profiles WHERE id=$1), $1)`, id), &p.APIKey, &p)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if p.APIKey, err = d.openSecret(p.APIKey); err != nil {
		return nil, fmt.Errorf("profile %d api key: %w", p.ID, err)
	}
	return &p, nil
}

// PoolProfiles returns the failover chain in run order, api keys included: the
// active profile first, then every other keyed profile that isn't excluded, by
// priority DESC (id ASC to stay stable). Profiles without an api key can't serve
// a request, so they never enter the chain -- except credential-owned CLI and
// ready OAuth profiles. An unready OAuth profile aborts selection with a
// re-login error rather than falling back to a paid or CLI profile.
func (d *DB) PoolProfiles() ([]*LLMProfile, error) {
	var oauthBlocked bool
	if err := d.QueryRow(`SELECT EXISTS(
SELECT 1 FROM llm_profiles
WHERE kind='oauth' AND merged_into IS NULL AND (is_default OR NOT pool_exclude)
  AND credential_verification_state <> 'ready')`).Scan(&oauthBlocked); err != nil {
		return nil, err
	}
	if oauthBlocked {
		return nil, ErrOAuthReLoginRequired
	}
	rows, err := d.Query(`SELECT ` + profileColsKey + ` FROM llm_profiles
WHERE ((COALESCE(api_key,'') <> '' AND COALESCE(kind,'http') NOT IN ('cli','oauth'))
       OR (COALESCE(kind,'http') = 'cli'
           AND COALESCE(credential_verification_state,'unverified') NOT IN ('failed','unbound')
           AND (COALESCE(credential_verification_state,'unverified') = 'ready'
                OR COALESCE(allow_unverified_dispatch,false)))
       OR (COALESCE(kind,'http') = 'oauth'
           AND COALESCE(credential_verification_state,'unverified') = 'ready'))
  AND (is_default OR NOT pool_exclude)
  AND merged_into IS NULL
ORDER BY is_default DESC, priority DESC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*LLMProfile
	for rows.Next() {
		var p LLMProfile
		if err := scanProfile(rows, &p.APIKey, &p); err != nil {
			return nil, err
		}
		if p.APIKey, err = d.openSecret(p.APIKey); err != nil {
			return nil, fmt.Errorf("profile %d api key: %w", p.ID, err)
		}
		out = append(out, &p)
	}
	return out, rows.Err()
}

// cliAdapterAllow is the DB-level allow-set for kind='cli' profiles. It must
// stay in sync with the CLI adapter registry (agent/cli) and the CHECK in
// migrations/0001_initial.sql -- a row is storable only when all three agree.
var cliAdapterAllow = map[string]bool{
	"codex": true, "claude": true, "gemini": true,
	"opencode": true, "pi": true, "agy": true, "copilot": true,
	"kiro-cli": true,
}

// DuplicateLLMProfileError reports a save refused because another unmerged
// profile already has the same canonical fingerprint.
type DuplicateLLMProfileError struct {
	ID   int64
	Name string
}

func (e *DuplicateLLMProfileError) Error() string {
	return "LLM profile already exists: " + e.Name
}

// ProfileFingerprint hashes the fields that make two profiles functionally
// identical. The NUL separator cannot occur in PostgreSQL text, so distinct
// field lists can never collide.
func ProfileFingerprint(p *LLMProfile, hint string) string {
	kind := strings.ToLower(strings.TrimSpace(p.Kind))
	if kind == "" {
		kind = "http"
	}
	canonical := strings.Join([]string{
		kind,
		strings.ToLower(strings.TrimSpace(p.CLIAdapter)),
		strings.TrimSpace(p.Model),
		normalizeBaseURL(p.BaseURL),
		strings.TrimSpace(hint),
	}, "\x00")
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// normalizeBaseURL trims, drops trailing slashes, and lowercases only the scheme
// and host; the path keeps its case.
func normalizeBaseURL(raw string) string {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if !strings.Contains(s, "://") {
		return s
	}
	u, err := url.Parse(s)
	if err != nil {
		return s
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	return u.String()
}

// SaveProfile inserts (id==0) or updates a profile. Empty apiKey on update keeps existing.
func (d *DB) SaveProfile(p *LLMProfile) (int64, error) {
	if p.MaxConcurrent < 0 {
		return 0, errors.New("max_concurrent must not be negative")
	}

	switch p.Kind {
	case "":
		p.Kind = "http"
		p.CLIAdapter = ""
	case "http":
		p.CLIAdapter = ""
		p.CLIExePath = ""
		p.CLIHome = ""
		p.CredentialSourceRef = ""
		p.AllowUnverifiedDispatch = false
	case "cli":
		if p.CLIAdapter == "" {
			p.CLIAdapter = "codex"
		}
		if !cliAdapterAllow[p.CLIAdapter] {
			return 0, fmt.Errorf("unknown cli adapter %q (supported: agy, claude, codex, copilot, gemini, kiro-cli, opencode, pi)", p.CLIAdapter)
		}

		p.APIKey = ""
		p.APIKeyHint = ""
		p.CLIHome = ""
		if strings.TrimSpace(p.CredentialSourceRef) == "" {
			p.CredentialSourceRef = "unbound"
		}
		if p.Format == "" {
			p.Format = "anthropic"
		}
	case "oauth":
		// OAuth tokens live only in oauth_token_bundles, sealed by the server
		// vault. An OAuth profile must never retain an HTTP key or CLI route.
		p.APIKey = ""
		p.APIKeyHint = ""
		p.CLIAdapter = ""
		p.CLIExePath = ""
		p.CLIHome = ""
		p.AllowUnverifiedDispatch = false
		if p.Format == "" {
			p.Format = "openai-responses"
		}
	default:
		return 0, fmt.Errorf("invalid llm profile kind %q", p.Kind)
	}
	if err := d.applyCredentialMetadata(p); err != nil {
		return 0, err
	}
	hint := p.APIKeyHint
	if len(p.APIKey) >= 4 {
		hint = "..." + p.APIKey[len(p.APIKey)-4:]
	}
	fingerprint := ProfileFingerprint(p, hint)
	storedKey, err := d.sealSecret(p.APIKey)
	if err != nil {
		return 0, fmt.Errorf("seal api key: %w", err)
	}
	var dupID int64
	var dupName string
	switch err := d.QueryRow(`SELECT id,name FROM llm_profiles
WHERE fingerprint=$1 AND merged_into IS NULL AND id<>$2
ORDER BY id LIMIT 1`, fingerprint, p.ID).Scan(&dupID, &dupName); err {
	case nil:
		return 0, &DuplicateLLMProfileError{ID: dupID, Name: dupName}
	case sql.ErrNoRows:
	default:
		return 0, err
	}
	r := p.Retry.Clamped()
	if p.ID == 0 {
		var id int64
		err := d.QueryRow(`INSERT INTO llm_profiles(name,format,base_url,proxy,model,api_key,api_key_hint,rate_per_second,rate_per_minute,context_window_k,reasoning_effort,priority,pool_exclude,thinking_type,streaming,max_tokens,max_tokens_field,session_header_key,kind,cli_adapter,cli_exe_path,cli_home,retry_connect_attempts,retry_connect_interval_ms,retry_empty_attempts,retry_empty_interval_ms,retry_stream_attempts,retry_stream_interval_ms,fingerprint,credential_source,credential_account_hint,credential_verification_state,credential_verified_at,credential_last_error,credential_source_ref,allow_unverified_dispatch)
VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),$5,NULLIF($6,''),NULLIF($7,''),$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,$36) RETURNING id`,
			p.Name, p.Format, p.BaseURL, p.Proxy, p.Model, storedKey, hint, p.RatePerSecond, p.RatePerMinute, p.ContextWindowK, p.ReasoningEffort, p.Priority, p.PoolExclude, p.ThinkingType, p.Streaming, p.MaxTokens, p.MaxTokensField, p.SessionHeaderKey, p.Kind, p.CLIAdapter, p.CLIExePath, p.CLIHome,
			r.Connect.Attempts, r.Connect.IntervalMS, r.Empty.Attempts, r.Empty.IntervalMS, r.Stream.Attempts, r.Stream.IntervalMS, fingerprint,
			p.CredentialSource, p.CredentialAccountHint, p.CredentialVerificationState, p.CredentialVerifiedAt, p.CredentialLastError, p.CredentialSourceRef, p.AllowUnverifiedDispatch).Scan(&id)
		if err != nil {
			return 0, err
		}
		return id, d.saveProfileMaxConcurrent(id, p.MaxConcurrent)
	}
	// CLI/OAuth rows must not take the "empty key preserves old value" branch:
	// an HTTP-to-credential-owned transition must overwrite any old API key.
	if p.APIKey == "" && p.Kind != "cli" && p.Kind != "oauth" {
		_, err := d.Exec(`UPDATE llm_profiles SET name=$1,format=$2,base_url=NULLIF($3,''),proxy=NULLIF($4,''),model=$5,rate_per_second=$6,rate_per_minute=$7,context_window_k=$8,reasoning_effort=$9,priority=$10,pool_exclude=$11,thinking_type=$12,streaming=$13,max_tokens=$14,max_tokens_field=$15,session_header_key=$16,kind=$17,cli_adapter=$18,cli_exe_path=$19,cli_home=$20,retry_connect_attempts=$21,retry_connect_interval_ms=$22,retry_empty_attempts=$23,retry_empty_interval_ms=$24,retry_stream_attempts=$25,retry_stream_interval_ms=$26,fingerprint=$27,credential_source=$28,credential_account_hint=$29,credential_verification_state=$30,credential_verified_at=$31,credential_last_error=$32,credential_source_ref=$33,allow_unverified_dispatch=$34 WHERE id=$35`,
			p.Name, p.Format, p.BaseURL, p.Proxy, p.Model, p.RatePerSecond, p.RatePerMinute, p.ContextWindowK, p.ReasoningEffort, p.Priority, p.PoolExclude, p.ThinkingType, p.Streaming, p.MaxTokens, p.MaxTokensField, p.SessionHeaderKey, p.Kind, p.CLIAdapter, p.CLIExePath, p.CLIHome,
			r.Connect.Attempts, r.Connect.IntervalMS, r.Empty.Attempts, r.Empty.IntervalMS, r.Stream.Attempts, r.Stream.IntervalMS, fingerprint,
			p.CredentialSource, p.CredentialAccountHint, p.CredentialVerificationState, p.CredentialVerifiedAt, p.CredentialLastError, p.CredentialSourceRef, p.AllowUnverifiedDispatch, p.ID)
		if err != nil {
			return p.ID, err
		}
		return p.ID, d.saveProfileMaxConcurrent(p.ID, p.MaxConcurrent)
	}
	_, err = d.Exec(`UPDATE llm_profiles SET name=$1,format=$2,base_url=NULLIF($3,''),proxy=NULLIF($4,''),model=$5,api_key=$6,api_key_hint=$7,rate_per_second=$8,rate_per_minute=$9,context_window_k=$10,reasoning_effort=$11,priority=$12,pool_exclude=$13,thinking_type=$14,streaming=$15,max_tokens=$16,max_tokens_field=$17,session_header_key=$18,kind=$19,cli_adapter=$20,cli_exe_path=$21,cli_home=$22,retry_connect_attempts=$23,retry_connect_interval_ms=$24,retry_empty_attempts=$25,retry_empty_interval_ms=$26,retry_stream_attempts=$27,retry_stream_interval_ms=$28,fingerprint=$29,credential_source=$30,credential_account_hint=$31,credential_verification_state=$32,credential_verified_at=$33,credential_last_error=$34,credential_source_ref=$35,allow_unverified_dispatch=$36 WHERE id=$37`,
		p.Name, p.Format, p.BaseURL, p.Proxy, p.Model, storedKey, hint, p.RatePerSecond, p.RatePerMinute, p.ContextWindowK, p.ReasoningEffort, p.Priority, p.PoolExclude, p.ThinkingType, p.Streaming, p.MaxTokens, p.MaxTokensField, p.SessionHeaderKey, p.Kind, p.CLIAdapter, p.CLIExePath, p.CLIHome,
		r.Connect.Attempts, r.Connect.IntervalMS, r.Empty.Attempts, r.Empty.IntervalMS, r.Stream.Attempts, r.Stream.IntervalMS, fingerprint,
		p.CredentialSource, p.CredentialAccountHint, p.CredentialVerificationState, p.CredentialVerifiedAt, p.CredentialLastError, p.CredentialSourceRef, p.AllowUnverifiedDispatch, p.ID)
	if err != nil {
		return p.ID, err
	}
	return p.ID, d.saveProfileMaxConcurrent(p.ID, p.MaxConcurrent)
}

func (d *DB) saveProfileMaxConcurrent(id int64, limit int) error {
	_, err := d.Exec(`UPDATE llm_profiles SET max_concurrent=$1 WHERE id=$2`, limit, id)
	return err
}

func (d *DB) applyCredentialMetadata(p *LLMProfile) error {
	source := "api_key"
	if p.Kind == "cli" {
		source = "cli_login"
	} else if p.Kind == "oauth" {
		source = "oauth"
	}
	if p.ID > 0 {
		existing, err := d.ProfileByID(p.ID)
		if err != nil {
			return err
		}
		if existing != nil && existing.Kind == p.Kind && existing.CredentialSource == source && existing.CredentialSourceRef == p.CredentialSourceRef {
			p.CredentialSource = existing.CredentialSource
			p.AllowUnverifiedDispatch = existing.AllowUnverifiedDispatch
			if p.CredentialAccountHint == "" {
				p.CredentialAccountHint = existing.CredentialAccountHint
			}
			if p.CredentialVerificationState == "" {
				p.CredentialVerificationState = existing.CredentialVerificationState
				p.CredentialVerifiedAt = existing.CredentialVerifiedAt
				p.CredentialLastError = existing.CredentialLastError
			}
			return nil
		}
	}
	p.CredentialSource = source
	if p.Kind == "oauth" {
		switch p.CredentialVerificationState {
		case "", "unverified":
			p.CredentialVerificationState = "unverified"
			p.CredentialVerifiedAt = nil
		case "ready":
			now := time.Now().UTC()
			p.CredentialVerifiedAt = &now
		case "failed", "expired", "unbound":
			p.CredentialVerifiedAt = nil
		default:
			return fmt.Errorf("invalid OAuth credential verification state %q", p.CredentialVerificationState)
		}
		p.CredentialLastError = ""
		return nil
	}
	if p.Kind == "cli" && p.CredentialVerificationState == "ready" && p.CredentialSourceRef != "" && p.CredentialSourceRef != "unbound" {
		now := time.Now().UTC()
		p.CredentialVerifiedAt = &now
		p.CredentialLastError = ""
		return nil
	}
	p.CredentialVerificationState = "unverified"
	if p.Kind == "cli" && (p.CredentialSourceRef == "" || p.CredentialSourceRef == "unbound") {
		p.CredentialVerificationState = "unbound"
	}
	p.CredentialVerifiedAt = nil
	p.CredentialLastError = ""
	return nil
}

// UpdateLLMCredentialVerificationWithHint stores normalized verification data and
// account hint for a CLI profile. Raw CLI output and credentials never cross this boundary.
func (d *DB) UpdateLLMCredentialVerificationWithHint(profileID int64, state, errorClass, accountHint string) error {
	if profileID <= 0 {
		return errors.New("profile id is required")
	}
	if state != "" && state != "ready" && state != "failed" && state != "unbound" {
		return fmt.Errorf("invalid credential verification state %q", state)
	}
	if errorClass != "" {
		switch errorClass {
		case "auth", "quota", "rate_limit", "adapter_incompatible", "canceled", "timeout", "host_resource":
		default:
			return fmt.Errorf("invalid credential error class %q", errorClass)
		}
	}
	_, err := d.Exec(`UPDATE llm_profiles SET
credential_verification_state=CASE WHEN $2='' THEN credential_verification_state ELSE $2 END,
credential_verified_at=CASE WHEN $2='ready' THEN now() ELSE credential_verified_at END,
credential_last_error=$3,
credential_account_hint=CASE WHEN $4='' THEN credential_account_hint ELSE $4 END
WHERE id=$1 AND kind='cli'`, profileID, state, errorClass, accountHint)
	return err
}

// UpdateLLMCredentialVerification stores only normalized verification data for
// a CLI profile. Raw CLI output and credentials never cross this boundary.
func (d *DB) UpdateLLMCredentialVerification(profileID int64, state, errorClass string) error {
	return d.UpdateLLMCredentialVerificationWithHint(profileID, state, errorClass, "")
}

// ReconcileCLIProfile records only the non-secret facts from a native status
// command. It deliberately never accepts credential contents or a source path.
func (d *DB) ReconcileCLIProfile(profileID int64, exePath, sourceRef, accountHint, state, errorClass string) error {
	if profileID <= 0 || (state != "ready" && state != "failed") {
		return errors.New("invalid CLI reconciliation")
	}
	_, err := d.Exec(`UPDATE llm_profiles SET cli_exe_path=$2, credential_source_ref=$3,
credential_account_hint=CASE WHEN $4='' THEN credential_account_hint ELSE $4 END,
credential_verification_state=$5, credential_verified_at=CASE WHEN $5='ready' THEN now() ELSE NULL END,
credential_last_error=$6, allow_unverified_dispatch=false
WHERE id=$1 AND kind='cli'`, profileID, exePath, sourceRef, accountHint, state, errorClass)
	return err
}

// SetLLMAllowUnverifiedDispatch stores the explicit warning acknowledgement.
// It is deliberately separate from profile save, so an edit cannot silently
// authorize an unverified credential source.
func (d *DB) SetLLMAllowUnverifiedDispatch(profileID int64, allow bool) error {
	_, err := d.Exec(`UPDATE llm_profiles SET allow_unverified_dispatch=$2
WHERE id=$1 AND kind='cli'`, profileID, allow)
	return err
}

// BindUnboundLLMCredentialSource performs the safe half of legacy migration:
// it records an unambiguous deployment source but deliberately leaves it
// unverified, so migration can never enable model spending by itself.
func (d *DB) BindUnboundLLMCredentialSource(profileID int64, sourceRef string) error {
	_, err := d.Exec(`UPDATE llm_profiles SET credential_source_ref=$2,
credential_verification_state='unverified', credential_verified_at=NULL,
credential_last_error='', allow_unverified_dispatch=false
WHERE id=$1 AND kind='cli' AND credential_source_ref='unbound'`, profileID, sourceRef)
	return err
}

// RevokeLLMCredential immediately removes a source from routing. Static Docker
// mounts are deployment-owned, so the caller must still redeploy to remove it.
func (d *DB) RevokeLLMCredential(profileID int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`UPDATE llm_profiles SET credential_source_ref='unbound',
allow_unverified_dispatch=false, credential_account_hint='', credential_verification_state='unbound',
credential_verified_at=NULL, credential_last_error='' WHERE id=$1 AND kind='cli'`, profileID); err != nil {
		return err
	}
	if _, err = tx.Exec(`DELETE FROM llm_cli_threads WHERE profile_id=$1`, profileID); err != nil {
		return err
	}
	if _, err = tx.Exec(`DELETE FROM llm_health WHERE profile_id=$1`, profileID); err != nil {
		return err
	}
	return tx.Commit()
}

// MergeDuplicateProfiles folds unmerged profiles that share a fingerprint into
// the lowest-id row, moving the default flag forward. It never deletes rows:
// duplicates are hidden through merged_into. Returns how many rows were newly
// hidden, so it is safe to run on every boot.
func (d *DB) MergeDuplicateProfiles() (int, error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	type profileRow struct {
		id                                   int64
		kind, adapter, model, base, hint, fp string
		isDefault                            bool
		mergedInto                           sql.NullInt64
	}
	rows, err := tx.Query(`SELECT id,COALESCE(kind,'http'),COALESCE(cli_adapter,''),model,COALESCE(base_url,''),COALESCE(api_key_hint,''),is_default,merged_into,fingerprint
FROM llm_profiles ORDER BY id FOR UPDATE`)
	if err != nil {
		return 0, err
	}
	var all []profileRow
	for rows.Next() {
		var r profileRow
		if err := rows.Scan(&r.id, &r.kind, &r.adapter, &r.model, &r.base, &r.hint, &r.isDefault, &r.mergedInto, &r.fp); err != nil {
			rows.Close()
			return 0, err
		}
		all = append(all, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}

	groups := map[string][]int{}
	for i := range all {
		r := &all[i]
		fp := ProfileFingerprint(&LLMProfile{Kind: r.kind, CLIAdapter: r.adapter, Model: r.model, BaseURL: r.base}, r.hint)
		if fp != r.fp {
			if _, err := tx.Exec(`UPDATE llm_profiles SET fingerprint=$1 WHERE id=$2`, fp, r.id); err != nil {
				return 0, err
			}
			r.fp = fp
		}
		if !r.mergedInto.Valid {
			groups[fp] = append(groups[fp], i)
		}
	}

	merged := 0
	for _, idxs := range groups {
		if len(idxs) < 2 {
			continue
		}
		canonical := all[idxs[0]]
		moveDefault := false
		for _, i := range idxs[1:] {
			if all[i].isDefault {
				moveDefault = true
			}
		}
		if moveDefault && !canonical.isDefault {
			for _, i := range idxs {
				if _, err := tx.Exec(`UPDATE llm_profiles SET is_default=false WHERE id=$1`, all[i].id); err != nil {
					return 0, err
				}
			}
			if _, err := tx.Exec(`UPDATE llm_profiles SET is_default=true WHERE id=$1`, canonical.id); err != nil {
				return 0, err
			}
		}
		for _, i := range idxs[1:] {
			if _, err := tx.Exec(`UPDATE llm_profiles SET merged_into=$1, is_default=false WHERE id=$2`, canonical.id, all[i].id); err != nil {
				return 0, err
			}
			merged++
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return merged, nil
}

var (
	ErrActiveLLMProfileDelete      = errors.New("cannot delete the active LLM profile; activate another profile first")
	ErrLLMProfileReferencesChanged = errors.New("LLM profile references changed while deleting; retry the request")
	ErrLLMProfileNotFound          = errors.New("LLM profile not found")
)

func (d *DB) DeleteProfile(id int64) error {
	return d.DeleteProfileContext(context.Background(), id)
}

// DeleteProfileContext removes a non-default profile while preserving the task
// failover cursor. Reference changes are retried because a task, agent, or
// conversation may start pointing at the profile between the initial scan and
// the profile row lock. A bound prevents a continuously changing workload from
// keeping an HTTP request alive forever.
func (d *DB) DeleteProfileContext(ctx context.Context, id int64) error {
	const (
		maxAttempts = 8
		maxDuration = 15 * time.Second
	)
	ctx, cancel := context.WithTimeout(ctx, maxDuration)
	defer cancel()
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		retry, err := d.deleteProfile(ctx, id)
		if err != nil || !retry {
			return err
		}
	}
	return fmt.Errorf("%w: profile %d", ErrLLMProfileReferencesChanged, id)
}

func (d *DB) deleteProfile(ctx context.Context, id int64) (bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	// Reference setters lock their task/agent/conversation row before an
	// llm_profiles row can be locked by a foreign-key check. Keep deletion in the
	// same order: the old profile -> child order deadlocked with a setter's child
	// -> profile order. Sorting also gives concurrent profile deletions a stable
	// order when their chains overlap multiple tasks.
	lockedTasks, err := lockProfileReferenceRows(ctx, tx, `SELECT t.id
FROM tasks t
WHERE t.llm_profile_id=$1
   OR t.active_llm_profile_id=$1
   OR EXISTS (
       SELECT 1 FROM task_llm_profiles x
       WHERE x.task_id=t.id AND x.profile_id=$1
   )
ORDER BY t.id
FOR UPDATE OF t`, id)
	if err != nil {
		return false, err
	}
	lockedAgents, err := lockProfileReferenceRows(ctx, tx, `SELECT id FROM agents
WHERE llm_profile_id=$1
ORDER BY id
FOR UPDATE`, id)
	if err != nil {
		return false, err
	}
	lockedConversations, err := lockProfileReferenceRows(ctx, tx, `SELECT id FROM conversations
WHERE llm_profile_id=$1
ORDER BY id
FOR UPDATE`, id)
	if err != nil {
		return false, err
	}

	var isDefault bool
	if err := tx.QueryRowContext(ctx, `SELECT is_default FROM llm_profiles WHERE id=$1 FOR UPDATE`, id).Scan(&isDefault); err != nil {
		if err == sql.ErrNoRows {
			return false, ErrLLMProfileNotFound
		}
		return false, err
	}
	if isDefault {
		return false, ErrActiveLLMProfileDelete
	}

	type affectedTask struct {
		id        int64
		position  int
		wasActive bool
	}
	// A task may have committed a new reference after the first statement took
	// its snapshot but before this transaction acquired the profile lock. The
	// profile lock now prevents further references; retry if that committed task
	// was not part of the task-first lock set. Never acquire a new task lock while
	// holding the profile lock, because that would recreate the inversion.
	rows, err := tx.QueryContext(ctx, `SELECT ref_kind, ref_id FROM (
	SELECT 'task'::text AS ref_kind, t.id AS ref_id
FROM tasks t
WHERE t.llm_profile_id=$1
   OR t.active_llm_profile_id=$1
   OR EXISTS (
       SELECT 1 FROM task_llm_profiles x
       WHERE x.task_id=t.id AND x.profile_id=$1
   )
	UNION ALL
	SELECT 'agent', a.id FROM agents a WHERE a.llm_profile_id=$1
	UNION ALL
	SELECT 'conversation', c.id FROM conversations c WHERE c.llm_profile_id=$1
) refs
ORDER BY ref_kind, ref_id`, id)
	if err != nil {
		return false, err
	}
	for rows.Next() {
		var (
			kind  string
			rowID int64
		)
		if err := rows.Scan(&kind, &rowID); err != nil {
			rows.Close()
			return false, err
		}
		locked := false
		switch kind {
		case "task":
			_, locked = lockedTasks[rowID]
		case "agent":
			_, locked = lockedAgents[rowID]
		case "conversation":
			_, locked = lockedConversations[rowID]
		}
		if !locked {
			rows.Close()
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return false, err
	}
	if err := rows.Close(); err != nil {
		return false, err
	}

	rows, err = tx.QueryContext(ctx, `SELECT x.task_id, x.position, COALESCE(t.active_llm_profile_id=$1, false)
FROM task_llm_profiles x
JOIN tasks t ON t.id=x.task_id
WHERE x.profile_id=$1
ORDER BY x.task_id`, id)
	if err != nil {
		return false, err
	}
	var affected []affectedTask
	for rows.Next() {
		var task affectedTask
		if err := rows.Scan(&task.id, &task.position, &task.wasActive); err != nil {
			rows.Close()
			return false, err
		}
		affected = append(affected, task)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return false, err
	}
	if err := rows.Close(); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM llm_profiles WHERE id=$1`, id); err != nil {
		return false, err
	}
	// Only a successor after the deleted cursor is eligible. If there is none,
	// clear the explicit chain so the task falls back to its Agent/global provider;
	// profiles before a manually selected cursor must never be revived.
	for _, task := range affected {
		if !task.wasActive {
			if _, err := tx.ExecContext(ctx, `UPDATE tasks SET llm_chain_revision=llm_chain_revision+1 WHERE id=$1`, task.id); err != nil {
				return false, err
			}
			continue
		}
		var next int64
		err := tx.QueryRowContext(ctx, `SELECT profile_id FROM task_llm_profiles
WHERE task_id=$1 AND position>$2 AND status='ready'
ORDER BY position
LIMIT 1`, task.id, task.position).Scan(&next)
		if err != nil && err != sql.ErrNoRows {
			return false, err
		}
		if err == sql.ErrNoRows {
			if _, err := tx.ExecContext(ctx, `DELETE FROM task_llm_profiles WHERE task_id=$1`, task.id); err != nil {
				return false, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE tasks
SET active_llm_profile_id=NULL, llm_profile_id=NULL, llm_chain_revision=llm_chain_revision+1
WHERE id=$1`, task.id); err != nil {
				return false, err
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE tasks
SET active_llm_profile_id=$2, llm_profile_id=$2, llm_chain_revision=llm_chain_revision+1
WHERE id=$1`, task.id, next); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return false, nil
}

func lockProfileReferenceRows(ctx context.Context, tx *sql.Tx, query string, profileID int64) (map[int64]struct{}, error) {
	rows, err := tx.QueryContext(ctx, query, profileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	locked := make(map[int64]struct{})
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		locked[id] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return locked, nil
}

// SetActiveProfile makes one profile the global default (single-default invariant).
func (d *DB) SetActiveProfile(id int64) error {
	return d.SetActiveProfileAndSetting(id, "", "")
}

// SetActiveProfileAndSetting changes the active profile and a selection setting
// in one transaction. An empty key keeps the legacy SetActiveProfile behavior.
func (d *DB) SetActiveProfileAndSetting(id int64, key, value string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE llm_profiles SET is_default=false WHERE is_default`); err != nil {
		return err
	}
	res, err := tx.Exec(`UPDATE llm_profiles SET is_default=true WHERE id=$1 AND merged_into IS NULL`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrLLMProfileNotFound
	}
	if key != "" {
		if _, err := tx.Exec(`INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, key, value); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ---------- Agents / prompts ----------

type Agent struct {
	ID               int64  `json:"id"`
	Key              string `json:"key"`
	Name             string `json:"name"`
	Description      string `json:"description"`
	Role             string `json:"role"`
	Class            string `json:"class"` // production | platform | test
	Builtin          bool   `json:"builtin"`
	Enabled          bool   `json:"enabled"`
	LLMProfileID     *int64 `json:"llm_profile_id"`
	MaxTurns         int    `json:"max_turns"`
	RunSecs          int    `json:"run_seconds"`
	WebSearch        bool   `json:"web_search"`
	InteractiveShell bool   `json:"interactive_shell"`
	WrapupPrompt     string `json:"wrapup_prompt"`
	WrapupMaxTurns   int    `json:"wrapup_max_turns"`

	TaskTimeoutWrapupPrompt   string `json:"task_timeout_wrapup_prompt"`
	TaskTimeoutWrapupMaxTurns int    `json:"task_timeout_wrapup_max_turns"`

	TriggerRunMode     string `json:"trigger_run_mode"`
	TriggerMergeMode   string `json:"trigger_merge_mode"`
	TriggerMaxParallel int    `json:"trigger_max_parallel"`
}

const agentCols = `id,key,name,COALESCE(description,''),role,builtin,enabled,COALESCE(max_turns,0),COALESCE(run_seconds,600),COALESCE(web_search,false),COALESCE(interactive_shell,false),COALESCE(wrapup_prompt,''),COALESCE(wrapup_max_turns,0),COALESCE(task_timeout_wrapup_prompt,''),COALESCE(task_timeout_wrapup_max_turns,0),COALESCE(trigger_run_mode,'serial'),COALESCE(trigger_merge_mode,'all'),COALESCE(trigger_max_parallel,5),llm_profile_id`

func scanAgent(sc interface{ Scan(...any) error }) (*Agent, error) {
	var a Agent
	var prof sql.NullInt64
	err := sc.Scan(&a.ID, &a.Key, &a.Name, &a.Description, &a.Role, &a.Builtin, &a.Enabled, &a.MaxTurns, &a.RunSecs, &a.WebSearch, &a.InteractiveShell, &a.WrapupPrompt, &a.WrapupMaxTurns, &a.TaskTimeoutWrapupPrompt, &a.TaskTimeoutWrapupMaxTurns, &a.TriggerRunMode, &a.TriggerMergeMode, &a.TriggerMaxParallel, &prof)
	if err == nil && prof.Valid {
		v := prof.Int64
		a.LLMProfileID = &v
	}
	if err == nil {
		a.Class = agentClass(a.Key, a.Role)
	}
	return &a, err
}

func agentClass(key, role string) string {
	switch key {
	case "planner", "worker", "reporter":
		return "production"
	case "auto", "goals", "mainagent", "pentest":
		return "platform"
	default:
		if role == "assistant" && !strings.HasPrefix(key, "lock_agent_") && !strings.HasPrefix(key, "write_lock_agent_") {
			return "platform"
		}
		return "test"
	}
}

func (d *DB) ListAgents() ([]*Agent, error) {
	rows, err := d.Query(`SELECT ` + agentCols + ` FROM agents ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Agent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (d *DB) GetAgentByKey(key string) (*Agent, error) {
	a, err := scanAgent(d.QueryRow(`SELECT `+agentCols+` FROM agents WHERE key=$1`, key))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return a, nil
}

// AgentBindingCounts returns per-agent binding counts in a few grouped queries
// (NO N+1): visible MCP servers and skills keyed by agent id, and bound tools
// keyed by agent key (tools.agents is a JSONB array of agent keys). Missing keys

func (d *DB) AgentBindingCounts() (mcp map[int64]int, skill map[int64]int, tools map[string]int, err error) {
	mcp, skill, tools = map[int64]int{}, map[int64]int{}, map[string]int{}
	byID := func(q string, into map[int64]int) error {
		rows, e := d.Query(q)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			var n int
			if e := rows.Scan(&id, &n); e != nil {
				return e
			}
			into[id] = n
		}
		return rows.Err()
	}
	if err = byID(`SELECT agent_id, count(DISTINCT resource_id) FROM agent_visibility WHERE resource_kind='mcp' AND enabled GROUP BY agent_id`, mcp); err != nil {
		return
	}
	if err = byID(`SELECT agent_id, count(*) FROM agent_skill_visibility WHERE enabled GROUP BY agent_id`, skill); err != nil {
		return
	}
	rows, e := d.Query(`SELECT elem, count(*) FROM tools, jsonb_array_elements_text(agents) AS elem GROUP BY elem`)
	if e != nil {
		err = e
		return
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var n int
		if e := rows.Scan(&k, &n); e != nil {
			err = e
			return
		}
		tools[k] = n
	}
	err = rows.Err()
	return
}

// CreateAgent inserts a custom (builtin=false) conversational agent with role
// 'assistant'. Returns the new row. Callers validate key/name upstream; the DB
// enforces key charset + uniqueness and the role check constraint.
func (d *DB) CreateAgent(key, name, description string) (*Agent, error) {
	a, err := scanAgent(d.QueryRow(`
INSERT INTO agents(key, name, description, role, builtin, enabled)
VALUES ($1, $2, NULLIF($3,''), 'assistant', false, true)
RETURNING `+agentCols, key, name, description))
	if err != nil {
		return nil, err
	}
	return a, nil
}

// UpdateAgentMeta updates a custom agent's display name + description. Built-in
// agents are left untouched (guarded by the caller / the builtin flag).
func (d *DB) UpdateAgentMeta(key, name, description string) error {
	_, err := d.Exec(`UPDATE agents SET name=$2, description=NULLIF($3,'') WHERE key=$1 AND builtin=false`, key, name, description)
	return err
}

// DeleteAgent removes a custom agent. Built-in agents are protected by the
// builtin=false guard. agent_prompts / agent_prompt_vars / visibility rows cascade
// via FK; tools.agents bindings for the key are cleaned by the caller.
func (d *DB) DeleteAgent(key string) error {
	_, err := d.Exec(`DELETE FROM agents WHERE key=$1 AND builtin=false`, key)
	return err
}

// SetAgentMaxTurns updates an agent's max_turns (0 = unlimited).
func (d *DB) SetAgentMaxTurns(key string, maxTurns int) error {
	if maxTurns < 0 {
		maxTurns = 0
	}
	_, err := d.Exec(`UPDATE agents SET max_turns=$1 WHERE key=$2`, maxTurns, key)
	return err
}

// SetAgentLLMProfile binds an agent to a specific LLM profile (id != nil), or clears
// the binding (id == nil) so the agent follows the task/conversation pin, else the
// global active profile. Precedence at runtime: agent binding -> task/conv pin -> active.
func (d *DB) SetAgentLLMProfile(key string, id *int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// DeleteProfile locks reference rows before the profile row. Keep the same
	// order here so a concurrent rebind cannot form a child/profile deadlock.
	var agentID int64
	if err := tx.QueryRow(`SELECT id FROM agents WHERE key=$1 FOR UPDATE`, key).Scan(&agentID); err != nil {
		if err == sql.ErrNoRows {
			// Preserve the previous UPDATE semantics: an unknown key is a no-op.
			return tx.Commit()
		}
		return err
	}
	if err := lockLLMProfileForReference(tx, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE agents SET llm_profile_id=$1 WHERE id=$2`, id, agentID); err != nil {
		return err
	}
	return tx.Commit()
}

// lockLLMProfileForReference makes the profile side of the shared lock-order
// protocol explicit. Callers must already own the referencing child row.
func lockLLMProfileForReference(tx *sql.Tx, profileID *int64) error {
	if profileID == nil {
		return nil
	}
	var lockedID int64
	if err := tx.QueryRow(`SELECT id FROM llm_profiles WHERE id=$1 FOR KEY SHARE`, *profileID).Scan(&lockedID); err != nil {
		if err == sql.ErrNoRows {
			return ErrLLMProfileNotFound
		}
		return err
	}
	return nil
}

// SetAgentWebSearch toggles whether an agent uses network search (still gated by
// the global web-search master switch + backend/key config).
func (d *DB) SetAgentWebSearch(key string, on bool) error {
	_, err := d.Exec(`UPDATE agents SET web_search=$1 WHERE key=$2`, on, key)
	return err
}

// SetAgentInteractiveShell toggles whether an agent gets the interactive shell

func (d *DB) SetAgentInteractiveShell(key string, on bool) error {
	_, err := d.Exec(`UPDATE agents SET interactive_shell=$1 WHERE key=$2`, on, key)
	return err
}

// SetAgentWrapupPrompt stores an agent's wrap-up (settlement) prompt. Empty string
// means "use the code built-in default" -- resolved at runtime by resolveWrapup.
func (d *DB) SetAgentWrapupPrompt(key, prompt string) error {
	_, err := d.Exec(`UPDATE agents SET wrapup_prompt=$1 WHERE key=$2`, prompt, key)
	return err
}

// SetAgentWrapupMaxTurns stores the wrap-up phase's own turn budget. 0 means "use
// the code built-in default" -- resolved at runtime by resolveWrapupTurns.
func (d *DB) SetAgentWrapupMaxTurns(key string, n int) error {
	_, err := d.Exec(`UPDATE agents SET wrapup_max_turns=$1 WHERE key=$2`, n, key)
	return err
}

// SetAgentTaskTimeoutWrapup stores an agent's task-timeout wrap-up prompt (empty =
// use code built-in default; only worker/planner have one) and its turn budget
// (0 = default). Resolved at runtime by resolveTaskTimeoutWrapup / ...Turns.
func (d *DB) SetAgentTaskTimeoutWrapup(key, prompt string, maxTurns int) error {
	_, err := d.Exec(`UPDATE agents SET task_timeout_wrapup_prompt=$1, task_timeout_wrapup_max_turns=$2 WHERE key=$3`, prompt, maxTurns, key)
	return err
}

// SetAgentRunSeconds updates an agent's run_seconds wall-clock budget (0 = unlimited).
func (d *DB) SetAgentRunSeconds(key string, runSecs int) error {
	if runSecs < 0 {
		runSecs = 0
	}
	_, err := d.Exec(`UPDATE agents SET run_seconds=$1 WHERE key=$2`, runSecs, key)
	return err
}

func (d *DB) SetAgentTriggerBehavior(key, runMode, mergeMode string, maxParallel int) error {
	switch runMode {
	case "serial", "parallel":
	default:
		runMode = "serial"
	}
	switch mergeMode {
	case "by_task", "all", "none":
	default:
		mergeMode = "by_task"
	}
	if maxParallel < 0 {
		maxParallel = 0
	}
	_, err := d.Exec(`UPDATE agents SET trigger_run_mode=$1, trigger_merge_mode=$2, trigger_max_parallel=$3 WHERE key=$4`,
		runMode, mergeMode, maxParallel, key)
	return err
}

type PromptVar struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Example     string `json:"example"`
	Source      string `json:"source"`
}

func (d *DB) PromptVars(agentID int64) ([]PromptVar, error) {
	rows, err := d.Query(`SELECT var_name,COALESCE(description,''),COALESCE(example,''),source FROM agent_prompt_vars WHERE agent_id=$1 ORDER BY var_name`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PromptVar{}
	for rows.Next() {
		var v PromptVar
		if err := rows.Scan(&v.Name, &v.Description, &v.Example, &v.Source); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// CurrentPrompt returns the agent's active template text ("" if none set yet).
func (d *DB) CurrentPrompt(agentID int64) (string, error) {
	var tmpl sql.NullString
	err := d.QueryRow(`SELECT p.template_text FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.id=$1`, agentID).Scan(&tmpl)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return tmpl.String, err
}

// SeedPromptIfEmpty writes the code-default template as the agent's first prompt
// version ONLY when it has none yet (current_prompt_id IS NULL). Mirrors
// SeedTool's first-insert-only philosophy: a user's edited prompt is never
// clobbered on restart. Idempotent -- a no-op once any version exists.
func (d *DB) SeedPromptIfEmpty(agentID int64, tmpl string) error {
	var cur sql.NullInt64
	if err := d.QueryRow(`SELECT current_prompt_id FROM agents WHERE id=$1`, agentID).Scan(&cur); err != nil {
		return err
	}
	if cur.Valid {
		return nil // already seeded or user-edited -> leave it
	}
	_, err := d.SavePrompt(agentID, tmpl, "Built-in default", "system")
	return err
}

// ResetPromptToDefault appends the code-default template as a new version and

func (d *DB) ResetPromptToDefault(agentID int64, tmpl string) (int, error) {
	return d.SavePrompt(agentID, tmpl, "Restored built-in default", "system")
}

// SavePrompt appends a new version and points current_prompt_id at it.
func (d *DB) SavePrompt(agentID int64, template, note, by string) (int, error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var ver int
	if err := tx.QueryRow(`SELECT COALESCE(max(version),0)+1 FROM agent_prompts WHERE agent_id=$1`, agentID).Scan(&ver); err != nil {
		return 0, err
	}
	var pid int64
	if err := tx.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by) VALUES ($1,$2,$3,NULLIF($4,''),NULLIF($5,'')) RETURNING id`,
		agentID, ver, template, note, by).Scan(&pid); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, agentID); err != nil {
		return 0, err
	}
	return ver, tx.Commit()
}

type PromptVersion struct {
	Version   int       `json:"version"`
	Template  string    `json:"template_text"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"ts"`
}

func (d *DB) ListPromptVersions(agentID int64) ([]PromptVersion, error) {
	rows, err := d.Query(`SELECT version,template_text,COALESCE(note,''),created_at FROM agent_prompts WHERE agent_id=$1 ORDER BY version DESC`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PromptVersion{}
	for rows.Next() {
		var v PromptVersion
		if err := rows.Scan(&v.Version, &v.Template, &v.Note, &v.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ---------- MCP servers ----------

// Discovery status values. A server with no recorded status is "unknown" (never
// discovered yet); discovery rewrites it to "ok" or "error" with the real message.
const (
	MCPStatusUnknown = "unknown"
	MCPStatusOK      = "ok"
	MCPStatusError   = "error"
)

type MCPServer struct {
	ID            int64           `json:"id"`
	Name          string          `json:"name"`
	Transport     string          `json:"transport"`
	Command       string          `json:"command,omitempty"`
	Args          json.RawMessage `json:"args"`
	Env           json.RawMessage `json:"env"`
	URL           string          `json:"url,omitempty"`
	Enabled       bool            `json:"enabled"`
	Insecure      bool            `json:"insecure"`                 // http: skip TLS cert verification (self-signed servers, issue #108)
	Status        string          `json:"status"`                   // ok | error | unknown
	StatusMessage string          `json:"status_message,omitempty"` // tool count on ok, failure detail on error
	StatusAt      *time.Time      `json:"status_at,omitempty"`      // when discovery last ran
	Tools         []string        `json:"tools,omitempty"`          // cached tool names (mcp_tools_cache)
}

const mcpColumns = `id,name,transport,COALESCE(command,''),args,env,COALESCE(url,''),enabled,insecure,status,status_message,status_at`

type mcpScanner interface {
	Scan(dest ...any) error
}

func scanMCP(sc mcpScanner) (*MCPServer, error) {
	var m MCPServer
	var args, env []byte
	var statusAt sql.NullTime
	if err := sc.Scan(&m.ID, &m.Name, &m.Transport, &m.Command, &args, &env, &m.URL, &m.Enabled, &m.Insecure, &m.Status, &m.StatusMessage, &statusAt); err != nil {
		return nil, err
	}
	m.Args, m.Env = json.RawMessage(args), json.RawMessage(env)
	if statusAt.Valid {
		t := statusAt.Time
		m.StatusAt = &t
	}
	return &m, nil
}

func (d *DB) ListMCP() ([]*MCPServer, error) {
	rows, err := d.Query(`SELECT ` + mcpColumns + ` FROM mcp_servers ORDER BY id`)
	if err != nil {
		return nil, err
	}
	var out []*MCPServer
	for rows.Next() {
		m, err := scanMCP(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close() // free the connection before the per-server tool-cache queries below
	// Attach each server's cached tool names (best-effort; empty until discovered).
	for _, m := range out {
		m.Tools, _ = d.MCPToolNames(m.ID)
	}
	return out, nil
}

// GetMCP returns one server (with its cached tools), or nil when the id is absent.
func (d *DB) GetMCP(id int64) (*MCPServer, error) {
	m, err := scanMCP(d.QueryRow(`SELECT `+mcpColumns+` FROM mcp_servers WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m.Tools, _ = d.MCPToolNames(m.ID)
	return m, nil
}

// SetMCPStatus records the outcome of one discovery attempt.
func (d *DB) SetMCPStatus(id int64, status, message string) error {
	_, err := d.Exec(`UPDATE mcp_servers SET status=$2,status_message=$3,status_at=now() WHERE id=$1`, id, status, message)
	return err
}

// MCPToolNames returns the cached tool names for a server (empty until discovered).
func (d *DB) MCPToolNames(serverID int64) ([]string, error) {
	rows, err := d.Query(`SELECT tool_name FROM mcp_tools_cache WHERE server_id=$1 ORDER BY tool_name`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// MCPTool is one cached tool of an MCP server (name + description).
type MCPTool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// MCPToolsDetailed returns the cached tools (name + description) for a server.
func (d *DB) MCPToolsDetailed(serverID int64) ([]MCPTool, error) {
	rows, err := d.Query(`SELECT tool_name, COALESCE(description,'') FROM mcp_tools_cache WHERE server_id=$1 ORDER BY tool_name`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MCPTool
	for rows.Next() {
		var t MCPTool
		if err := rows.Scan(&t.Name, &t.Description); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// SaveMCPTools replaces the cached tool list for a server (called after discovery).
func (d *DB) SaveMCPTools(serverID int64, tools []MCPTool) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM mcp_tools_cache WHERE server_id=$1`, serverID); err != nil {
		return err
	}
	for _, t := range tools {
		if _, err := tx.Exec(`INSERT INTO mcp_tools_cache(server_id, tool_name, description) VALUES ($1,$2,$3)
ON CONFLICT (server_id, tool_name) DO UPDATE SET description=EXCLUDED.description`, serverID, t.Name, t.Description); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (d *DB) SaveMCP(m *MCPServer) (int64, error) {
	args, env := string(m.Args), string(m.Env)
	if args == "" {
		args = "[]"
		m.Args = json.RawMessage(args)
	}
	if env == "" {
		env = "{}"
	}
	if m.ID == 0 {
		var id int64
		err := d.QueryRow(`INSERT INTO mcp_servers(name,transport,command,args,env,url,enabled,insecure) VALUES ($1,$2,NULLIF($3,''),$4,$5,NULLIF($6,''),$7,$8) RETURNING id`,
			m.Name, m.Transport, m.Command, args, env, m.URL, m.Enabled, m.Insecure).Scan(&id)
		return id, err
	}
	var updateEnv any
	if m.Env != nil {
		updateEnv = env
	}
	previous, err := d.GetMCP(m.ID)
	if err != nil || previous == nil {
		return m.ID, err
	}
	_, err = d.Exec(`UPDATE mcp_servers SET name=$1,transport=$2,command=NULLIF($3,''),args=$4,env=COALESCE($5,env),url=NULLIF($6,''),enabled=$7,insecure=$8 WHERE id=$9`,
		m.Name, m.Transport, m.Command, args, updateEnv, m.URL, m.Enabled, m.Insecure, m.ID)
	if err != nil || !previous.Enabled || !m.Enabled || !mcpConnectionChanged(previous, m) {
		return m.ID, err
	}
	return m.ID, d.ClearMCPDiscovery(m.ID)
}

// mcpConnectionChanged reports whether an enabled server needs fresh discovery.
func mcpConnectionChanged(previous, next *MCPServer) bool {
	return previous.Transport != next.Transport || previous.Command != next.Command ||
		string(previous.Args) != string(next.Args) || string(previous.Env) != string(next.Env) ||
		previous.URL != next.URL || previous.Insecure != next.Insecure
}

// ClearMCPDiscovery invalidates tool and status data after a connection change.
func (d *DB) ClearMCPDiscovery(id int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM mcp_tools_cache WHERE server_id=$1`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE mcp_servers SET status=$2,status_message='',status_at=NULL WHERE id=$1`, id, MCPStatusUnknown); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) DeleteMCP(id int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM agent_visibility WHERE resource_kind='mcp' AND resource_id=$1`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM mcp_servers WHERE id=$1`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// ---------- Skill visibility (agent x skill_name) ----------

// AgentSkillNames returns the skill directory names visible to an agent.
func (d *DB) AgentSkillNames(agentID int64) ([]string, error) {
	rows, err := d.Query(`SELECT skill_name FROM agent_skill_visibility WHERE agent_id=$1 AND enabled ORDER BY skill_name`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

// SkillAgents returns the agent IDs that can see a skill.
func (d *DB) SkillAgents(skillName string) ([]int64, error) {
	rows, err := d.Query(`SELECT agent_id FROM agent_skill_visibility WHERE skill_name=$1 AND enabled`, skillName)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// SetAgentSkillVisibility replaces all skill visibility for an agent.
func (d *DB) SetAgentSkillVisibility(agentID int64, names []string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM agent_skill_visibility WHERE agent_id=$1`, agentID); err != nil {
		return err
	}
	for _, name := range names {
		if _, err := tx.Exec(`INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES ($1,$2,true)
ON CONFLICT (agent_id,skill_name) DO UPDATE SET enabled=true`, agentID, name); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ToggleSkillVisibility sets one (agent, skill_name) visibility on/off.
func (d *DB) ToggleSkillVisibility(agentID int64, skillName string, on bool) error {
	if on {
		_, err := d.Exec(`INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES ($1,$2,true)
ON CONFLICT (agent_id,skill_name) DO UPDATE SET enabled=true`, agentID, skillName)
		return err
	}
	_, err := d.Exec(`DELETE FROM agent_skill_visibility WHERE agent_id=$1 AND skill_name=$2`, agentID, skillName)
	return err
}

// DeleteSkillVisibility removes all visibility rows for a skill (called on skill delete).
func (d *DB) DeleteSkillVisibility(skillName string) error {
	_, err := d.Exec(`DELETE FROM agent_skill_visibility WHERE skill_name=$1`, skillName)
	return err
}

// ---------- Visibility (agent x mcp) ----------

// AgentVisible returns the resource ids of a kind visible to an agent.
func (d *DB) AgentVisible(agentID int64, kind string) ([]int64, error) {
	rows, err := d.Query(`SELECT resource_id FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2 AND enabled`, agentID, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ResourceAgents returns the agent ids that can see a resource.
func (d *DB) ResourceAgents(kind string, resourceID int64) ([]int64, error) {
	rows, err := d.Query(`SELECT agent_id FROM agent_visibility WHERE resource_kind=$1 AND resource_id=$2 AND enabled`, kind, resourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// SetAgentVisibilityKind replaces the full set of visible resources of a kind for
// an agent (agent-side bulk write). Bidirectional with the resource-side view --
// both read/write the same agent_visibility rows.
func (d *DB) SetAgentVisibilityKind(agentID int64, kind string, resourceIDs []int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2`, agentID, kind); err != nil {
		return err
	}
	for _, rid := range resourceIDs {
		if _, err := tx.Exec(`INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,enabled) VALUES ($1,$2,$3,true)
ON CONFLICT (agent_id,resource_kind,resource_id,mcp_tool_name) DO UPDATE SET enabled=true`, agentID, kind, rid); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ToggleVisibility sets one (agent, kind, resource) visibility on/off (idempotent).
func (d *DB) ToggleVisibility(agentID int64, kind string, resourceID int64, on bool) error {
	if on {
		_, err := d.Exec(`INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,enabled) VALUES ($1,$2,$3,true)
ON CONFLICT (agent_id,resource_kind,resource_id,mcp_tool_name) DO UPDATE SET enabled=true`, agentID, kind, resourceID)
		return err
	}
	_, err := d.Exec(`DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2 AND resource_id=$3`, agentID, kind, resourceID)
	return err
}
