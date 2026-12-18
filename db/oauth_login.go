package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// ErrOAuthLoginState rejects a missing, expired, consumed or mismatched state.
var ErrOAuthLoginState = errors.New("oauth login state is invalid or expired")

// OAuthLoginState is one pending in-app sign-in. The state itself is never
// stored, only its hash.
type OAuthLoginState struct {
	Provider     string
	ProfileID    int64
	SessionNonce string
	CodeVerifier string
	RedirectURI  string
	ClientID     string
	// DeviceCode is the RFC 8628 polling secret for device sign-ins; it is never exposed to the browser.
	DeviceCode string
}

func hashOAuthState(state string) string {
	sum := sha256.Sum256([]byte(state))
	return hex.EncodeToString(sum[:])
}

// CreateOAuthLoginState persists a pending sign-in and keeps at most
// maxPerSession unconsumed states per browser session.
func (d *DB) CreateOAuthLoginState(state string, s OAuthLoginState, ttl time.Duration, maxPerSession int) error {
	if maxPerSession < 1 {
		maxPerSession = 1
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM oauth_login_states WHERE expires_at < now()`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM oauth_login_states WHERE state_hash IN (
SELECT state_hash FROM oauth_login_states
WHERE session_nonce=$1 AND consumed_at IS NULL
ORDER BY created_at DESC OFFSET $2)`, s.SessionNonce, maxPerSession-1); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO oauth_login_states
(state_hash, provider, profile_id, session_nonce, code_verifier, redirect_uri, client_id, device_code, expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		hashOAuthState(state), s.Provider, s.ProfileID, s.SessionNonce, s.CodeVerifier, s.RedirectURI, s.ClientID, s.DeviceCode, time.Now().Add(ttl)); err != nil {
		return err
	}
	return tx.Commit()
}

// PeekOAuthLoginState returns a pending state without consuming it, for
// multi-step flows such as device-code polling.
func (d *DB) PeekOAuthLoginState(state, providerName, sessionNonce string) (OAuthLoginState, error) {
	var s OAuthLoginState
	err := d.QueryRow(`SELECT provider, profile_id, session_nonce, code_verifier, redirect_uri, client_id, device_code
FROM oauth_login_states
WHERE state_hash=$1 AND provider=$2 AND session_nonce=$3 AND consumed_at IS NULL AND expires_at > now()`,
		hashOAuthState(state), providerName, sessionNonce).
		Scan(&s.Provider, &s.ProfileID, &s.SessionNonce, &s.CodeVerifier, &s.RedirectURI, &s.ClientID, &s.DeviceCode)
	if errors.Is(err, sql.ErrNoRows) {
		return OAuthLoginState{}, ErrOAuthLoginState
	}
	if err != nil {
		return OAuthLoginState{}, fmt.Errorf("peek oauth login state: %w", err)
	}
	return s, nil
}

// CancelOAuthLoginState drops a pending state; a missing row is not an error.
func (d *DB) CancelOAuthLoginState(state, providerName, sessionNonce string) error {
	_, err := d.Exec(`DELETE FROM oauth_login_states WHERE state_hash=$1 AND provider=$2 AND session_nonce=$3 AND consumed_at IS NULL`,
		hashOAuthState(state), providerName, sessionNonce)
	if err != nil {
		return fmt.Errorf("cancel oauth login state: %w", err)
	}
	return nil
}

// ConsumeOAuthLoginState atomically marks a state used and returns it only when
// state, provider and browser session all match and it has not expired.
func (d *DB) ConsumeOAuthLoginState(state, providerName, sessionNonce string) (OAuthLoginState, error) {
	var s OAuthLoginState
	err := d.QueryRow(`UPDATE oauth_login_states SET consumed_at=now()
WHERE state_hash=$1 AND provider=$2 AND session_nonce=$3 AND consumed_at IS NULL AND expires_at > now()
RETURNING provider, profile_id, session_nonce, code_verifier, redirect_uri, client_id, device_code`,
		hashOAuthState(state), providerName, sessionNonce).
		Scan(&s.Provider, &s.ProfileID, &s.SessionNonce, &s.CodeVerifier, &s.RedirectURI, &s.ClientID, &s.DeviceCode)
	if errors.Is(err, sql.ErrNoRows) {
		return OAuthLoginState{}, ErrOAuthLoginState
	}
	if err != nil {
		return OAuthLoginState{}, fmt.Errorf("consume oauth login state: %w", err)
	}
	return s, nil
}
