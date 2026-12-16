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
(state_hash, provider, profile_id, session_nonce, code_verifier, redirect_uri, client_id, expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		hashOAuthState(state), s.Provider, s.ProfileID, s.SessionNonce, s.CodeVerifier, s.RedirectURI, s.ClientID, time.Now().Add(ttl)); err != nil {
		return err
	}
	return tx.Commit()
}

// ConsumeOAuthLoginState atomically marks a state used and returns it only when
// state, provider and browser session all match and it has not expired.
func (d *DB) ConsumeOAuthLoginState(state, providerName, sessionNonce string) (OAuthLoginState, error) {
	var s OAuthLoginState
	err := d.QueryRow(`UPDATE oauth_login_states SET consumed_at=now()
WHERE state_hash=$1 AND provider=$2 AND session_nonce=$3 AND consumed_at IS NULL AND expires_at > now()
RETURNING provider, profile_id, session_nonce, code_verifier, redirect_uri, client_id`,
		hashOAuthState(state), providerName, sessionNonce).
		Scan(&s.Provider, &s.ProfileID, &s.SessionNonce, &s.CodeVerifier, &s.RedirectURI, &s.ClientID)
	if errors.Is(err, sql.ErrNoRows) {
		return OAuthLoginState{}, ErrOAuthLoginState
	}
	if err != nil {
		return OAuthLoginState{}, fmt.Errorf("consume oauth login state: %w", err)
	}
	return s, nil
}
