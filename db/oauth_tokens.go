package db

import (
	"errors"
	"fmt"
	"strings"
)

// ErrOAuthReLoginRequired blocks profile fallback when an OAuth identity is no
// longer usable. Callers must surface it to the operator instead of selecting a
// paid API-key or CLI profile.
var ErrOAuthReLoginRequired = errors.New("OAuth profile requires re-login")

// SaveOAuthTokenBundle seals a token bundle before persisting it. seal is
// supplied by the server vault so db never owns a cipher key or plaintext
// encryption implementation.
func (d *DB) SaveOAuthTokenBundle(profileID int64, bundle string, seal func(string) (string, error)) error {
	if profileID <= 0 || bundle == "" || seal == nil {
		return errors.New("OAuth token bundle is required")
	}
	var kind string
	if err := d.QueryRow(`SELECT kind FROM llm_profiles WHERE id=$1`, profileID).Scan(&kind); err != nil || kind != "oauth" {
		return errors.New("OAuth profile is required")
	}
	sealed, err := seal(bundle)
	if err != nil {
		return errors.New("could not seal OAuth token bundle")
	}
	if !strings.HasPrefix(sealed, "enc:") || len(sealed) == len("enc:") {
		return errors.New("OAuth token bundle must be encrypted")
	}
	result, err := d.Exec(`INSERT INTO oauth_token_bundles(profile_id, encrypted_bundle)
VALUES($1,$2)
ON CONFLICT(profile_id) DO UPDATE SET encrypted_bundle=EXCLUDED.encrypted_bundle, updated_at=now()`, profileID, sealed)
	if err != nil {
		return fmt.Errorf("save OAuth token bundle: %w", err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		if err != nil {
			return err
		}
		return errors.New("OAuth token bundle was not saved")
	}
	return nil
}

// LoadOAuthTokenBundle opens an opaque stored bundle using the server vault.
// The plaintext is returned only to the direct OAuth adapter, never to profile
// serialization or a diagnostics surface.
func (d *DB) LoadOAuthTokenBundle(profileID int64, open func(string) (string, error)) (string, error) {
	if profileID <= 0 || open == nil {
		return "", ErrOAuthReLoginRequired
	}
	var sealed string
	if err := d.QueryRow(`SELECT encrypted_bundle FROM oauth_token_bundles WHERE profile_id=$1`, profileID).Scan(&sealed); err != nil {
		return "", ErrOAuthReLoginRequired
	}
	bundle, err := open(sealed)
	if err != nil || bundle == "" {
		return "", ErrOAuthReLoginRequired
	}
	return bundle, nil
}
