package provider

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// InstanceKey names one provider instance for every piece of persisted
// per-provider state: cooldowns, circuit breakers, model pools, leases and
// status caches. AccountID is an opaque FORGE-minted id, never a host path.
type InstanceKey struct {
	ProfileID           int64  `json:"profile_id"`
	CredentialSourceRef string `json:"credential_source_ref"`
	AccountID           string `json:"account_id"`
	Role                string `json:"role"`
}

// MintAccountID derives the opaque account id from the profile and credential
// source. It is deterministic, so it survives restarts without storage, and it
// carries no host path, email or token.
func MintAccountID(profileID int64, credentialSourceRef string) string {
	source := strings.ToLower(strings.TrimSpace(credentialSourceRef))
	sum := sha256.Sum256([]byte(fmt.Sprintf("forge-account:%d:%s", profileID, source)))
	return "acct_" + hex.EncodeToString(sum[:])[:16]
}

// NewInstanceKey builds a validated key for one provider instance. Role may be
// empty for provider-wide state.
func NewInstanceKey(profileID int64, credentialSourceRef, role string) (InstanceKey, error) {
	k := InstanceKey{
		ProfileID:           profileID,
		CredentialSourceRef: strings.ToLower(strings.TrimSpace(credentialSourceRef)),
		AccountID:           MintAccountID(profileID, credentialSourceRef),
		Role:                strings.ToLower(strings.TrimSpace(role)),
	}
	return k, k.Validate()
}

// Validate rejects keys that carry no identity or a hand-made account id.
func (k InstanceKey) Validate() error {
	switch {
	case k.ProfileID <= 0:
		return errors.New("provider instance key: profile id required")
	case strings.TrimSpace(k.CredentialSourceRef) == "":
		return errors.New("provider instance key: credential source required")
	case k.AccountID != MintAccountID(k.ProfileID, k.CredentialSourceRef):
		return errors.New("provider instance key: account id is not the minted opaque id")
	}
	return nil
}

// String is the canonical form used for cache and lease keys.
func (k InstanceKey) String() string {
	return fmt.Sprintf("%d/%s/%s/%s", k.ProfileID, k.CredentialSourceRef, k.AccountID, k.Role)
}
