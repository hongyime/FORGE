package db

import (
	"database/sql"
	"fmt"
	"net/url"
	"strings"
)

// LLMRoleOverride is one profile's endpoint/key overlay for an agent role.
// APIKey is opened only at the provider boundary and is never serialized.
type LLMRoleOverride struct {
	Role       string `json:"role"`
	BaseURL    string `json:"base_url,omitempty"`
	APIKey     string `json:"-"`
	APIKeyHint string `json:"api_key_hint,omitempty"`
}

func normalizeRoleOverride(in LLMRoleOverride) (LLMRoleOverride, error) {
	in.Role = strings.ToLower(strings.TrimSpace(in.Role))
	in.BaseURL = strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	in.APIKey = strings.TrimSpace(in.APIKey)
	if in.Role == "" {
		return LLMRoleOverride{}, fmt.Errorf("role override: role required")
	}
	if in.BaseURL == "" && in.APIKey == "" {
		return LLMRoleOverride{}, fmt.Errorf("role override %q: endpoint or api key required", in.Role)
	}
	if in.BaseURL != "" {
		u, err := url.ParseRequestURI(in.BaseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return LLMRoleOverride{}, fmt.Errorf("role override %q: base_url must be an http(s) URL", in.Role)
		}
	}
	return in, nil
}

// RoleOverride returns a decrypted role overlay, if configured.
func (d *DB) RoleOverride(profileID int64, role string) (*LLMRoleOverride, error) {
	var out LLMRoleOverride
	err := d.QueryRow(`SELECT role,COALESCE(base_url,''),COALESCE(api_key,''),COALESCE(api_key_hint,'')
FROM llm_role_overrides WHERE profile_id=$1 AND role=$2`, profileID, strings.ToLower(strings.TrimSpace(role))).Scan(&out.Role, &out.BaseURL, &out.APIKey, &out.APIKeyHint)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if out.APIKey, err = d.openSecret(out.APIKey); err != nil {
		return nil, fmt.Errorf("profile %d role %q api key: %w", profileID, out.Role, err)
	}
	return &out, nil
}

// ListRoleOverrides returns non-secret override metadata for configuration UI.
func (d *DB) ListRoleOverrides(profileID int64) ([]LLMRoleOverride, error) {
	rows, err := d.Query(`SELECT role,COALESCE(base_url,''),COALESCE(api_key_hint,'')
FROM llm_role_overrides WHERE profile_id=$1 ORDER BY role`, profileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LLMRoleOverride
	for rows.Next() {
		var item LLMRoleOverride
		if err := rows.Scan(&item.Role, &item.BaseURL, &item.APIKeyHint); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// ReplaceRoleOverrides atomically replaces a profile's configured overlays.
// Keys are sealed with the same codec as profile credentials before persistence.
func (d *DB) ReplaceRoleOverrides(profileID int64, overrides []LLMRoleOverride) error {
	if err := ValidateRoleOverrides(overrides); err != nil {
		return err
	}
	return d.replaceRoleOverrides(profileID, overrides)
}

// ValidateRoleOverrides checks request shape before a profile update is
// committed. It intentionally does not inspect or expose existing secrets.
func ValidateRoleOverrides(overrides []LLMRoleOverride) error {
	seen := make(map[string]struct{}, len(overrides))
	for _, raw := range overrides {
		item, err := normalizeRoleOverride(raw)
		if err != nil {
			return err
		}
		if _, duplicate := seen[item.Role]; duplicate {
			return fmt.Errorf("role override %q is duplicated", item.Role)
		}
		seen[item.Role] = struct{}{}
	}
	return nil
}

func (d *DB) replaceRoleOverrides(profileID int64, overrides []LLMRoleOverride) error {
	normalized := make([]LLMRoleOverride, 0, len(overrides))
	for _, raw := range overrides {
		item, err := normalizeRoleOverride(raw)
		if err != nil {
			return err
		}
		if len(item.APIKey) >= 4 {
			item.APIKeyHint = "..." + item.APIKey[len(item.APIKey)-4:]
		}
		if item.APIKey, err = d.sealSecret(item.APIKey); err != nil {
			return fmt.Errorf("seal role override %q api key: %w", item.Role, err)
		}
		normalized = append(normalized, item)
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM llm_role_overrides WHERE profile_id=$1`, profileID); err != nil {
		return err
	}
	for _, item := range normalized {
		if _, err := tx.Exec(`INSERT INTO llm_role_overrides(profile_id,role,base_url,api_key,api_key_hint)
VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''))`, profileID, item.Role, item.BaseURL, item.APIKey, item.APIKeyHint); err != nil {
			return err
		}
	}
	return tx.Commit()
}
