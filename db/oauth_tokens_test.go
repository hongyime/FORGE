package db

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestOAuthTokenBundleRoundTripStaysEncryptedAndProfileIsMasked(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()

	profileID, err := d.SaveProfile(&LLMProfile{
		Name:   fmt.Sprintf("oauth-bundle-%d", time.Now().UnixNano()),
		Kind:   "oauth",
		Format: "openai-responses",
		Model:  "oauth-fixture",
		APIKey: "fixture-paid-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, profileID)

	const rawBundle = `{"access_token":"fixture-access-token","refresh_token":"fixture-refresh-token"}`
	seal := func(plain string) (string, error) {
		return "enc:" + base64.StdEncoding.EncodeToString([]byte(plain)), nil
	}
	open := func(sealed string) (string, error) {
		data, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sealed, "enc:"))
		return string(data), err
	}
	if err := d.SaveOAuthTokenBundle(profileID, rawBundle, seal); err != nil {
		t.Fatal(err)
	}

	var encrypted string
	if err := d.QueryRow(`SELECT encrypted_bundle FROM oauth_token_bundles WHERE profile_id=$1`, profileID).Scan(&encrypted); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(encrypted, "enc:") || strings.Contains(encrypted, "fixture-access-token") {
		t.Fatalf("database did not retain an opaque encrypted bundle")
	}
	got, err := d.LoadOAuthTokenBundle(profileID, open)
	if err != nil {
		t.Fatal(err)
	}
	if got != rawBundle {
		t.Fatal("OAuth bundle round-trip mismatch")
	}

	profile, err := d.ProfileByID(profileID)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	if profile.APIKey != "" || strings.Contains(string(encoded), "fixture-paid-key") || strings.Contains(string(encoded), "fixture-access-token") {
		t.Fatal("OAuth profile exposed a secret")
	}
}

func TestOAuthProfileFailureDoesNotFallBackToPaidOrCLIProfile(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	stamp := time.Now().UnixNano()
	oauthID, err := d.SaveProfile(&LLMProfile{
		Name:                        fmt.Sprintf("oauth-failed-%d", stamp),
		Kind:                        "oauth",
		Format:                      "openai-responses",
		Model:                       "oauth-fixture",
		CredentialVerificationState: "failed",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, oauthID)

	paidID, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("paid-fallback-%d", stamp), Format: "openai", Model: "paid-fixture", APIKey: "fixture-paid-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, paidID)

	profiles, err := d.PoolProfiles()
	if err == nil || !strings.Contains(err.Error(), "re-login") || len(profiles) != 0 {
		t.Fatalf("OAuth failure must fail closed without fallback: profiles=%v err=%v", profiles, err)
	}
}
