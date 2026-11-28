package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/db"
)

func newVaultTestServer(t *testing.T) (*Server, *db.DB, string) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	dir := t.TempDir()
	s := &Server{ctx: context.Background(), m: &Manager{pg: pg, dir: dir}}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingAWSCreds)
		pg.Close()
	})
	return s, pg, dir
}

func putAWSCreds(t *testing.T, s *Server, value string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]string{"aws_enum_creds": value})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.putSettings(rec, httptest.NewRequest("PUT", "/api/settings", bytes.NewReader(body)))
	return rec
}

func TestVaultAWSCredsRoundTrip(t *testing.T) {
	s, pg, _ := newVaultTestServer(t)
	plain := `{"access_key_id":"AKIAROUNDTRIP","secret_access_key":"roundtrip-secret","region":"us-east-1","session_token":"tok"}`

	if rec := putAWSCreds(t, s, plain); rec.Code != 200 {
		t.Fatalf("putSettings status %d: %s", rec.Code, rec.Body.String())
	}

	stored, ok, err := pg.GetSetting(settingAWSCreds)
	if err != nil || !ok {
		t.Fatalf("stored setting: ok=%v err=%v", ok, err)
	}
	if !strings.HasPrefix(stored, sealedValuePrefix) {
		t.Fatalf("stored value is not sealed: %q", stored)
	}
	if strings.Contains(stored, "roundtrip-secret") {
		t.Fatalf("stored value contains plaintext secret: %q", stored)
	}

	creds, ok, err := s.awsCreds()
	if err != nil || !ok {
		t.Fatalf("awsCreds: ok=%v err=%v", ok, err)
	}
	if creds.AccessKeyID != "AKIAROUNDTRIP" || creds.SecretAccessKey != "roundtrip-secret" || creds.Region != "us-east-1" || creds.SessionToken != "tok" {
		t.Fatalf("awsCreds round-trip mismatch: %+v", creds)
	}

	payload, err := json.Marshal(s.settingsPayload())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), `"aws_enum_creds_set":true`) {
		t.Fatalf("settings payload should expose presence, got: %s", payload)
	}
	if strings.Contains(string(payload), "roundtrip-secret") {
		t.Fatalf("settings payload leaked plaintext secret: %s", payload)
	}
}

func TestVaultMigratesLegacyPlaintextOnOneRead(t *testing.T) {
	s, pg, _ := newVaultTestServer(t)
	plain := `{"access_key_id":"AKIALEGACY","secret_access_key":"legacy-secret","region":"us-west-2"}`
	if err := pg.SetSetting(settingAWSCreds, plain); err != nil {
		t.Fatal(err)
	}

	creds, ok, err := s.awsCreds()
	if err != nil || !ok {
		t.Fatalf("first read: ok=%v err=%v", ok, err)
	}
	if creds.SecretAccessKey != "legacy-secret" {
		t.Fatalf("first read lost credentials: %+v", creds)
	}

	migrated, _, err := pg.GetSetting(settingAWSCreds)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(migrated, sealedValuePrefix) {
		t.Fatalf("after one read the row must be sealed, got %q", migrated)
	}
	if strings.Contains(migrated, "legacy-secret") {
		t.Fatalf("migrated row still holds plaintext: %q", migrated)
	}

	if _, ok, err := s.awsCreds(); err != nil || !ok {
		t.Fatalf("second read after migration: ok=%v err=%v", ok, err)
	}
	again, _, _ := pg.GetSetting(settingAWSCreds)
	if again != migrated {
		t.Fatalf("second read re-sealed the value: %q != %q", again, migrated)
	}
}

func TestVaultSealIsIdempotent(t *testing.T) {
	s, pg, _ := newVaultTestServer(t)
	plain := `{"access_key_id":"AKIAIDEMPOTENT","secret_access_key":"idem-secret","region":"eu-west-1"}`

	first, err := s.sealSetting(settingAWSCreds, plain)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.sealSetting(settingAWSCreds, first)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("sealing an already-sealed value changed it:\n%s\n%s", first, second)
	}
	opened, err := s.openSetting(settingAWSCreds, first)
	if err != nil || opened != plain {
		t.Fatalf("open round-trip: %q err=%v", opened, err)
	}

	if rec := putAWSCreds(t, s, first); rec.Code != 200 {
		t.Fatalf("write sealed value status %d: %s", rec.Code, rec.Body.String())
	}
	stored, _, _ := pg.GetSetting(settingAWSCreds)
	if stored != first {
		t.Fatalf("handler double-sealed the value: %q != %q", stored, first)
	}
}

func TestVaultCorruptKeyNamesSetting(t *testing.T) {
	_, pg, dir := newVaultTestServer(t)
	if err := os.WriteFile(filepath.Join(dir, vaultKeyFile), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting(settingAWSCreds, sealedValuePrefix+"AAAA"); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: pg, dir: dir}}

	_, _, err := s.awsCreds()
	if err == nil {
		t.Fatal("corrupt vault key must not be accepted")
	}
	if !strings.Contains(err.Error(), settingAWSCreds) {
		t.Fatalf("error must name the affected setting, got: %v", err)
	}
}

func TestVaultGoneKeyFailsLoudly(t *testing.T) {
	s, pg, dir := newVaultTestServer(t)
	plain := `{"access_key_id":"AKIAGONE","secret_access_key":"gone-secret","region":"ap-south-1"}`
	sealed, err := s.sealSetting(settingAWSCreds, plain)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting(settingAWSCreds, sealed); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, vaultKeyFile)); err != nil {
		t.Fatal(err)
	}

	// A fresh Server has no cached AEAD: it creates a new key, which cannot open
	// the old ciphertext. That must be an error, never a plaintext fallback.
	fresh := &Server{m: &Manager{pg: pg, dir: dir}}
	_, _, err = fresh.awsCreds()
	if err == nil {
		t.Fatal("missing vault key must not silently return credentials")
	}
	if !strings.Contains(err.Error(), settingAWSCreds) {
		t.Fatalf("error must name the affected setting, got: %v", err)
	}
}

func TestVaultMaskedUnchanged(t *testing.T) {
	c := awsCreds{AccessKeyID: "AKIA1234567890", SecretAccessKey: "secretvalue", Region: "us-east-1"}
	if got, want := c.masked(), "access_key_id=AKIA********** region=us-east-1"; got != want {
		t.Fatalf("masked() changed: got %q want %q", got, want)
	}
}
