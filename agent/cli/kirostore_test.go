package cli

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeKiroStore creates a Kiro-shaped auth store. When keepOpen is true the
// writer connection stays open (WAL content not checkpointed) until cleanup.
func writeKiroStore(t *testing.T, token string, keepOpen bool) string {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, ".local", "share", "kiro-cli", "data.sqlite3")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	handle, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := handle.Exec(`CREATE TABLE auth_kv (key TEXT PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if keepOpen {
		if _, err := handle.Exec(`PRAGMA journal_mode=WAL`); err != nil {
			t.Fatal(err)
		}
	}
	if token != "" {
		if _, err := handle.Exec(`INSERT INTO auth_kv(key, value) VALUES(?, ?)`, kiroTokenKey, token); err != nil {
			t.Fatal(err)
		}
	}
	if keepOpen {
		t.Cleanup(func() { _ = handle.Close() })
		return path
	}
	if err := handle.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func kiroTokenJSON(expires time.Time, refresh string) string {
	raw, err := json.Marshal(map[string]any{
		"access_token": "access-secret", "refresh_token": refresh,
		"expires_at": expires.Format(time.RFC3339Nano), "region": "us-east-1",
		"start_url": nil, "scopes": []string{"codewhisperer:completions"},
	})
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func TestReadKiroAuthStoreMapsToken(t *testing.T) {
	expires := time.Now().Add(time.Hour).UTC()
	path := writeKiroStore(t, kiroTokenJSON(expires, "refresh-secret"), false)
	auth, err := ReadKiroAuthStore(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if auth.AccessToken != "access-secret" || auth.RefreshToken != "refresh-secret" || auth.Region != "us-east-1" || !auth.ExpiresAt.Equal(expires.Truncate(time.Nanosecond)) {
		t.Fatalf("auth = %s", auth)
	}
	if !auth.Usable(time.Now()) {
		t.Fatal("valid token must be usable")
	}
	if rendered := auth.String(); strings.Contains(rendered, "access-secret") || strings.Contains(rendered, "refresh-secret") {
		t.Fatalf("String leaked a token: %s", rendered)
	}
}

func TestReadKiroAuthStoreSeesCommittedWALContent(t *testing.T) {
	path := writeKiroStore(t, kiroTokenJSON(time.Now().Add(time.Hour), "refresh-secret"), true)
	auth, err := ReadKiroAuthStore(path)
	if err != nil {
		t.Fatalf("WAL read: %v", err)
	}
	if auth.AccessToken != "access-secret" {
		t.Fatalf("WAL snapshot lost the token: %s", auth)
	}
}

func TestReadKiroAuthStoreReLoginStates(t *testing.T) {
	if _, err := ReadKiroAuthStore(writeKiroStore(t, "", false)); !errors.Is(err, ErrKiroReLogin) {
		t.Fatalf("store without a token = %v, want ErrKiroReLogin", err)
	}
	if _, err := ReadKiroAuthStore(writeKiroStore(t, `{"access_token":""}`, false)); !errors.Is(err, ErrKiroReLogin) {
		t.Fatalf("empty token = %v, want ErrKiroReLogin", err)
	}
	if _, err := ReadKiroAuthStore(filepath.Join(t.TempDir(), "absent.sqlite3")); !errors.Is(err, ErrKiroStoreMissing) {
		t.Fatalf("absent store = %v, want ErrKiroStoreMissing", err)
	}
	if _, err := ReadKiroAuthStore(""); !errors.Is(err, ErrKiroStoreMissing) {
		t.Fatalf("empty path = %v, want ErrKiroStoreMissing", err)
	}
}

func TestKiroStoreStatusNeverFallsThroughOnReLogin(t *testing.T) {
	valid := writeKiroStore(t, kiroTokenJSON(time.Now().Add(time.Hour), "refresh-secret"), false)
	if out, ok := kiroStoreStatus(valid); !ok || !out.definitive || !out.loggedIn || out.accountHint != "AWS / Kiro" {
		t.Fatalf("valid store status = %+v ok=%v", out, ok)
	}
	expiredRefreshable := writeKiroStore(t, kiroTokenJSON(time.Now().Add(-time.Hour), "refresh-secret"), false)
	if out, ok := kiroStoreStatus(expiredRefreshable); !ok || !out.loggedIn {
		t.Fatalf("expired-with-refresh must stay usable: %+v ok=%v", out, ok)
	}
	expired := writeKiroStore(t, kiroTokenJSON(time.Now().Add(-time.Hour), ""), false)
	if out, ok := kiroStoreStatus(expired); !ok || !out.definitive || out.loggedIn || !strings.Contains(out.note, "kiro-cli login") {
		t.Fatalf("expired store status = %+v ok=%v", out, ok)
	}
	if out, ok := kiroStoreStatus(""); ok {
		t.Fatalf("unmounted store must fall through: %+v", out)
	}
}

func setKiroManifest(t *testing.T, storePath string) {
	t.Helper()
	manifest := filepath.Join(t.TempDir(), "sources.json")
	raw, err := json.Marshal(map[string]any{"sources": []map[string]string{{"id": "kiro-main", "adapter": "kiro-cli", "path": storePath}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifest, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FORGE_CLI_CREDENTIAL_MANIFEST", manifest)
}

func TestKiroStoreNeedsNoWhoami(t *testing.T) {
	setKiroManifest(t, writeKiroStore(t, kiroTokenJSON(time.Now().Add(time.Hour), "refresh-secret"), false))
	t.Setenv("FORGE_KIRO_CLI_BROKER_SOCKET", "")

	out := checkStatus(context.Background(), "kiro-cli", "/nonexistent/kiro-cli", nil, discoverySeam{})
	if !out.definitive || !out.loggedIn {
		t.Fatalf("direct store must answer without the binary: %+v", out)
	}
}

func TestKiroBrokerPrecedesStore(t *testing.T) {
	setKiroManifest(t, writeKiroStore(t, kiroTokenJSON(time.Now().Add(-time.Hour), ""), false))
	sock := filepath.Join(t.TempDir(), "kiro.sock")
	if err := os.WriteFile(sock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FORGE_KIRO_CLI_BROKER_SOCKET", sock)
	out := checkStatus(context.Background(), "kiro-cli", "kiro-cli", nil, discoverySeam{})
	if !out.definitive || !out.loggedIn || !strings.Contains(out.accountHint, "broker") {
		t.Fatalf("broker socket must win for dispatch: %+v", out)
	}
}
