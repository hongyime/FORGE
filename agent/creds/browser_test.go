package creds

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func encryptV10(t *testing.T, key []byte, plain string) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("gcm: %v", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("nonce: %v", err)
	}
	sealed := gcm.Seal(nil, nonce, []byte(plain), nil)
	return append(append([]byte("v10"), nonce...), sealed...)
}

func browserFixture(t *testing.T) (root, dbPath string) {
	t.Helper()
	home := t.TempDir()
	root = filepath.Join(home, "User Data")
	dbPath = filepath.Join(root, "Default", "Login Data")

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("key: %v", err)
	}
	sealedKey, err := dpapiProtect(key)
	if err != nil {
		t.Fatalf("dpapi protect: %v", err)
	}
	encoded := base64.StdEncoding.EncodeToString(append([]byte("DPAPI"), sealedKey...))
	writeFixture(t, filepath.Join(root, "Local State"), `{"os_crypt":{"encrypted_key":"`+encoded+`"}}`)

	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatalf("mkdir profile: %v", err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open fixture db: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE logins(origin_url TEXT, username_value TEXT, password_encrypted BLOB)`); err != nil {
		t.Fatalf("create logins: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO logins(origin_url, username_value, password_encrypted) VALUES(?,?,?)`,
		"https://console.example.com/login", "qa", encryptV10(t, key, fakeBrowserPW)); err != nil {
		t.Fatalf("insert login: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close fixture db: %v", err)
	}
	return root, dbPath
}

func TestCredsBrowserFixtureDecryptsMaskedOnly(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows DPAPI + AES-GCM path only")
	}
	root, dbPath := browserFixture(t)
	before, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read fixture db: %v", err)
	}

	rep, err := Discover(context.Background(), Options{
		EnableBrowserStores: true,
		BrowserConsent:      true,
		HomeDir:             t.TempDir(),
		BrowserDataDirs:     []string{root},
	})
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if rep.Found != 1 || len(rep.Findings) != 1 || rep.Deduped != 0 {
		t.Fatalf("browser counts: found=%d findings=%d deduped=%d errors=%v", rep.Found, len(rep.Findings), rep.Deduped, rep.Errors)
	}
	got := rep.Findings[0]
	if got.Source != "chrome:Default" || got.Kind != kindBrowserLogin || got.Provider != "console.example.com" {
		t.Fatalf("browser finding metadata: %+v", got)
	}
	wantHint := fakeBrowserPW[:4] + "..." + fakeBrowserPW[len(fakeBrowserPW)-4:] +
		fmt.Sprintf(" (len=%d)", len(fakeBrowserPW))
	if got.Hint != wantHint {
		t.Fatalf("browser hint=%q, want %q", got.Hint, wantHint)
	}
	if len(rep.Errors) != 0 {
		t.Fatalf("unexpected browser errors: %v", rep.Errors)
	}
	blob, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(blob), fakeBrowserPW) {
		t.Fatal("browser plaintext leaked into serialized report")
	}
	if strings.Contains(string(blob), fakeBrowserPW[4:len(fakeBrowserPW)-4]) {
		t.Fatal("browser plaintext body leaked into serialized report")
	}
	after, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("reread fixture db: %v", err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatal("browser source database was modified")
	}
}

func TestCredsBrowserConsentFalseZeroReads(t *testing.T) {
	var reads int
	previous := browserReadObserver
	browserReadObserver = func(string) { reads++ }
	t.Cleanup(func() { browserReadObserver = previous })

	missing := filepath.Join(t.TempDir(), "does-not-exist")
	rep, err := Discover(context.Background(), Options{
		EnableBrowserStores: true,
		BrowserConsent:      false,
		HomeDir:             t.TempDir(),
		BrowserDataDirs:     []string{missing},
	})
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if reads != 0 {
		t.Fatalf("consent=false opened %d browser source file(s), want 0", reads)
	}
	if len(rep.Findings) != 0 {
		t.Fatalf("consent=false produced %d finding(s)", len(rep.Findings))
	}
	if len(rep.Errors) != 1 || rep.Errors[0] != browserConsentSkip {
		t.Fatalf("consent=false errors=%v, want exactly %q", rep.Errors, browserConsentSkip)
	}
}

func TestCredsBrowserMissingProfileReportsSource(t *testing.T) {
	if !platformSupportsBrowser() {
		t.Skip("platform has no browser-store decryption")
	}
	rep, err := Discover(context.Background(), Options{
		EnableBrowserStores: true,
		BrowserConsent:      true,
		HomeDir:             t.TempDir(),
		BrowserDataDirs:     []string{filepath.Join(t.TempDir(), "missing")},
	})
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if len(rep.Findings) != 0 {
		t.Fatalf("missing profile produced %d finding(s)", len(rep.Findings))
	}
	if len(rep.Errors) != 1 || !strings.Contains(rep.Errors[0], "Local State missing") {
		t.Fatalf("errors=%v, want a Local State missing note", rep.Errors)
	}
}
