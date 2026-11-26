package oauth

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFileBackedCacheInvalidatesOnSizeChangeAtSameMTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	fixedTime := time.Unix(1_700_000_000, 0)
	if err := os.WriteFile(path, []byte(`{"token":"first"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, fixedTime, fixedTime); err != nil {
		t.Fatal(err)
	}

	cache := NewFileBackedCache(path)
	first, err := cache.Get()
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != `{"token":"first"}` {
		t.Fatalf("first read = %q", first)
	}

	if err := os.WriteFile(path, []byte(`{"token":"second-value"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, fixedTime, fixedTime); err != nil {
		t.Fatal(err)
	}
	second, err := cache.Get()
	if err != nil {
		t.Fatal(err)
	}
	if string(second) != `{"token":"second-value"}` {
		t.Fatalf("cache did not reload after same-mtime size change: %q", second)
	}
}

func TestWriteJSONAtomicUsesOwnerOnlyPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	if err := WriteJSONAtomic(path, []byte(`{"access_token":"fixture"}`)); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode = %o, want 600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"access_token":"fixture"}` {
		t.Fatalf("stored token document = %q", data)
	}
}

func TestExpiryChecks(t *testing.T) {
	jwt := func(exp int64) string {
		payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, exp)))
		return "header." + payload + ".signature"
	}
	if !IsJWTExpired(jwt(time.Now().Add(-time.Hour).Unix()), time.Minute) {
		t.Fatal("expired JWT accepted")
	}
	if IsJWTExpired(jwt(time.Now().Add(time.Hour).Unix()), time.Minute) {
		t.Fatal("fresh JWT rejected")
	}
	if !IsJWTExpired("not-a-jwt", time.Minute) {
		t.Fatal("malformed JWT accepted")
	}
	if !IsTimestampExpired(time.Now().Add(-time.Hour).Unix(), time.Minute) {
		t.Fatal("expired timestamp accepted")
	}
	if IsTimestampExpired(time.Now().Add(time.Hour).UnixMilli(), time.Minute) {
		t.Fatal("fresh millisecond timestamp rejected")
	}
}

func TestWithRetryOn401RefreshesAndReplaysOnce(t *testing.T) {
	var forced []bool
	response, err := WithRetryOn401(func(forceRefresh bool) (*http.Response, error) {
		forced = append(forced, forceRefresh)
		status := http.StatusUnauthorized
		if forceRefresh {
			status = http.StatusOK
		}
		return &http.Response{StatusCode: status, Body: http.NoBody}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || fmt.Sprint(forced) != "[false true]" {
		t.Fatalf("status=%d calls=%v, want one replay after refresh", response.StatusCode, forced)
	}
}

func TestWithRetryOn401DoesNotLoop(t *testing.T) {
	calls := 0
	response, err := WithRetryOn401(func(bool) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: http.StatusUnauthorized, Body: http.NoBody}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if calls != 2 {
		t.Fatalf("401 attempts = %d, want exactly 2", calls)
	}
}

func TestReLoginErrorMasksToken(t *testing.T) {
	err := ReLoginRequired("fixture-access-token")
	if !strings.Contains(err.Error(), "re-login") || strings.Contains(err.Error(), "fixture-access-token") {
		t.Fatalf("re-login error leaked or was unclear: %q", err)
	}
}

func TestFileBackedCacheNeverFormatsToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	const token = "fixture-access-token"
	if err := os.WriteFile(path, []byte(`{"access_token":"`+token+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cache := NewFileBackedCache(path)
	if _, err := cache.Get(); err != nil {
		t.Fatal(err)
	}
	if rendered := fmt.Sprintf("%v %+v %#v", cache, cache, cache); rendered != "oauth.FileBackedCache(redacted) oauth.FileBackedCache(redacted) oauth.FileBackedCache(redacted)" {
		t.Fatalf("cache formatting must be redacted: %q", rendered)
	}
}
