// Package oauth contains token-store primitives shared by direct OAuth adapters.
package oauth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ErrReLoginRequired is returned when an OAuth credential can no longer be used.
var ErrReLoginRequired = errors.New("OAuth profile requires re-login")

// ReLoginRequired deliberately ignores any supplied detail so token material can
// never reach an operator-visible error.
func ReLoginRequired(_ string) error { return ErrReLoginRequired }

// FileBackedCache reloads a credential document when either its modification
// time or size changes. Pairing both handles filesystems with coarse mtimes.
type FileBackedCache struct {
	path string

	mu      sync.Mutex
	data    []byte
	modTime time.Time
	size    int64
}

func NewFileBackedCache(path string) *FileBackedCache { return &FileBackedCache{path: path} }

func (*FileBackedCache) String() string { return "oauth.FileBackedCache(redacted)" }

// Format prevents diagnostic formatting from rendering cached credential bytes.
func (*FileBackedCache) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("oauth.FileBackedCache(redacted)"))
}

func (c *FileBackedCache) Get() ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := os.Stat(c.path)
	if err != nil {
		c.data = nil
		return nil, err
	}
	if c.data != nil && st.ModTime().Equal(c.modTime) && st.Size() == c.size {
		return append([]byte(nil), c.data...), nil
	}
	data, err := os.ReadFile(c.path)
	if err != nil {
		return nil, err
	}
	c.data = append(c.data[:0], data...)
	c.modTime = st.ModTime()
	c.size = st.Size()
	return append([]byte(nil), c.data...), nil
}

func (c *FileBackedCache) Invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data = nil
	c.modTime = time.Time{}
	c.size = 0
}

// WriteJSONAtomic replaces path with data using an owner-only temporary file in
// the same directory, so readers never observe a partial token document.
func WriteJSONAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create token directory: %w", err)
	}
	f, err := os.CreateTemp(dir, ".oauth-*")
	if err != nil {
		return fmt.Errorf("create token temporary file: %w", err)
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("set token file permissions: %w", err)
	}
	for len(data) > 0 {
		n, err := f.Write(data)
		if err != nil {
			_ = f.Close()
			return fmt.Errorf("write token document: %w", err)
		}
		if n == 0 {
			_ = f.Close()
			return errors.New("write token document: short write")
		}
		data = data[n:]
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync token document: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close token document: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("replace token document: %w", err)
	}
	return nil
}

// IsJWTExpired returns true for malformed tokens or tokens inside the skew.
func IsJWTExpired(token string, skew time.Duration) bool {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return true
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return true
	}
	var claims struct {
		Exp float64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Exp == 0 {
		return true
	}
	return time.Now().Add(skew).Unix() >= int64(claims.Exp)
}

// IsTimestampExpired accepts Unix seconds or milliseconds. A zero timestamp is
// treated as non-expiring because some OAuth issuers omit an expiry entirely.
func IsTimestampExpired(expiresAt int64, buffer time.Duration) bool {
	if expiresAt == 0 {
		return false
	}
	if expiresAt > 1_000_000_000_000 {
		expiresAt /= 1000
	}
	return time.Now().Add(buffer).Unix() >= expiresAt
}

// WithRetryOn401 runs one normal request and, only after a 401, one forced
// refresh replay. It never retries a second 401 or any other response.
func WithRetryOn401(send func(forceRefresh bool) (*http.Response, error)) (*http.Response, error) {
	resp, err := send(false)
	if err != nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	return send(true)
}
