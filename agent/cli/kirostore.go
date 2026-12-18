package cli

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go sqlite driver for the read-only Kiro auth snapshot
)

// Kiro auth-store sentinels.
var (
	ErrKiroStoreMissing = errors.New("kiro auth store is not present")
	ErrKiroReLogin      = errors.New("kiro auth store requires re-login")
)

const (
	kiroTokenKey     = "kirocli:odic:token"
	kiroStoreMaxSize = 64 << 20
)

// KiroStoreAuth is the subset of Kiro's auth_kv token entry FORGE reads. The
// token fields are never formatted: String redacts them.
type KiroStoreAuth struct {
	AccessToken  string
	RefreshToken string
	ExpiresAt    time.Time
	Region       string
	StartURL     string
	Scopes       []string
}

func (k KiroStoreAuth) String() string {
	return fmt.Sprintf("KiroStoreAuth{region:%s expires:%s refreshable:%t}", k.Region, k.ExpiresAt.Format(time.RFC3339), k.RefreshToken != "")
}

// Expired reports whether the access token is past expiry. A stored refresh
// token keeps the credential usable because the Kiro CLI refreshes it.
func (k KiroStoreAuth) Expired(now time.Time) bool {
	return !k.ExpiresAt.IsZero() && now.After(k.ExpiresAt)
}

// Usable reports whether the store holds a credential the Kiro CLI can use.
func (k KiroStoreAuth) Usable(now time.Time) bool {
	return k.AccessToken != "" && (!k.Expired(now) || k.RefreshToken != "")
}

// ReadKiroAuthStore reads auth_kv from a bounded snapshot copy: the live store
// is never opened for writing, and copying the -wal/-shm files next to it lets
// SQLite recover committed WAL content consistently. A writer racing the copy
// can only make the read fail, never alter the source.
func ReadKiroAuthStore(path string) (KiroStoreAuth, error) {
	if strings.TrimSpace(path) == "" {
		return KiroStoreAuth{}, ErrKiroStoreMissing
	}
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return KiroStoreAuth{}, ErrKiroStoreMissing
		}
		return KiroStoreAuth{}, err
	}
	if info.IsDir() || info.Size() > kiroStoreMaxSize {
		return KiroStoreAuth{}, errors.New("kiro auth store is not a bounded regular file")
	}
	dir, err := os.MkdirTemp("", "forge-kiro-store-")
	if err != nil {
		return KiroStoreAuth{}, err
	}
	defer os.RemoveAll(dir)
	snapshot := filepath.Join(dir, "data.sqlite3")
	for _, suffix := range []string{"", "-wal", "-journal"} {
		if err := copyBoundedFile(path+suffix, snapshot+suffix, kiroStoreMaxSize); err != nil {
			if suffix != "" && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return KiroStoreAuth{}, fmt.Errorf("snapshot kiro auth store: %w", err)
		}
	}
	handle, err := sql.Open("sqlite", snapshot)
	if err != nil {
		return KiroStoreAuth{}, fmt.Errorf("open kiro auth snapshot: %w", err)
	}
	defer handle.Close()
	var raw string
	if err := handle.QueryRow(`SELECT value FROM auth_kv WHERE key = ?`, kiroTokenKey).Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return KiroStoreAuth{}, fmt.Errorf("%w: no Kiro token in the auth store", ErrKiroReLogin)
		}
		return KiroStoreAuth{}, fmt.Errorf("read kiro auth store: %w", err)
	}
	return parseKiroToken(raw)
}

func parseKiroToken(raw string) (KiroStoreAuth, error) {
	var entry struct {
		AccessToken  string   `json:"access_token"`
		RefreshToken string   `json:"refresh_token"`
		ExpiresAt    string   `json:"expires_at"`
		Region       string   `json:"region"`
		StartURL     *string  `json:"start_url"`
		Scopes       []string `json:"scopes"`
	}
	if err := json.Unmarshal([]byte(raw), &entry); err != nil {
		return KiroStoreAuth{}, fmt.Errorf("%w: unreadable Kiro token", ErrKiroReLogin)
	}
	auth := KiroStoreAuth{AccessToken: entry.AccessToken, RefreshToken: entry.RefreshToken, Region: entry.Region, Scopes: entry.Scopes}
	if entry.StartURL != nil {
		auth.StartURL = *entry.StartURL
	}
	if exp, err := time.Parse(time.RFC3339Nano, entry.ExpiresAt); err == nil {
		auth.ExpiresAt = exp
	}
	if auth.AccessToken == "" && auth.RefreshToken == "" {
		return KiroStoreAuth{}, fmt.Errorf("%w: empty Kiro token", ErrKiroReLogin)
	}
	return auth, nil
}

func copyBoundedFile(src, dst string, max int64) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(out, io.LimitReader(in, max+1))
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if n > max {
		return fmt.Errorf("%s exceeds the size limit", filepath.Base(src))
	}
	return nil
}

// kiroStoreStatus answers from the auth store when it is mounted. A store that
// exists but needs re-login is definitive and never falls through to whoami.
func kiroStoreStatus(path string) (statusOutcome, bool) {
	if strings.TrimSpace(path) == "" {
		return statusOutcome{}, false
	}
	auth, err := ReadKiroAuthStore(path)
	if err != nil {
		switch {
		case errors.Is(err, ErrKiroReLogin):
			return statusOutcome{definitive: true, note: "kiro auth store requires re-login: run kiro-cli login"}, true
		case errors.Is(err, ErrKiroStoreMissing):
			return statusOutcome{}, false
		default:
			return statusOutcome{definitive: true, note: "kiro auth store could not be read; not verified"}, true
		}
	}
	if !auth.Usable(time.Now()) {
		return statusOutcome{definitive: true, note: "kiro credential expired; run: kiro-cli login"}, true
	}
	return statusOutcome{definitive: true, loggedIn: true, authType: "oauth", accountHint: "AWS / Kiro", quotaStatus: "unproven", note: "login verified from the Kiro auth store; quota unproven"}, true
}
