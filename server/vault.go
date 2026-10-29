package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// sealedValuePrefix marks a settings value that was encrypted by vault.seal.
// Values without it are legacy plaintext (or another setting's value) and are
// only accepted through the explicit one-time migration in awsCreds.
const sealedValuePrefix = "enc:"

// vaultKeyFile is created next to the other runtime keys under the data
// directory (data/vault.key), mode 0600, on first use.
const vaultKeyFile = "vault.key"

// vault seals small settings values with AES-256-GCM. The key is a random 32
// byte file; there is no passphrase to brute-force and no plaintext fallback: a
// missing/corrupt key makes open fail instead of returning the input.
type vault struct {
	path string

	mu   sync.Mutex
	aead cipher.AEAD
}

func newVault(dataDir string) *vault {
	return &vault{path: filepath.Join(dataDir, vaultKeyFile)}
}

// seal encrypts plain and returns "enc:" + base64(nonce|ciphertext). A value
// that is already sealed is returned unchanged, so saving the same setting
// twice never double-seals it.
func (v *vault) seal(plain string) (string, error) {
	if strings.HasPrefix(plain, sealedValuePrefix) {
		return plain, nil
	}
	aead, err := v.cipher()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(plain)+aead.Overhead())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("vault: nonce: %w", err)
	}
	ct := aead.Seal(nonce, nonce, []byte(plain), nil)
	return sealedValuePrefix + base64.StdEncoding.EncodeToString(ct), nil
}

// open decrypts a sealed value. It never falls back to treating the input as
// plaintext: a bad key, a corrupt blob, or a missing "enc:" prefix is an error.
func (v *vault) open(sealed string) (string, error) {
	if !strings.HasPrefix(sealed, sealedValuePrefix) {
		return "", errors.New("vault: value is not sealed")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sealed, sealedValuePrefix))
	if err != nil {
		return "", fmt.Errorf("vault: base64: %w", err)
	}
	aead, err := v.cipher()
	if err != nil {
		return "", err
	}
	if len(raw) < aead.NonceSize()+aead.Overhead() {
		return "", errors.New("vault: ciphertext too short")
	}
	nonce, ct := raw[:aead.NonceSize()], raw[aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", fmt.Errorf("vault: decrypt: %w", err)
	}
	return string(plain), nil
}

func (v *vault) cipher() (cipher.AEAD, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.aead != nil {
		return v.aead, nil
	}
	key, err := loadOrCreateVaultKey(v.path)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("vault: cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("vault: gcm: %w", err)
	}
	v.aead = aead
	return aead, nil
}

// loadOrCreateVaultKey reads the 32-byte key, generating it on first use with
// O_EXCL so concurrent starters agree on one key. An existing key of any other
// length is corrupt and is reported loudly.
func loadOrCreateVaultKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		if len(b) != 32 {
			return nil, fmt.Errorf("vault key %s: want 32 bytes, got %d", path, len(b))
		}
		return b, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("vault key %s: %w", path, err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("vault key dir: %w", err)
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("vault key rand: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return loadOrCreateVaultKey(path) // lost the race; use the winner's key
		}
		return nil, fmt.Errorf("vault key create %s: %w", path, err)
	}
	if _, err := f.Write(key); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("vault key write %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return nil, fmt.Errorf("vault key close %s: %w", path, err)
	}
	return key, nil
}

// vault returns the server's lazily built vault rooted at the data directory.
func (s *Server) vault() *vault {
	s.vaultOnce.Do(func() { s.vaultInst = newVault(s.m.dir) })
	return s.vaultInst
}

// openSetting decrypts a sealed setting and names the setting on failure, so an
// operator seeing a lost/corrupt vault key knows which value is unreadable.
func (s *Server) openSetting(key, value string) (string, error) {
	plain, err := s.vault().open(value)
	if err != nil {
		return "", fmt.Errorf("setting %s: %w", key, err)
	}
	return plain, nil
}

// sealSetting encrypts a setting, wrapping failures with the setting name.
func (s *Server) sealSetting(key, value string) (string, error) {
	sealed, err := s.vault().seal(value)
	if err != nil {
		return "", fmt.Errorf("setting %s: %w", key, err)
	}
	return sealed, nil
}
