package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// exfilKeySize is the AES-256 key length. A per-engagement key is generated at
// run time and never persisted next to the artefact it protects.
const exfilKeySize = 32

// ExfilKey wraps one per-engagement AES-256-GCM key. The raw key bytes never
// leave the type: callers can seal, open and read the derived id, but every
// formatting and JSON verb renders the id instead of the key. Errors never
// carry key material either.
type ExfilKey struct {
	id   string
	aead cipher.AEAD
}

// NewExfilKey generates a key from crypto/rand.
func NewExfilKey() (*ExfilKey, error) {
	raw := make([]byte, exfilKeySize)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return nil, fmt.Errorf("exfil key: %w", err)
	}
	return newExfilKey(raw)
}

// newExfilKey builds a key from raw bytes. Tests inject a fixed key through it;
// the raw slice is not retained after the cipher is built.
func newExfilKey(raw []byte) (*ExfilKey, error) {
	if len(raw) != exfilKeySize {
		return nil, fmt.Errorf("exfil key: want %d bytes, got %d", exfilKeySize, len(raw))
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, fmt.Errorf("exfil key: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("exfil key: %w", err)
	}
	sum := sha256.Sum256(raw)
	return &ExfilKey{id: hex.EncodeToString(sum[:8]), aead: aead}, nil
}

// ID is the non-secret key identifier recorded next to landed artefacts.
func (k ExfilKey) ID() string { return k.id }

// Seal encrypts plaintext and prepends the random nonce. The caller owns the
// returned slice; it is safe to move off-host because it is already sealed.
func (k ExfilKey) Seal(plaintext []byte) ([]byte, error) {
	if k.aead == nil {
		return nil, errors.New("exfil key is not initialised")
	}
	nonce := make([]byte, k.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("exfil key: nonce: %w", err)
	}
	return k.aead.Seal(nonce, nonce, plaintext, nil), nil
}

// Open decrypts a sealed payload produced by Seal.
func (k ExfilKey) Open(sealed []byte) ([]byte, error) {
	if k.aead == nil {
		return nil, errors.New("exfil key is not initialised")
	}
	n := k.aead.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("exfil key: sealed payload is truncated")
	}
	out, err := k.aead.Open(nil, sealed[:n], sealed[n:], nil)
	if err != nil {
		return nil, errors.New("exfil key: authentication failed")
	}
	return out, nil
}

// Format redacts every fmt verb, including %x and %#v, so a stray log call can
// never print key bytes.
func (k ExfilKey) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, k.String())
}

func (k ExfilKey) String() string {
	if k.id == "" {
		return "exfil-key(uninitialised)"
	}
	return "exfil-key(" + k.id + ")"
}

func (k ExfilKey) GoString() string { return k.String() }

// MarshalJSON keeps the key out of any serialised result: only the id is emitted.
func (k ExfilKey) MarshalJSON() ([]byte, error) {
	return []byte(fmt.Sprintf("%q", k.String())), nil
}
