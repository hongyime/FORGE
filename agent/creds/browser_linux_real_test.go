//go:build linux

package creds

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"testing"
)

func encryptV10CBCForTest(t *testing.T, key []byte, plain string) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes: %v", err)
	}
	iv := bytes.Repeat([]byte{0x20}, aes.BlockSize)
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	buf := append([]byte(plain), bytes.Repeat([]byte{byte(pad)}, pad)...)
	out := make([]byte, len(buf))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, buf)
	return append([]byte("v10"), out...)
}

func TestLinuxPeanutsFallbackDecrypts(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	key, err := unwrapBrowserKey(nil, "chrome")
	if err != nil {
		t.Fatalf("unwrapBrowserKey: %v", err)
	}
	if want := chromiumKey("peanuts", chromiumLinuxIterations); !bytes.Equal(key, want) {
		t.Fatal("key is not the peanuts-derived key")
	}
	blob := encryptV10CBCForTest(t, key, "hello world")
	got, err := decryptBrowserPassword(key, blob)
	if err != nil {
		t.Fatalf("decryptBrowserPassword: %v", err)
	}
	if got != "hello world" {
		t.Fatalf("plaintext = %q, want hello world", got)
	}
}
