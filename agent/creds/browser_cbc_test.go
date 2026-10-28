package creds

import (
	"encoding/hex"
	"errors"
	"testing"
)

const (
	oracleKeyHex     = "d9a09d499b4e1b7461f28e67972c6dbd"
	oracleBlobHex    = "763130e3a734c938eab1a344e5ddfc9cc61cc7"
	wrongKeyBlobHex  = "763130507e7858fdff3f7677b1a36a4977ea48"
	oraclePlaintext  = "hello world"
	oracleSecret     = "peanuts"
	oracleIterations = 1003
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

func TestChromiumKeyMatchesOracle(t *testing.T) {
	got := hex.EncodeToString(chromiumKey(oracleSecret, oracleIterations))
	if got != oracleKeyHex {
		t.Fatalf("key = %s, want %s", got, oracleKeyHex)
	}
}

func TestDecryptChromiumCBCOracle(t *testing.T) {
	key := chromiumKey(oracleSecret, oracleIterations)
	got, err := decryptChromiumCBC(key, unhex(t, oracleBlobHex))
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if got != oraclePlaintext {
		t.Fatalf("plaintext = %q, want %q", got, oraclePlaintext)
	}
}

func TestDecryptChromiumCBCWrongKeyNeverFabricates(t *testing.T) {
	key := chromiumKey("wrongpw", oracleIterations)
	got, err := decryptChromiumCBC(key, unhex(t, oracleBlobHex))
	if err == nil {
		t.Fatalf("wrong key decrypted to %q, want an error", got)
	}
	if got == oraclePlaintext {
		t.Fatal("wrong key produced the real plaintext")
	}
}

func TestDecryptChromiumCBCRejectsWrongKeyBlob(t *testing.T) {
	key := chromiumKey(oracleSecret, oracleIterations)
	if got, err := decryptChromiumCBC(key, unhex(t, wrongKeyBlobHex)); err == nil {
		t.Fatalf("decrypted %q with the wrong-key blob, want an error", got)
	}
}

func TestDecryptChromiumCBCRejectsV20(t *testing.T) {
	key := chromiumKey(oracleSecret, oracleIterations)
	blob := append([]byte("v20"), make([]byte, 32)...)
	_, err := decryptChromiumCBC(key, blob)
	if !errors.Is(err, errUnsupportedScheme) {
		t.Fatalf("err = %v, want errUnsupportedScheme", err)
	}
}

func TestChromiumIterationsDifferPerPlatform(t *testing.T) {
	mac := chromiumKey(oracleSecret, 1003)
	linux := chromiumKey(oracleSecret, 1)
	if hex.EncodeToString(mac) == hex.EncodeToString(linux) {
		t.Fatal("macOS and Linux iteration counts produced the same key")
	}
}
