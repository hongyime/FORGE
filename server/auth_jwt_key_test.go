package server

import (
	"os"
	"path/filepath"
	"testing"
)

// SEC-2: losing jwt.key must invalidate old tokens (new key is generated)
// while re-login keeps working, because the signing key is derived from the
// unchanged stored password hash plus the file key. The hash lives in the DB
// and is untouched by key loss; this test simulates it as a fixed string.
func TestJWTKeyLossInvalidatesOldTokenButReloginWorks(t *testing.T) {
	keyDir := t.TempDir()
	dataDir := t.TempDir()
	const hash = "stored-bcrypt-hash-unchanged-by-key-loss"

	key1, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		t.Fatalf("loadOrCreateJWTKey #1: %v", err)
	}
	if len(key1) < 32 {
		t.Fatalf("generated key too short: %d bytes", len(key1))
	}
	s1 := &Server{jwtKey: key1}
	tok, err := signJWT(s1.signingKey(hash))
	if err != nil {
		t.Fatalf("signJWT: %v", err)
	}
	if !verifyJWT(tok, s1.signingKey(hash)) {
		t.Fatal("fresh token must verify under the original key")
	}

	// Fingerprint: stable for a given key, distinct across keys, never the key.
	fp1a, fp1b := jwtKeyFingerprint(key1), jwtKeyFingerprint(key1)
	if fp1a != fp1b || len(fp1a) != 8 {
		t.Fatalf("fingerprint unstable or wrong length: %q vs %q", fp1a, fp1b)
	}
	if string(key1) == fp1a {
		t.Fatal("fingerprint must not equal the key")
	}

	// Lose the key file; next load generates a fresh one.
	if err := os.Remove(filepath.Join(keyDir, jwtKeyFilename)); err != nil {
		t.Fatalf("remove jwt.key: %v", err)
	}
	key2, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		t.Fatalf("loadOrCreateJWTKey #2: %v", err)
	}
	if string(key2) == string(key1) {
		t.Fatal("a new key must be generated after loss")
	}
	if jwtKeyFingerprint(key2) == fp1a {
		t.Fatal("fingerprint must change with a new key")
	}

	s2 := &Server{jwtKey: key2}
	if verifyJWT(tok, s2.signingKey(hash)) {
		t.Fatal("old token must not verify after key loss")
	}
	// Re-login path: signing a fresh token under the new key verifies.
	tok2, err := signJWT(s2.signingKey(hash))
	if err != nil {
		t.Fatalf("signJWT after loss: %v", err)
	}
	if !verifyJWT(tok2, s2.signingKey(hash)) {
		t.Fatal("fresh token after re-login must verify under the new key")
	}
}
