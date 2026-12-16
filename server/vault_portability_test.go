package server

import (
	"os"
	"path/filepath"
	"testing"
)

// Moving FORGE means moving the database together with the vault key that
// encrypts its stored credentials; a lost key must fail loudly, never decrypt.
func TestVaultPortabilityAcrossMovedKey(t *testing.T) {
	oldDir := t.TempDir()
	newDir := t.TempDir()
	sealed, err := newVault(oldDir).seal("secret-value")
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	key, err := os.ReadFile(filepath.Join(oldDir, vaultKeyFile))
	if err != nil {
		t.Fatalf("read vault key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(newDir, vaultKeyFile), key, 0o600); err != nil {
		t.Fatalf("write vault key: %v", err)
	}
	plain, err := newVault(newDir).open(sealed)
	if err != nil {
		t.Fatalf("open after moving the key: %v", err)
	}
	if plain != "secret-value" {
		t.Fatalf("open after moving the key = %q, want secret-value", plain)
	}
	if _, err := newVault(t.TempDir()).open(sealed); err == nil {
		t.Fatal("open with a different key succeeded; a lost key must fail loudly")
	}
}
