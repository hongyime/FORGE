package db

import (
	"errors"
	"testing"
)

func TestValidateTestDSN(t *testing.T) {
	tests := []struct {
		name    string
		dsn     string
		wantErr bool
	}{
		{"valid forge_test", "postgres://user:pass@127.0.0.1:5432/forge_test?sslmode=disable", false},
		{"valid test_db", "postgres://user:pass@localhost:5432/test_db", false},
		{"valid test standalone", "postgres://user:pass@localhost:5432/test", false},
		{"valid uppercase TEST", "postgres://user:pass@localhost:5432/FORGE_TEST", false},
		{"reject live forge", "postgres://user:pass@127.0.0.1:5432/forge?sslmode=disable", true},
		{"reject postgres maintenance db", "postgres://user:pass@127.0.0.1:5432/postgres", true},
		{"reject production db", "postgres://user:pass@127.0.0.1:5432/production", true},
		{"reject empty db name", "postgres://user:pass@127.0.0.1:5432/", true},
		{"reject invalid URL", ":::not a url:::", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateTestDSN(tt.dsn)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateTestDSN(%q) err=%v, wantErr=%v", tt.dsn, err, tt.wantErr)
			}
		})
	}
}

func TestResolveTestDSN(t *testing.T) {
	t.Run("skips when no env var is set", func(t *testing.T) {
		t.Setenv("FORGE_TEST_PG_DSN", "")
		t.Setenv("FORGE_PG_DSN", "")
		_, err := ResolveTestDSN()
		if !errors.Is(err, ErrNoTestDB) {
			t.Fatalf("ResolveTestDSN() err=%v, want ErrNoTestDB", err)
		}
	})

	t.Run("prefers FORGE_TEST_PG_DSN", func(t *testing.T) {
		t.Setenv("FORGE_TEST_PG_DSN", "postgres://user:pass@127.0.0.1:5432/explicit_test?sslmode=disable")
		t.Setenv("FORGE_PG_DSN", "postgres://user:pass@127.0.0.1:5432/fallback_test?sslmode=disable")
		dsn, err := ResolveTestDSN()
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if dsn != "postgres://user:pass@127.0.0.1:5432/explicit_test?sslmode=disable" {
			t.Fatalf("got %q, want explicit_test", dsn)
		}
	})

	t.Run("rejects non-test FORGE_PG_DSN", func(t *testing.T) {
		t.Setenv("FORGE_TEST_PG_DSN", "")
		t.Setenv("FORGE_PG_DSN", "postgres://user:pass@127.0.0.1:5432/forge?sslmode=disable")
		_, err := ResolveTestDSN()
		if err == nil {
			t.Fatal("ResolveTestDSN() should have rejected live forge DB")
		}
	})
}
