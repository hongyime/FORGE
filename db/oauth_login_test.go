package db

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestOAuthLoginStateLifecycle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()

	nonce := fmt.Sprintf("nonce-%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM oauth_login_states WHERE session_nonce=$1`, nonce) })
	state := "state-" + nonce
	pending := OAuthLoginState{
		Provider: "codex", ProfileID: 7, SessionNonce: nonce,
		CodeVerifier: "verifier", RedirectURI: "http://127.0.0.1:1455/auth/callback", ClientID: "dynamic_agent_client",
	}
	if err := d.CreateOAuthLoginState(state, pending, 10*time.Minute, 5); err != nil {
		t.Fatalf("create: %v", err)
	}

	if _, err := d.ConsumeOAuthLoginState(state, "codex", "other-nonce"); !errors.Is(err, ErrOAuthLoginState) {
		t.Fatalf("wrong session: %v", err)
	}
	if _, err := d.ConsumeOAuthLoginState(state, "claude", nonce); !errors.Is(err, ErrOAuthLoginState) {
		t.Fatalf("wrong provider: %v", err)
	}

	got, err := d.ConsumeOAuthLoginState(state, "codex", nonce)
	if err != nil || got.ProfileID != 7 || got.CodeVerifier != "verifier" {
		t.Fatalf("consume = %+v, %v", got, err)
	}
	if _, err := d.ConsumeOAuthLoginState(state, "codex", nonce); !errors.Is(err, ErrOAuthLoginState) {
		t.Fatalf("second consume: %v", err)
	}

	expired := "expired-" + nonce
	if err := d.CreateOAuthLoginState(expired, pending, -time.Minute, 5); err != nil {
		t.Fatalf("create expired: %v", err)
	}
	if _, err := d.ConsumeOAuthLoginState(expired, "codex", nonce); !errors.Is(err, ErrOAuthLoginState) {
		t.Fatalf("expired state: %v", err)
	}
}

func TestOAuthLoginStatePeekAndCancel(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()

	nonce := fmt.Sprintf("peek-%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM oauth_login_states WHERE session_nonce=$1`, nonce) })
	state := "peek-state-" + nonce
	if err := d.CreateOAuthLoginState(state, OAuthLoginState{Provider: "kiro-cli", SessionNonce: nonce, DeviceCode: "device-secret"}, time.Hour, 5); err != nil {
		t.Fatalf("create: %v", err)
	}
	for i := 0; i < 2; i++ {
		got, err := d.PeekOAuthLoginState(state, "kiro-cli", nonce)
		if err != nil || got.DeviceCode != "device-secret" {
			t.Fatalf("peek %d = %+v, %v", i, got, err)
		}
	}
	if _, err := d.PeekOAuthLoginState(state, "codex", nonce); !errors.Is(err, ErrOAuthLoginState) {
		t.Fatalf("wrong provider peek: %v", err)
	}
	if err := d.CancelOAuthLoginState(state, "kiro-cli", nonce); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if _, err := d.PeekOAuthLoginState(state, "kiro-cli", nonce); !errors.Is(err, ErrOAuthLoginState) {
		t.Fatalf("peek after cancel: %v", err)
	}
	if err := d.CancelOAuthLoginState(state, "kiro-cli", nonce); err != nil {
		t.Fatalf("cancel of a missing row must not fail: %v", err)
	}
}

func TestOAuthLoginStateCapsPerSession(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()

	nonce := fmt.Sprintf("cap-%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM oauth_login_states WHERE session_nonce=$1`, nonce) })
	for i := 0; i < 4; i++ {
		st := fmt.Sprintf("cap-state-%d-%s", i, nonce)
		if err := d.CreateOAuthLoginState(st, OAuthLoginState{Provider: "codex", SessionNonce: nonce, CodeVerifier: "v"}, time.Hour, 2); err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
	}
	var kept int
	if err := d.QueryRow(`SELECT count(*) FROM oauth_login_states WHERE session_nonce=$1`, nonce).Scan(&kept); err != nil {
		t.Fatal(err)
	}
	if kept != 2 {
		t.Fatalf("kept %d states, want 2", kept)
	}
}
