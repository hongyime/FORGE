package provider

import (
	"strings"
	"testing"
)

func TestMintAccountID(t *testing.T) {
	if got, want := MintAccountID(7, "Claude"), MintAccountID(7, " claude "); got != want {
		t.Fatalf("source normalization: %q != %q", got, want)
	}
	if MintAccountID(7, "claude") == MintAccountID(8, "claude") {
		t.Fatal("different profiles share an account id")
	}
	id := MintAccountID(7, "claude")
	if !strings.HasPrefix(id, "acct_") {
		t.Fatalf("account id %q is not opaque-prefixed", id)
	}
	for _, leak := range []string{"/", "\\", "@", "token", "home"} {
		if strings.Contains(id, leak) {
			t.Fatalf("account id %q leaks %q", id, leak)
		}
	}
	if id != MintAccountID(7, "claude") {
		t.Fatal("account id is not deterministic")
	}
}

func TestInstanceKeyCanonical(t *testing.T) {
	k, err := NewInstanceKey(7, "Claude", "Worker")
	if err != nil {
		t.Fatalf("NewInstanceKey: %v", err)
	}
	want := "7/claude/" + MintAccountID(7, "claude") + "/worker"
	if k.String() != want {
		t.Fatalf("String() = %q, want %q", k.String(), want)
	}
}

func TestInstanceKeyValidate(t *testing.T) {
	if _, err := NewInstanceKey(0, "claude", ""); err == nil {
		t.Fatal("accepted a key without a profile id")
	}
	if _, err := NewInstanceKey(7, "  ", ""); err == nil {
		t.Fatal("accepted a key without a credential source")
	}
	handMade := InstanceKey{ProfileID: 7, CredentialSourceRef: "claude", AccountID: "acct_fake"}
	if err := handMade.Validate(); err == nil {
		t.Fatal("accepted a hand-made account id")
	}
	if _, err := NewInstanceKey(7, "claude", ""); err != nil {
		t.Fatalf("provider-wide key (empty role) rejected: %v", err)
	}
}
