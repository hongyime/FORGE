package creds

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestVaultPutTakeOneShot(t *testing.T) {
	v := NewVault()
	v.Put("hash-one", "secret-one")

	raw, ok := v.Take("hash-one")
	if !ok || raw != "secret-one" {
		t.Fatalf("first take = %q/%v, want secret-one/true", raw, ok)
	}
	if raw, ok := v.Take("hash-one"); ok || raw != "" {
		t.Fatalf("second take = %q/%v, want empty/false (one-shot consume)", raw, ok)
	}
	if v.Len() != 0 {
		t.Fatalf("vault len after take = %d, want 0", v.Len())
	}
}

func TestVaultExpires(t *testing.T) {
	v := NewVaultWithLimits(time.Minute, 4)
	now := time.Unix(1_700_000_000, 0)
	v.st.now = func() time.Time { return now }

	v.Put("hash-live", "secret-live")
	now = now.Add(59 * time.Second)
	if raw, ok := v.Take("hash-live"); !ok || raw != "secret-live" {
		t.Fatalf("unexpired take = %q/%v, want secret-live/true", raw, ok)
	}

	v.Put("hash-dead", "secret-dead")
	now = now.Add(61 * time.Second)
	if raw, ok := v.Take("hash-dead"); ok || raw != "" {
		t.Fatalf("expired take = %q/%v, want empty/false", raw, ok)
	}
	if v.Len() != 0 {
		t.Fatalf("vault len after expiry = %d, want 0", v.Len())
	}
}

func TestVaultSizeCap(t *testing.T) {
	v := NewVaultWithLimits(time.Minute, 2)
	v.Put("hash-1", "secret-1")
	v.Put("hash-2", "secret-2")
	v.Put("hash-3", "secret-3")

	if v.Len() != 2 {
		t.Fatalf("vault len = %d, want capped at 2", v.Len())
	}
	if raw, ok := v.Take("hash-1"); ok || raw != "" {
		t.Fatalf("oldest entry survived the cap: %q/%v", raw, ok)
	}
	for _, hash := range []string{"hash-2", "hash-3"} {
		if raw, ok := v.Take(hash); !ok || raw == "" {
			t.Fatalf("entry %s missing after cap: %q/%v", hash, raw, ok)
		}
	}
}

func TestVaultHandleResolution(t *testing.T) {
	rawA := "sk-ant-api03-HandleFixtureAAAAAAAAAAAAAAAAAAAA"
	rawB := "sk-ant-api03-HandleFixtureBBBBBBBBBBBBBBBBBBBB"
	fullA, fullB := valueHash(rawA), valueHash(rawB)
	if fullA[:hashChars] == fullB[:hashChars] {
		t.Fatal("fixture collision: the two handles are not distinct")
	}
	v := NewVault()
	v.Put(fullA, rawA)
	v.Put(fullB, rawB)

	if raw, ok := v.Take(fullA[:hashChars]); !ok || raw != rawA {
		t.Fatalf("handle take = %q/%v, want the first fixture value", raw, ok)
	}
	if raw, ok := v.Take(fullB); !ok || raw != rawB {
		t.Fatalf("full-hash take = %q/%v, want the second fixture value", raw, ok)
	}
	if v.Len() != 0 {
		t.Fatalf("vault len = %d, want drained", v.Len())
	}
	if _, ok := v.Take("not-a-stored-handle"); ok {
		t.Fatal("unknown handle must not resolve")
	}
}

func TestVaultNeverSerializesRaw(t *testing.T) {
	const raw = "sk-ant-api03-VaultFixtureSecret000111222333444555666"
	v := NewVault()
	v.Put(valueHash(raw), raw)

	blob, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal vault: %v", err)
	}
	if string(blob) != "{}" {
		t.Fatalf("vault JSON = %s, want an empty object", blob)
	}
	rendered := string(blob) + " " +
		fmt.Sprintf("%v %+v %#v %s", v, v, v, v) + " " +
		fmt.Sprintf("%v", []*Vault{v}) + " " +
		fmt.Sprintf("%v %+v %#v", *v, *v, *v)
	if strings.Contains(rendered, raw) {
		t.Fatalf("raw value leaked through json/fmt: %s", rendered)
	}
	if middle := raw[4 : len(raw)-4]; strings.Contains(rendered, middle) {
		t.Fatalf("raw value body leaked through json/fmt: %s", rendered)
	}
	if !strings.Contains(rendered, "creds.Vault(entries=1)") {
		t.Fatalf("vault fmt rendering = %s, want entry-count only", rendered)
	}
}

func TestVaultNilAndZeroValueSafe(t *testing.T) {
	var nilVault *Vault
	nilVault.Put("hash", "raw")
	if _, ok := nilVault.Take("hash"); ok {
		t.Fatal("nil vault must not resolve a handle")
	}
	if nilVault.Len() != 0 {
		t.Fatal("nil vault must report zero entries")
	}
	nilVault.Reset()
	if out := fmt.Sprintf("%v", nilVault); out != "<nil>" && !strings.Contains(out, "entries=0") {
		t.Fatalf("nil vault format = %q", out)
	}

	var zero Vault
	zero.Put("hash", "raw")
	if raw, ok := zero.Take("hash"); ok || raw != "" {
		t.Fatalf("zero-value vault take = %q/%v, want a fail-closed no-op", raw, ok)
	}
	if zero.Len() != 0 {
		t.Fatal("zero-value vault must report zero entries")
	}
}

func TestCredsDiscoverWithVaultHandsOffFullHash(t *testing.T) {
	home := fixtureHome(t)
	v := NewVault()
	rep, err := DiscoverWithVault(context.Background(), Options{
		EnableCLIFiles: true,
		EnableEnvFiles: true,
		HomeDir:        home,
	}, v)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if v.Len() != rep.Found {
		t.Fatalf("vault len = %d, want one entry per finding (%d)", v.Len(), rep.Found)
	}

	redeemed := map[string]bool{}
	for _, f := range rep.Findings {
		raw, ok := v.Take(f.ValueHash)
		if !ok {
			t.Fatalf("handle %s for %s was not redeemable", f.ValueHash, f.Source)
		}
		if got := valueHash(raw)[:hashChars]; got != f.ValueHash {
			t.Fatalf("redeemed value hash = %s, want %s", got, f.ValueHash)
		}
		if _, ok := v.Take(f.ValueHash); ok {
			t.Fatalf("handle %s was redeemable twice", f.ValueHash)
		}
		redeemed[raw] = true
	}
	for _, want := range []string{fakeClaudeKey, fakeOtherKey, fakeNPMToken} {
		if !redeemed[want] {
			t.Fatalf("expected fixture value (len=%d) was not handed to the vault", len(want))
		}
	}
	if v.Len() != 0 {
		t.Fatalf("vault len after redemption = %d, want drained", v.Len())
	}
}

func TestCredsDiscoverWithoutVaultDiscardsRaw(t *testing.T) {
	home := fixtureHome(t)
	rep, err := Discover(context.Background(), Options{
		EnableCLIFiles: true,
		EnableEnvFiles: true,
		HomeDir:        home,
	})
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	blob, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	for _, raw := range []string{fakeClaudeKey, fakeOtherKey, fakeNPMToken} {
		if strings.Contains(string(blob), raw) {
			t.Fatal("Discover leaked a raw value")
		}
	}
}
