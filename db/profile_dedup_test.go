package db

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestProfileDedupSaveRefusal(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	model := fmt.Sprintf("dedup-refuse-%d", stamp)
	first, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("dedup-first-%d", stamp), Format: "openai", Model: model,
		BaseURL: "https://Example.COM/V1/", APIKey: "sk-dedup-1234",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, first) })

	_, err = d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("dedup-second-%d", stamp), Format: "openai", Model: " " + model + " ",
		BaseURL: " https://example.com/V1 ", APIKey: "sk-dedup-1234",
	})
	var dup *DuplicateLLMProfileError
	if !errors.As(err, &dup) {
		t.Fatalf("second save error = %v, want DuplicateLLMProfileError", err)
	}
	if dup.ID != first || dup.Name != fmt.Sprintf("dedup-first-%d", stamp) {
		t.Fatalf("duplicate error = %+v, want id=%d name=dedup-first-%d", dup, first, stamp)
	}
	var active int
	if err := d.QueryRow(`SELECT count(*) FROM llm_profiles WHERE model=$1 AND merged_into IS NULL`, model).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if active != 1 {
		t.Fatalf("unmerged rows with the shared model = %d, want 1", active)
	}
}

func TestProfileDedupMergeFoldsIntoLowestID(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	model := fmt.Sprintf("dedup-merge-%d", stamp)
	base := fmt.Sprintf("http://dedup-%d.invalid/v1", stamp)
	hint := fmt.Sprintf("...%04d", stamp%10000)

	var previousDefault int64
	_ = d.QueryRow(`SELECT id FROM llm_profiles WHERE is_default LIMIT 1`).Scan(&previousDefault)

	insert := func(name string) int64 {
		var id int64
		if err := d.QueryRow(`INSERT INTO llm_profiles(name,format,model,base_url,api_key_hint,fingerprint,credential_source,credential_verification_state)
VALUES ($1,'openai',$2,$3,$4,'','api_key','unverified') RETURNING id`, name, model, base, hint).Scan(&id); err != nil {
			t.Fatalf("insert %s: %v", name, err)
		}
		return id
	}
	canonical := insert(fmt.Sprintf("dedup-canonical-%d", stamp))
	duplicate := insert(fmt.Sprintf("dedup-duplicate-%d", stamp))

	t.Cleanup(func() {
		if previousDefault != 0 {
			_ = d.SetActiveProfile(previousDefault)
		}
		d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, canonical)
		d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, duplicate)
	})

	if err := d.SetActiveProfile(duplicate); err != nil {
		t.Fatalf("activate duplicate: %v", err)
	}
	if _, err := d.MergeDuplicateProfiles(); err != nil {
		t.Fatalf("merge: %v", err)
	}

	var gotIsDefault bool
	var gotMergedInto *int64
	if err := d.QueryRow(`SELECT is_default, merged_into FROM llm_profiles WHERE id=$1`, canonical).Scan(&gotIsDefault, &gotMergedInto); err != nil {
		t.Fatalf("read canonical: %v", err)
	}
	if !gotIsDefault || gotMergedInto != nil {
		t.Fatalf("canonical is_default=%v merged_into=%v, want true/nil", gotIsDefault, gotMergedInto)
	}
	var dupMergedInto *int64
	if err := d.QueryRow(`SELECT merged_into FROM llm_profiles WHERE id=$1`, duplicate).Scan(&dupMergedInto); err != nil {
		t.Fatalf("duplicate row was deleted or unreadable: %v", err)
	}
	if dupMergedInto == nil || *dupMergedInto != canonical {
		t.Fatalf("duplicate merged_into = %v, want %d", dupMergedInto, canonical)
	}

	var total int
	if err := d.QueryRow(`SELECT count(*) FROM llm_profiles WHERE model=$1`, model).Scan(&total); err != nil {
		t.Fatal(err)
	}
	if total != 2 {
		t.Fatalf("rows for model = %d, want 2 (merge must not delete)", total)
	}

	listed, err := d.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int64]bool{}
	for _, p := range listed {
		seen[p.ID] = true
	}
	if !seen[canonical] || seen[duplicate] {
		t.Fatalf("ListProfiles canonical=%v duplicate=%v, want true/false", seen[canonical], seen[duplicate])
	}
	resolved, err := d.ProfileByID(duplicate)
	if err != nil || resolved == nil || resolved.ID != canonical {
		t.Fatalf("ProfileByID(%d) = %+v, err=%v, want canonical %d", duplicate, resolved, err, canonical)
	}
	t.Logf("merge: canonical=%d duplicate=%d merged_into=%d default_on_canonical=%v total_rows=%d duplicate_hidden=%v",
		canonical, duplicate, *dupMergedInto, gotIsDefault, total, !seen[duplicate])
}

func TestProfileFingerprintNormalization(t *testing.T) {
	a := ProfileFingerprint(&LLMProfile{Kind: "", Model: " Gpt-X ", BaseURL: "HTTPS://Example.COM/V1/"}, "...abcd")
	b := ProfileFingerprint(&LLMProfile{Kind: "HTTP", Model: "Gpt-X", BaseURL: "https://example.com/V1"}, " ...abcd ")
	if a != b {
		t.Fatalf("normalized fingerprints differ: %s != %s", a, b)
	}
	c := ProfileFingerprint(&LLMProfile{Kind: "http", Model: "gpt-x", BaseURL: "https://example.com/v1"}, "...abcd")
	if a == c {
		t.Fatal("model and path case must be preserved")
	}
}
