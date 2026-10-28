package enrich

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCymruReverseName(t *testing.T) {
	got, ok := cymruReverseName("137.132.21.12")
	if !ok {
		t.Fatal("ipv4 should produce a query name")
	}
	if got != "12.21.132.137.origin.asn.cymru.com" {
		t.Fatalf("ipv4 query name = %q", got)
	}
	got6, ok := cymruReverseName("2001:db8::1")
	if !ok || !strings.HasSuffix(got6, ".origin.asn.cymru.com") || !strings.HasPrefix(got6, "1.0.0.0") {
		t.Fatalf("ipv6 query name = %q ok=%v", got6, ok)
	}
	if _, ok := cymruReverseName("not-an-ip"); ok {
		t.Fatal("non-address must not produce a query name")
	}
}

func TestParseCymruOrigin(t *testing.T) {
	info, ok := parseCymruOrigin([]string{"7472 | 137.132.21.0/24 | SG | apnic | 1989-11-28"})
	if !ok {
		t.Fatal("expected a parsed answer")
	}
	if info.ASN != "7472" || info.Prefix != "137.132.21.0/24" || info.Country != "SG" || info.Registry != "apnic" {
		t.Fatalf("parsed = %#v", info)
	}
	if _, ok := parseCymruOrigin([]string{"NA | NA | NA"}); ok {
		t.Fatal("NA must not parse as a real ASN")
	}
	if _, ok := parseCymruOrigin(nil); ok {
		t.Fatal("empty answer must not parse")
	}
}

func TestParseCymruASNOrg(t *testing.T) {
	if got := parseCymruASNOrg([]string{"7472 | SG | apnic | 1989-11-28 | NATIONAL UNIVERSITY OF SINGAPORE"}); got != "NATIONAL UNIVERSITY OF SINGAPORE" {
		t.Fatalf("org = %q", got)
	}
	if got := parseCymruASNOrg([]string{"7472 | SG | apnic"}); got != "" {
		t.Fatalf("short answer must not invent an org, got %q", got)
	}
}

func TestRegistrarCandidates(t *testing.T) {
	stubZoneSOA(t, "", "", false)
	got := registrarCandidates("vafs.u.nus.edu")
	want := []string{"vafs.u.nus.edu", "u.nus.edu", "nus.edu"}
	for _, w := range want {
		found := false
		for _, c := range got {
			if c == w {
				found = true
			}
		}
		if !found {
			t.Errorf("candidates %v missing %q", got, w)
		}
	}
	multi := registrarCandidates("a.b.example.com.au")
	found := false
	for _, c := range multi {
		if c == "example.com.au" {
			found = true
		}
	}
	if !found {
		t.Errorf("multi-label suffix candidates %v missing example.com.au", multi)
	}
	if len(registrarCandidates("")) != 0 {
		t.Fatal("empty host must have no candidates")
	}
}

func TestLookupCymruOriginStubbed(t *testing.T) {
	old := lookupTXT
	lookupTXT = func(_ context.Context, name string) ([]string, error) {
		want := "12.21.132.137.origin.asn.cymru.com"
		if name != want {
			t.Fatalf("query name = %q, want %q", name, want)
		}
		return []string{"7472 | 137.132.21.0/24 | SG | apnic | 1989-11-28"}, nil
	}
	t.Cleanup(func() { lookupTXT = old })

	info, ok := lookupCymruOrigin("137.132.21.12")
	if !ok || info.ASN != "7472" {
		t.Fatalf("lookup = %#v ok=%v", info, ok)
	}
}

// TestDoASNFallsBackToCymru proves the live path for non-ARIN space: when RDAP has
// no asn field (APNIC answers omit it), Cymru supplies the ASN and the holder org.
func TestDoASNFallsBackToCymru(t *testing.T) {
	e, d, taskID := rdapTestEngine(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = w.Write([]byte(`{"name":"NUSNET","country":"SG","handle":"137.132.0.0 - 137.132.255.255"}`))
	}))
	defer srv.Close()
	oldBase, oldTXT := rdapIPBase, lookupTXT
	rdapIPBase = srv.URL
	lookupTXT = func(_ context.Context, name string) ([]string, error) {
		if strings.HasPrefix(name, "AS7472.") {
			return []string{"7472 | SG | apnic | 1989-11-28 | NATIONAL UNIVERSITY OF SINGAPORE"}, nil
		}
		return []string{"7472 | 137.132.21.0/24 | SG | apnic | 1989-11-28"}, nil
	}
	t.Cleanup(func() { rdapIPBase, lookupTXT = oldBase, oldTXT })

	e.doASN(taskID, "137.132.21.12")

	asns, err := d.ListIOCEntities(taskID, "asn", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(asns) != 1 || asns[0].Value != "AS7472" {
		t.Fatalf("asn entities = %#v", asns)
	}
	if asns[0].Source != "cymru" || asns[0].SourceRef != "137.132.21.12" {
		t.Fatalf("asn provenance = %#v", asns[0])
	}
	if asns[0].Attrs["prefix"] != "137.132.21.0/24" || asns[0].Attrs["country"] != "SG" {
		t.Fatalf("asn attrs = %#v", asns[0].Attrs)
	}
	orgs, err := d.ListIOCEntities(taskID, "org", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(orgs) == 0 {
		t.Fatal("expected at least the RDAP org entity")
	}
	var haveRDAP, haveCymru bool
	for _, o := range orgs {
		if o.Value == "NUSNET" && o.Source == "rdap" {
			haveRDAP = true
		}
		if o.Value == "NATIONAL UNIVERSITY OF SINGAPORE" && o.Source == "cymru" {
			haveCymru = true
		}
	}
	if !haveRDAP || !haveCymru {
		t.Fatalf("org entities = %#v", orgs)
	}
}
