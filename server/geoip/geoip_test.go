package geoip

import (
	"os"
	"testing"
)

func TestLookupInvalidIP(t *testing.T) {
	if _, err := Lookup("not-an-ip"); err == nil {
		t.Fatal("Lookup(invalid) must return an error")
	}
}

func TestLookupUnconfiguredDatabase(t *testing.T) {
	t.Setenv("FORGE_GEOIP_CITY_PATH", "")
	r, err := Lookup("1.2.3.4")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if r.IP != "1.2.3.4" || r.DatabaseType != "unavailable" {
		t.Fatalf("Lookup unconfigured = %+v, want ip echoed + unavailable", r)
	}
}

func TestLookupConfiguredMissingFileErrors(t *testing.T) {
	t.Setenv("FORGE_GEOIP_CITY_PATH", "/tmp/missing-mmdb.mmdb")
	if _, err := Lookup("2001:db8::1"); err == nil {
		t.Fatal("Lookup with configured-but-missing database must error, not pretend configured")
	}
}

// TestLookupRealDatabase runs only when FORGE_GEOIP_CITY_PATH points at a
// real GeoLite2-City.mmdb in the test environment.
func TestLookupRealDatabase(t *testing.T) {
	if path := os.Getenv("FORGE_GEOIP_CITY_PATH"); path == "" {
		t.Skip("FORGE_GEOIP_CITY_PATH not set; skipping real-database lookup")
	}
	r, err := Lookup("8.8.8.8")
	if err != nil {
		t.Fatalf("Lookup(8.8.8.8): %v", err)
	}
	if r.CountryCode != "US" {
		t.Fatalf("Lookup(8.8.8.8) country = %q (%+v), want US", r.CountryCode, r)
	}
	if r.DatabaseType != "GeoLite2-City" {
		t.Fatalf("database_type = %q, want GeoLite2-City", r.DatabaseType)
	}
	if os.Getenv("FORGE_GEOIP_ASN_PATH") != "" {
		if r.ASN != 15169 {
			t.Fatalf("Lookup(8.8.8.8) ASN = %d (%+v), want 15169 (Google)", r.ASN, r)
		}
	}
}
