package geoip

import "testing"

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

func TestLookupConfiguredPathPlaceholder(t *testing.T) {
	t.Setenv("FORGE_GEOIP_CITY_PATH", "/tmp/missing-mmdb.mmdb")
	r, err := Lookup("2001:db8::1")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if r.IP != "2001:db8::1" || r.DatabaseType != "configured" {
		t.Fatalf("Lookup configured = %+v, want ip echoed + configured", r)
	}
}
