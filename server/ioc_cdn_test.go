package server

import (
	"testing"

	"forge/db"
)

func TestIsCDNOrSharedHostByDomain(t *testing.T) {
	cases := []string{
		"x.cloudfront.net",
		"assets.akamai.net",
		"example.github.io",
		"app.herokuapp.com",
		"site.vercel.app",
		"cdn.qiniucdn.com",
		"a.b.alicdn.com",
		"edge.fastly.net",
		"foo.cloudflare.com",
	}
	for _, host := range cases {
		if !isCDNOrSharedHost(host, "", "") {
			t.Errorf("%s should be excluded as CDN/shared hosting", host)
		}
	}
}

func TestIsCDNOrSharedHostByOrgAndASN(t *testing.T) {
	if !isCDNOrSharedHost("cdn.example.com", "Cloudflare, Inc.", "") {
		t.Fatal("org keyword should exclude")
	}
	if !isCDNOrSharedHost("cdn.example.com", "", "AS13335") {
		t.Fatal("ASN should exclude")
	}
	if !isCDNOrSharedHost("cdn.example.com", "", "as16509") {
		t.Fatal("ASN match must be case-insensitive")
	}
}

func TestIsCDNOrSharedHostKeepsTargets(t *testing.T) {
	cases := []struct{ domain, org, asn string }{
		{"api.example.com", "", ""},
		{"www.acme.io", "Acme Corp", "AS64500"},
		{"example.com", "", ""},
	}
	for _, c := range cases {
		if isCDNOrSharedHost(c.domain, c.org, c.asn) {
			t.Errorf("%s/%s/%s must not be excluded", c.domain, c.org, c.asn)
		}
	}
	if isCDNOrSharedHost("", "", "") {
		t.Fatal("empty input must not be excluded")
	}
}

func TestIsCDNOrSharedHostAllowOverride(t *testing.T) {
	t.Setenv("FORGE_IOC_CDN_ALLOW", "mysite.cloudflare.com, example.github.io")
	if isCDNOrSharedHost("www.mysite.cloudflare.com", "", "") {
		t.Fatal("allow-listed host must stay graphable")
	}
	if isCDNOrSharedHost("example.github.io", "", "") {
		t.Fatal("allow-listed exact host must stay graphable")
	}
	if !isCDNOrSharedHost("other.cloudflare.com", "", "") {
		t.Fatal("non allow-listed host must still be excluded")
	}
}

func TestCDNExclusionRecordsRejectedPivot(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	taskID := int64(912345678)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM ioc_rejected_pivots WHERE task_id = $1`, taskID)
	})
	if !isCDNOrSharedHost("assets.cloudfront.net", "", "") {
		t.Fatal("expected exclusion")
	}
	if err := d.RecordRejectedPivot(taskID, "domain", "assets.cloudfront.net", "cdn_or_shared_host"); err != nil {
		t.Fatal(err)
	}
	rows, err := d.ListRejectedPivots(taskID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range rows {
		if row.EntityValue == "assets.cloudfront.net" && row.Reason == "cdn_or_shared_host" {
			found = true
		}
	}
	if !found {
		t.Fatalf("excluded entity was not recorded as a rejected pivot: %#v", rows)
	}
}
