package server

import "testing"

func TestCanonDomain(t *testing.T) {
	cases := map[string]string{
		"WWW.Example.COM.":      "www.example.com",
		"  api.example.com  ":   "api.example.com",
		"example.com":           "example.com",
		"example.com:8443":      "example.com",
		"B\u00DCCHER.example":   "xn--bcher-kva.example",
		"www.example.com":       "www.example.com",
		"":                      "",
		"trailing.dot.example.": "trailing.dot.example",
	}
	for in, want := range cases {
		if got := canonDomain(in); got != want {
			t.Errorf("canonDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCanonDomainKeepsWwwLabel(t *testing.T) {
	if canonDomain("www.example.com") == canonDomain("example.com") {
		t.Fatal("www must stay part of the canonical host")
	}
}

func TestCanonIP(t *testing.T) {
	cases := map[string]string{
		"2001:0db8::1":      "2001:db8::1",
		" 192.0.2.10 ":      "192.0.2.10",
		"::FFFF:192.0.2.10": "192.0.2.10",
		"not-an-ip":         "",
		"":                  "",
	}
	for in, want := range cases {
		if got := canonIP(in); got != want {
			t.Errorf("canonIP(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCanonHash(t *testing.T) {
	upper := "ABCDEF0123456789"
	if got := canonHash(upper); got != "abcdef0123456789" {
		t.Fatalf("canonHash = %q", got)
	}
	if got := canonHash("SHA256:ABCDEF"); got != "abcdef" {
		t.Fatalf("canonHash prefix = %q", got)
	}
}

func TestCanonURL(t *testing.T) {
	cases := map[string]string{
		"HTTPS://Example.COM/Path?Q=1": "https://example.com/Path?Q=1",
		"http://Example.com:8080/A":    "http://example.com:8080/A",
		"https://example.com":          "https://example.com",
	}
	for in, want := range cases {
		if got := canonURL(in); got != want {
			t.Errorf("canonURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCanonEmail(t *testing.T) {
	cases := map[string]string{
		"Bob.Smith@Example.COM": "Bob.Smith@example.com",
		"bob@SUB.Example.COM":   "bob@sub.example.com",
		"not-an-email":          "not-an-email",
		"@example.com":          "@example.com",
	}
	for in, want := range cases {
		if got := canonEmail(in); got != want {
			t.Errorf("canonEmail(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCanonValueDispatch(t *testing.T) {
	if got := canonValue("ip", "2001:0DB8::1"); got != "2001:db8::1" {
		t.Fatalf("canonValue(ip) = %q", got)
	}
	if got := canonValue("tls_cert", "  abc  "); got != "abc" {
		t.Fatalf("canonValue fallback = %q", got)
	}
}
