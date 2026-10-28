package server

import (
	"net"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
)

// canonDomain folds a hostname to its dedupe key: lowercase, trimmed, no
// trailing dot, and IDNA ASCII so an internationalized name and its punycode
// form collapse to one node. The full label list is preserved (www is never
// stripped: www.example.com and example.com are different hosts).
func canonDomain(raw string) string {
	d := strings.TrimSpace(strings.ToLower(raw))
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(d); err == nil {
		d = strings.TrimSuffix(strings.ToLower(host), ".")
	}
	if d == "" {
		return ""
	}
	if ascii, err := idna.Lookup.ToASCII(d); err == nil && ascii != "" {
		return strings.ToLower(ascii)
	}
	return d
}

// canonIP renders an address in net.IP.String() form so IPv6 variants such as
// 2001:0db8::1 and 2001:db8::1 dedupe. Non-addresses return "".
func canonIP(raw string) string {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return ""
	}
	return ip.String()
}

// canonHash lowercases a hex digest and drops common prefixes.
func canonHash(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimPrefix(h, "sha256:")
	h = strings.TrimPrefix(h, "sha1:")
	h = strings.TrimPrefix(h, "md5:")
	return h
}

// canonURL lowercases the scheme and host and keeps the rest verbatim, so a URL
// link still points at the exact request that was observed.
func canonURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	u.Scheme = strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if port := u.Port(); port != "" {
		u.Host = net.JoinHostPort(host, port)
	} else {
		u.Host = host
	}
	return u.String()
}

// canonEmail lowercases the domain half only: the local part is technically
// case-sensitive and is what an operator copies into a credential list.
func canonEmail(raw string) string {
	e := strings.TrimSpace(raw)
	at := strings.LastIndex(e, "@")
	if at <= 0 || at == len(e)-1 {
		return e
	}
	return e[:at] + "@" + canonDomain(e[at+1:])
}

// canonValue dispatches to the canonicalizer for an entity type and falls back
// to the trimmed raw value for types without a special form.
func canonValue(typ, raw string) string {
	switch typ {
	case "domain", "org_domain", "registrar_domain":
		return canonDomain(raw)
	case "ip":
		return canonIP(raw)
	case "hash":
		return canonHash(raw)
	case "url":
		return canonURL(raw)
	case "email":
		return canonEmail(raw)
	default:
		return strings.TrimSpace(raw)
	}
}
