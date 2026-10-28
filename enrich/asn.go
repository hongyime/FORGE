package enrich

import (
	"context"
	"net"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// Team Cymru publishes origin-ASN data over plain DNS TXT, so an IP can be
// attributed without any API key or paid service:
//
//	<reversed-ip>.origin.asn.cymru.com  -> "7472 | 137.132.21.0/24 | SG | apnic | 1989-11-28"
//	AS<n>.asn.cymru.com                 -> "7472 | SG | apnic | 1989-11-28 | NATIONAL UNIVERSITY OF SINGAPORE"
var (
	cymruOriginZone = envOr("FORGE_IOC_CYMRU_ORIGIN_ZONE", "origin.asn.cymru.com")
	cymruASNZone    = envOr("FORGE_IOC_CYMRU_ASN_ZONE", "asn.cymru.com")
	cymruTimeout    = 4 * time.Second

	lookupTXT = func(ctx context.Context, name string) ([]string, error) {
		return net.DefaultResolver.LookupTXT(ctx, name)
	}
)

type asnInfo struct {
	ASN       string
	Prefix    string
	Country   string
	Registry  string
	Allocated string
	Org       string
}

// cymruReverseName builds the <reversed-ip>.origin.asn.cymru.com query name.
func cymruReverseName(ip string) (string, bool) {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return "", false
	}
	if v4 := parsed.To4(); v4 != nil {
		reversed := strings.Join([]string{
			itoa(int64(v4[3])), itoa(int64(v4[2])), itoa(int64(v4[1])), itoa(int64(v4[0])),
		}, ".")
		return reversed + "." + cymruOriginZone, true
	}
	b16 := parsed.To16()
	if b16 == nil {
		return "", false
	}
	const hexDigits = "0123456789abcdef"
	var b strings.Builder
	for i := len(b16) - 1; i >= 0; i-- {
		b.WriteByte(hexDigits[b16[i]&0x0f])
		b.WriteByte('.')
		b.WriteByte(hexDigits[b16[i]>>4])
		b.WriteByte('.')
	}
	return b.String() + cymruOriginZone, true
}

// parseCymruOrigin parses the origin TXT payload; the first well-formed answer wins.
func parseCymruOrigin(txts []string) (asnInfo, bool) {
	for _, raw := range txts {
		fields := splitCymru(raw)
		if len(fields) < 3 || fields[0] == "" || fields[0] == "NA" {
			continue
		}
		return asnInfo{
			ASN:       strings.TrimPrefix(fields[0], "AS"),
			Prefix:    fields[1],
			Country:   fields[2],
			Registry:  fieldAt(fields, 3),
			Allocated: fieldAt(fields, 4),
		}, true
	}
	return asnInfo{}, false
}

// parseCymruASNOrg parses asn.cymru.com, whose last field is the AS holder name.
func parseCymruASNOrg(txts []string) string {
	for _, raw := range txts {
		fields := splitCymru(raw)
		if len(fields) < 5 {
			continue
		}
		if org := strings.TrimSpace(fields[len(fields)-1]); org != "" && org != "NA" {
			return org
		}
	}
	return ""
}

func splitCymru(raw string) []string {
	parts := strings.Split(raw, "|")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		out = append(out, strings.TrimSpace(p))
	}
	return out
}

func fieldAt(fields []string, i int) string {
	if i < len(fields) {
		return fields[i]
	}
	return ""
}

// lookupCymruOrigin resolves the origin ASN for an IP. A missing answer is not an
// error worth surfacing: TEST-NET and RFC1918 ranges legitimately have none.
func lookupCymruOrigin(ip string) (asnInfo, bool) {
	name, ok := cymruReverseName(ip)
	if !ok {
		return asnInfo{}, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), cymruTimeout)
	defer cancel()
	txts, err := lookupTXT(ctx, name)
	if err != nil {
		return asnInfo{}, false
	}
	return parseCymruOrigin(txts)
}

func lookupCymruOrg(asn string) string {
	if asn == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), cymruTimeout)
	defer cancel()
	txts, err := lookupTXT(ctx, "AS"+strings.TrimPrefix(asn, "AS")+"."+cymruASNZone)
	if err != nil {
		return ""
	}
	return parseCymruASNOrg(txts)
}

// registrarCandidates returns the domain forms an RDAP registrar lookup may need,
// most specific first: the host itself, each parent down to two labels, and the
// registrable domain when the public suffix is multi-label (example.co.uk).
func registrarCandidates(host string) []string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return nil
	}
	out := []string{h}
	labels := strings.Split(h, ".")
	for i := 1; i < len(labels)-1; i++ {
		out = append(out, strings.Join(labels[i:], "."))
	}
	if etld, err := publicSuffixETLD1(h); err == nil && etld != "" {
		out = append(out, etld)
	}
	// A delegated subdomain's registrable domain is often not derivable from the
	// name itself (vafs.u.nus.edu -> nus.edu.sg). The zone's SOA nameserver is:
	// ns1.nus.edu.sg -> nus.edu.sg.
	if _, mname, ok := zoneSOALookup(h); ok && mname != "" {
		out = append(out, mname)
		if etld, err := publicSuffixETLD1(mname); err == nil && etld != "" {
			out = append(out, etld)
		}
	}
	seen := map[string]bool{}
	uniq := out[:0]
	for _, c := range out {
		if ifs := strings.Count(c, "."); ifs < 1 || seen[c] {
			continue
		}
		seen[c] = true
		uniq = append(uniq, c)
	}
	return uniq
}

func publicSuffixETLD1(host string) (string, error) {
	return publicsuffix.EffectiveTLDPlusOne(host)
}
