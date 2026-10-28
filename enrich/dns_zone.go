package enrich

import (
	"strings"
	"time"

	"github.com/miekg/dns"
)

// zoneSOAServers are public resolvers used for the SOA walk. The system resolver
// cannot be asked for a specific record type through net.Resolver, and miekg/dns
// is already a dependency (dnsx).
var zoneSOAServers = []string{"1.1.1.1:53", "8.8.8.8:53"}

var zoneSOATimeout = 2 * time.Second

// zoneSOALookup is injectable for tests.
var zoneSOALookup = lookupZoneSOA

// lookupZoneSOA walks the label chain until a name answers with an SOA, then
// returns the zone apex and the SOA MNAME (the primary nameserver). The MNAME is
// what lets a delegated subdomain such as vafs.u.nus.edu resolve to its
// registrable domain: the zone apex is u.nus.edu, whose nameserver ns1.nus.edu.sg
// points at nus.edu.sg.
func lookupZoneSOA(host string) (apex, mname string, ok bool) {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	for depth := 0; depth < 6; depth++ {
		if m, found := querySOA(name); found {
			return name, m, true
		}
		dot := strings.IndexByte(name, '.')
		if dot < 0 {
			return "", "", false
		}
		name = name[dot+1:]
		if !strings.Contains(name, ".") {
			// Stop before a bare TLD: registries do not serve .edu/.sg as domains.
			return "", "", false
		}
	}
	return "", "", false
}

func querySOA(name string) (string, bool) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), dns.TypeSOA)
	msg.RecursionDesired = true
	for _, server := range zoneSOAServers {
		client := &dns.Client{Timeout: zoneSOATimeout}
		resp, _, err := client.Exchange(msg, server)
		if err != nil || resp == nil {
			continue
		}
		if resp.Rcode == dns.RcodeNameError {
			return "", false
		}
		for _, rr := range resp.Answer {
			if soa, isSOA := rr.(*dns.SOA); isSOA {
				return strings.TrimSuffix(soa.Ns, "."), true
			}
		}
	}
	return "", false
}
