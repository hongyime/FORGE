package server

import (
	"os"
	"strings"
)

// cdnDomainSuffixes lists hosting/CDN zones whose nodes are infrastructure, not
// target-owned assets: expanding them floods the graph with shared edge hosts.
var cdnDomainSuffixes = []string{
	"cloudflare.com", "cloudflare.net", "cloudflare-dns.com",
	"akamai.net", "akamaiedge.net", "akamaitechnologies.com", "edgesuite.net",
	"fastly.net", "fastlylb.net",
	"amazonaws.com", "cloudfront.net", "awsglobalaccelerator.com",
	"googleusercontent.com", "googleapis.com", "gstatic.com",
	"github.io", "netlify.app", "netlify.com", "vercel.app", "vercel.com",
	"herokuapp.com", "herokudns.com", "azurewebsites.net", "azureedge.net",
	"msedge.net", "trafficmanager.net",
	"incapsula.com", "imperva.com", "sucuri.net", "stackpathdns.com", "stackpath.com",
	"alicdn.com", "aliyuncs.com", "qiniu.com", "qiniucdn.com", "qbox.me",
}

// cdnOrgKeywords matches the owning organization when RDAP/WHOIS tells us who
// runs the address even though the hostname itself looks target-owned.
var cdnOrgKeywords = []string{
	"cloudflare", "akamai", "fastly", "amazon", "aws", "cloudfront",
	"google", "microsoft", "azure", "netlify", "vercel", "heroku",
	"incapsula", "imperva", "sucuri", "stackpath", "alibaba", "aliyun", "qiniu",
}

// cdnASNs are the network operators behind those zones. Matching on ASN catches
// custom hostnames (Cloudflare for SaaS) where the CNAME is not visible.
var cdnASNs = map[string]struct{}{
	"as13335": {}, "as20940": {}, "as16625": {}, "as54113": {},
	"as16509": {}, "as14618": {}, "as15169": {}, "as396982": {},
	"as8075": {}, "as19551": {}, "as30148": {}, "as45102": {},
	"as37963": {}, "as55990": {}, "as132203": {},
}

// iocCDNAllowEntries is the operator override: hosts that must stay graphable
// even though the deny-list would drop them (for example a target that really
// does live on Cloudflare).
func iocCDNAllowEntries() []string {
	raw := strings.TrimSpace(os.Getenv("FORGE_IOC_CDN_ALLOW"))
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// isCDNOrSharedHost reports whether the entity is shared infrastructure and
// therefore should not be expanded as a target-owned pivot.
func isCDNOrSharedHost(domain, org, asn string) bool {
	d := canonDomain(domain)
	o := strings.ToLower(strings.TrimSpace(org))
	a := strings.ToLower(strings.TrimSpace(asn))
	if d == "" && o == "" && a == "" {
		return false
	}
	if d != "" && allowListedIOCDomain(d) {
		return false
	}
	for _, suffix := range cdnDomainSuffixes {
		if d == suffix || strings.HasSuffix(d, "."+suffix) {
			return true
		}
	}
	if _, ok := cdnASNs[a]; ok {
		return true
	}
	for _, kw := range cdnOrgKeywords {
		if o != "" && strings.Contains(o, kw) {
			return true
		}
	}
	return false
}

func allowListedIOCDomain(domain string) bool {
	for _, allowed := range iocCDNAllowEntries() {
		if domain == allowed || strings.HasSuffix(domain, "."+allowed) {
			return true
		}
	}
	return false
}
