// Package banner parses service banners and derives bounded CVE candidate
// lists from the local reference corpus. It never calls an LLM and never
// touches the network; corpus access goes through the Search seam.
package banner

import (
	"regexp"
	"sort"
	"strings"
)

const (
	maxBytes      = 4096
	maxCandidates = 10
)

var (
	opensshBannerRE = regexp.MustCompile(`(?i)\bOpenSSH(?:[ _-]([0-9][0-9A-Za-z.\-]*))?`)
	apacheBannerRE  = regexp.MustCompile(`(?i)\bApache(?:(?:/| httpd )([0-9][0-9A-Za-z.]+)|(?:\s+Traffic\s+Server)?)`)
	nginxBannerRE   = regexp.MustCompile(`(?i)\bnginx(?:/([0-9][0-9A-Za-z.]+))?`)
	mysqlBannerRE   = regexp.MustCompile(`(?i)(?:Server version:\s*([0-9][0-9A-Za-z.\-]*)|MySQL\s+([0-9][0-9A-Za-z.\-]*)|MySQL\b)`)
	corpusCVERe     = regexp.MustCompile(`(?i)CVE-(\d{4})-(\d{4,7})`)
	// Extended banner patterns (Wave 1 expansion: 50+ products)
	postgresqlBannerRE = regexp.MustCompile(`(?i)PostgreSQL[ /]([0-9][0-9A-Za-z.]+)`)
	redisBannerRE      = regexp.MustCompile(`(?i)Redis\s+server\s+v=([0-9][0-9A-Za-z.]+)`)
	mongodbBannerRE    = regexp.MustCompile(`(?i)MongoDB.*version[:\s]+([0-9][0-9A-Za-z.]+)`)
	tomcatBannerRE     = regexp.MustCompile(`(?i)Apache-Coyote/([0-9][0-9A-Za-z.]+)`)
	iisBannerRE        = regexp.MustCompile(`(?i)Microsoft-IIS/([0-9][0-9A-Za-z.]+)`)
	jettyBannerRE      = regexp.MustCompile(`(?i)Jetty(?:\(|/)([0-9][0-9A-Za-z.]+)`)
	lighttpdBannerRE   = regexp.MustCompile(`(?i)lighttpd/([0-9][0-9A-Za-z.]+)`)
	proftpdBannerRE    = regexp.MustCompile(`(?i)ProFTPD\s+(?:Server\s+)?(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	vsftpdBannerRE     = regexp.MustCompile(`(?i)vsftpd\s+(?:server\s+)?(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	bindBannerRE       = regexp.MustCompile(`(?i)BIND\s+([0-9][0-9A-Za-z.]+)`)
	dovecotBannerRE    = regexp.MustCompile(`(?i)dovecot(?:\s*\([^\)]*\))?\s*ready\.?\s*(?:version\s+)?([0-9][0-9A-Za-z.]+)`)
	courierBannerRE    = regexp.MustCompile(`(?i)Courier(?:-IMAP)?\s+(?:server\s+)?(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	eximBannerRE       = regexp.MustCompile(`(?i)Exim\s+([0-9][0-9A-Za-z.]+)`)
	postfixBannerRE    = regexp.MustCompile(`(?i)Postfix(?:\s+\([^\)]*\))?\s*([0-9][0-9A-Za-z.]+)`)
	sendmailBannerRE   = regexp.MustCompile(`(?i)Sendmail\s+(?:/usr/sbin/sendmail\s+)?(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	squidBannerRE      = regexp.MustCompile(`(?i)(?:Squid|squid)\s+(?:proxy\s+)?(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	varnishBannerRE    = regexp.MustCompile(`(?i)Varnish(?:-cache)?\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	haProxyBannerRE    = regexp.MustCompile(`(?i)HA-?Proxy\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	tracBannerRE       = regexp.MustCompile(`(?i)Traefik\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	caddyBannerRE      = regexp.MustCompile(`(?i)Caddy\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	openlitespeedRE    = regexp.MustCompile(`(?i)LiteSpeed(?:/\s*)?([0-9][0-9A-Za-z.]+)`)
	cherokeeBannerRE   = regexp.MustCompile(`(?i)Cherokee\s+([0-9][0-9A-Za-z.]+)`)
	tengineBannerRE    = regexp.MustCompile(`(?i)Tengine(?:/)([0-9][0-9A-Za-z.]+)`)
	openrestyBannerRE  = regexp.MustCompile(`(?i)openresty/([0-9][0-9A-Za-z.]+)`)
	wgetBannerRE       = regexp.MustCompile(`(?i)Wget/([0-9][0-9A-Za-z.]+)`)
	curlBannerRE       = regexp.MustCompile(`(?i)curl/([0-9][0-9A-Za-z.]+)`)
	gitBannerRE        = regexp.MustCompile(`(?i)git/([0-9][0-9A-Za-z.]+)`)
	svnBannerRE        = regexp.MustCompile(`(?i)SVN/([0-9][0-9A-Za-z.]+)`)
	mercurialBannerRE  = regexp.MustCompile(`(?i)Mercurial\s+([0-9][0-9A-Za-z.]+)`)
	jbossBannerRE      = regexp.MustCompile(`(?i)JBoss(?:-AS)?\s+(?:\([^\)]*\)\s+)?(?:Release\s+)?(?:Ver:\s*)?([0-9][0-9A-Za-z.]+)`)
	weblogicBannerRE   = regexp.MustCompile(`(?i)WebLogic\s+Server\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	webSphereBannerRE  = regexp.MustCompile(`(?i)WebSphere\s+(?:Application\s+Server\s+)?(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	wildflyBannerRE    = regexp.MustCompile(`(?i)WildFly\s+(?:Full\s+)?(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	glassfishBannerRE  = regexp.MustCompile(`(?i)GlassFish\s+(?:Server\s+)?(?:Open\s+Source\s+Edition\s+)?(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	websphereLibertyRE = regexp.MustCompile(`(?i)WebSphere\s+Liberty\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	oracleBannerRE     = regexp.MustCompile(`(?i)Oracle\s+(?:HTTP\s+Server\s+)?(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	ibmhttpBannerRE    = regexp.MustCompile(`(?i)IBM_HTTP_Server(?:/)?([0-9][0-9A-Za-z.]+)`)
	litespeedBannerRE  = regexp.MustCompile(`(?i)(?:LiteSpeed|OpenLitespeed)(?:/)?([0-9][0-9A-Za-z.]+)`)
	zeusBannerRE       = regexp.MustCompile(`(?i)Zeus\s+([0-9][0-9A-Za-z.]+)`)
	thttpdBannerRE     = regexp.MustCompile(`(?i)thttpd/([0-9][0-9A-Za-z.]+)`)
	boaBannerRE        = regexp.MustCompile(`(?i)Boa/([0-9][0-9A-Za-z.]+)`)
	microhttpdBannerRE = regexp.MustCompile(`(?i)micro_httpd`)
	minioBannerRE      = regexp.MustCompile(`(?i)MinIO\s+(?:RELEASE\.\d{4}-\d{2}-\d{2}T|)([0-9][0-9A-Za-z.\-]+)`)
	cephBannerRE       = regexp.MustCompile(`(?i)Ceph\s+(?:Object\s+Gateway\s+)?(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	swiftBannerRE      = regexp.MustCompile(`(?i)Swift(?:\s+Object\s+Storage)?\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	etcdBannerRE       = regexp.MustCompile(`(?i)etcd(?:/)?([0-9][0-9A-Za-z.]+)`)
	consulBannerRE     = regexp.MustCompile(`(?i)Consul\s+(?:Agent\s+)?(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	zookeeperBannerRE  = regexp.MustCompile(`(?i)Zookeeper(?:\s+version:\s+)?([0-9][0-9A-Za-z.]+)`)
	kafkaBannerRE      = regexp.MustCompile(`(?i)kafka\.Kafka\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	rabbitmqBannerRE   = regexp.MustCompile(`(?i)RabbitMQ\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	activemqBannerRE   = regexp.MustCompile(`(?i)ActiveMQ\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	elasticsearchRE    = regexp.MustCompile(`(?i)(?:elasticsearch|Elasticsearch)(?:\s+)?(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	solrBannerRE       = regexp.MustCompile(`(?i)Solr(?:\s+Server)?\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	luceneBannerRE     = regexp.MustCompile(`(?i)Lucene\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	cassandraBannerRE  = regexp.MustCompile(`(?i)Cassandra\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	riakBannerRE       = regexp.MustCompile(`(?i)Riak\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	couchbaseBannerRE  = regexp.MustCompile(`(?i)Couchbase\s+Server\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	couchdbBannerRE    = regexp.MustCompile(`(?i)CouchDB\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	neo4jBannerRE      = regexp.MustCompile(`(?i)Neo4j\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	influxdbBannerRE   = regexp.MustCompile(`(?i)InfluxDB\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	grafanaBannerRE    = regexp.MustCompile(`(?i)Grafana\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	prometheusBannerRE = regexp.MustCompile(`(?i)Prometheus\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	jenkinsBannerRE    = regexp.MustCompile(`(?i)Jenkins\s+(?:\([^\)]*\)\s+)?(?:version\s+)?([0-9][0-9A-Za-z.]+)`)
	gitlabBannerRE     = regexp.MustCompile(`(?i)GitLab(?:\s+Community\s+Edition)?(?:\s+)?(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	bitbucketBannerRE  = regexp.MustCompile(`(?i)(?:Atlassian\s+)?Bitbucket(?:\s+Server)?(?:\s+)?(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	bambooBannerRE     = regexp.MustCompile(`(?i)(?:Atlassian\s+)?Bamboo\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	jiraBannerRE       = regexp.MustCompile(`(?i)(?:Atlassian\s+)?JIRA\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
	confluenceBannerRE = regexp.MustCompile(`(?i)(?:Atlassian\s+)?Confluence\s+(?:\([^\)]*\)\s+)?([0-9][0-9A-Za-z.]+)`)
)

// ParsedBanner is the product/version pair the rest of the path keys on.
type ParsedBanner struct {
	Product string `json:"product"`
	Version string `json:"version"`
}

// ParseServiceBanner extracts the product and version from nmap/service text.
// Unknown or garbage banners parse to empty fields rather than guessing.
func ParseServiceBanner(raw string) ParsedBanner {
	if len(raw) > maxBytes {
		raw = raw[:maxBytes]
	}
	// Extended product list (Wave 1: 50+ products)
	for _, probe := range []struct {
		product string
		re      *regexp.Regexp
	}{
		// Original 4
		{"openssh", opensshBannerRE},
		{"apache", apacheBannerRE},
		{"nginx", nginxBannerRE},
		{"mysql", mysqlBannerRE},
		// Wave 1 expansion: 50+ additional products
		{"postgresql", postgresqlBannerRE},
		{"redis", redisBannerRE},
		{"mongodb", mongodbBannerRE},
		{"tomcat", tomcatBannerRE},
		{"iis", iisBannerRE},
		{"jetty", jettyBannerRE},
		{"lighttpd", lighttpdBannerRE},
		{"proftpd", proftpdBannerRE},
		{"vsftpd", vsftpdBannerRE},
		{"bind", bindBannerRE},
		{"dovecot", dovecotBannerRE},
		{"courier", courierBannerRE},
		{"exim", eximBannerRE},
		{"postfix", postfixBannerRE},
		{"sendmail", sendmailBannerRE},
		{"squid", squidBannerRE},
		{"varnish", varnishBannerRE},
		{"haproxy", haProxyBannerRE},
		{"traefik", tracBannerRE},
		{"caddy", caddyBannerRE},
		{"litespeed", openlitespeedRE},
		{"cherokee", cherokeeBannerRE},
		{"tengine", tengineBannerRE},
		{"openresty", openrestyBannerRE},
		{"jboss", jbossBannerRE},
		{"weblogic", weblogicBannerRE},
		{"websphere", webSphereBannerRE},
		{"wildfly", wildflyBannerRE},
		{"glassfish", glassfishBannerRE},
		{"websphere-liberty", websphereLibertyRE},
		{"oracle-http", oracleBannerRE},
		{"ibm-http", ibmhttpBannerRE},
		{"minio", minioBannerRE},
		{"ceph", cephBannerRE},
		{"swift", swiftBannerRE},
		{"etcd", etcdBannerRE},
		{"consul", consulBannerRE},
		{"zookeeper", zookeeperBannerRE},
		{"kafka", kafkaBannerRE},
		{"rabbitmq", rabbitmqBannerRE},
		{"activemq", activemqBannerRE},
		{"elasticsearch", elasticsearchRE},
		{"solr", solrBannerRE},
		{"cassandra", cassandraBannerRE},
		{"couchbase", couchbaseBannerRE},
		{"couchdb", couchdbBannerRE},
		{"neo4j", neo4jBannerRE},
		{"influxdb", influxdbBannerRE},
		{"grafana", grafanaBannerRE},
		{"prometheus", prometheusBannerRE},
		{"jenkins", jenkinsBannerRE},
		{"gitlab", gitlabBannerRE},
		{"bitbucket", bitbucketBannerRE},
		{"bamboo", bambooBannerRE},
		{"jira", jiraBannerRE},
		{"confluence", confluenceBannerRE},
	} {
		var best ParsedBanner
		for _, m := range probe.re.FindAllStringSubmatch(raw, -1) {
			if len(m) >= 1 && m[0] != "" {
				ver := ""
				for i := 1; i < len(m); i++ {
					if m[i] != "" {
						ver = strings.Trim(m[i], ".-")
						break
					}
				}
				if ver != "" {
					return ParsedBanner{Product: probe.product, Version: ver}
				}
				best = ParsedBanner{Product: probe.product, Version: ""}
			}
		}
		if best.Product != "" {
			return best
		}
	}
	return ParsedBanner{}
}

// CorpusQuery builds the deterministic corpus query for a parsed banner.
func CorpusQuery(p ParsedBanner) string {
	return strings.TrimSpace(p.Product + " " + p.Version + " cve exploit")
}

// Hit is one corpus search result the candidate extractor reads.
type Hit struct {
	Snippet string
	Source  string
	Section string
}

// SearchFunc looks up corpus hits for a query.
type SearchFunc func(query string, k int) ([]Hit, error)

// Search is the corpus seam. Nil means the corpus is unavailable and
// Candidates degrades to no candidates with corpusAvailable=false.
var Search SearchFunc

// Candidates returns sorted, deduplicated nuclei CVE template paths found
// in the corpus hits. corpusAvailable is false when Search is nil or fails;
// that degrades to "no candidates" so parsing a banner never fails on a
// cold corpus.
func Candidates(p ParsedBanner, k int) (candidates []string, query string, corpusAvailable bool) {
	if p.Product == "" {
		return nil, "", true
	}
	query = CorpusQuery(p)
	if Search == nil {
		return nil, query, false
	}
	hits, err := Search(query, k)
	if err != nil {
		return nil, query, false
	}
	seen := map[string]bool{}
	for _, hit := range hits {
		text := hit.Snippet + "\n" + hit.Source + "\n" + hit.Section
		for _, m := range corpusCVERe.FindAllStringSubmatch(text, -1) {
			id := "CVE-" + m[1] + "-" + m[2]
			if seen[id] {
				continue
			}
			seen[id] = true
			candidates = append(candidates, "cves/"+m[1]+"/"+id+".yaml")
			if len(candidates) >= maxCandidates {
				break
			}
		}
		if len(candidates) >= maxCandidates {
			break
		}
	}
	sort.Strings(candidates)
	return candidates, query, true
}
