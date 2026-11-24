package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

// banner_cve turns a service banner into deterministic exploitation candidates:
// parse product/version, ask the local reference corpus for CVE/exploit
// knowledge, and emit a bounded list of nuclei template IDs. It never calls an
// LLM and never touches the network: the corpus lookup is the same read-only
// corpus_search the worker already uses.
const (
	bannerMaxBytes      = 4096
	bannerCorpusK       = 8
	bannerMaxCandidates = 10
	bannerMaxReadBytes  = 1 << 20
)

// bannerCorpusSearch is a seam so tests can prove the query shape and the
// degradation path without a corpus index.
var bannerCorpusSearch = corpusSearch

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

// parsedBanner is the product/version pair the rest of the path keys on.
type parsedBanner struct {
	Product string `json:"product"`
	Version string `json:"version"`
}

// parseServiceBanner extracts the product and version from nmap/service text.
// Unknown or garbage banners parse to empty fields rather than guessing.
func parseServiceBanner(raw string) parsedBanner {
	if len(raw) > bannerMaxBytes {
		raw = raw[:bannerMaxBytes]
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
		var best parsedBanner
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
					return parsedBanner{Product: probe.product, Version: ver}
				}
				best = parsedBanner{Product: probe.product, Version: ""}
			}
		}
		if best.Product != "" {
			return best
		}
	}
	return parsedBanner{}
}

func bannerCorpusQuery(p parsedBanner) string {
	return strings.TrimSpace(p.Product + " " + p.Version + " cve exploit")
}

// bannerCandidates returns sorted, deduplicated nuclei CVE template paths found
// in the corpus. corpusAvailable is false when the index is missing or broken;
// that degrades to "no candidates" so parsing a banner never fails on a cold
// corpus.
func bannerCandidates(p parsedBanner, k int) (candidates []string, query string, corpusAvailable bool) {
	if p.Product == "" {
		return nil, "", true
	}
	query = bannerCorpusQuery(p)
	resp, err := bannerCorpusSearch(query, clampCorpusK(k))
	if err != nil {
		return nil, query, false
	}
	seen := map[string]bool{}
	for _, hit := range resp.Results {
		text := hit.Snippet + "\n" + hit.Source + "\n" + hit.Section
		for _, m := range corpusCVERe.FindAllStringSubmatch(text, -1) {
			id := "CVE-" + m[1] + "-" + m[2]
			if seen[id] {
				continue
			}
			seen[id] = true
			candidates = append(candidates, "cves/"+m[1]+"/"+id+".yaml")
			if len(candidates) >= bannerMaxCandidates {
				break
			}
		}
		if len(candidates) >= bannerMaxCandidates {
			break
		}
	}
	sort.Strings(candidates)
	return candidates, query, true
}

type bannerCVEResult struct {
	Banner          parsedBanner `json:"banner"`
	BannerBytes     int          `json:"banner_bytes"`
	CorpusQuery     string       `json:"corpus_query,omitempty"`
	CorpusAvailable bool         `json:"corpus_available"`
	Candidates      []string     `json:"candidates"`
	CandidatesFile  string       `json:"candidates_file,omitempty"`
}

// resolveToolPath confines a tool-supplied relative path to the agent's working
// directory so a model can never write or read outside it.
func resolveToolPath(tc *actool.ToolContext, p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", nil
	}
	if filepath.IsAbs(p) || !filepath.IsLocal(filepath.Clean(p)) {
		return "", fmt.Errorf("path must stay inside the task working directory")
	}
	base := ""
	if tc != nil {
		base = tc.WorkingDir
	}
	return filepath.Join(base, filepath.Clean(p)), nil
}

// readBoundedFile reads at most max bytes from path.
func readBoundedFile(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only handle
	buf := make([]byte, max)
	n, err := f.Read(buf)
	if err != nil && n == 0 {
		if errors.Is(err, io.EOF) {
			return []byte{}, nil
		}
		return nil, err
	}
	return buf[:n], nil
}

// bannerCVETool is the worker-bound host tool. It accepts the banner inline or
// reads the nmap output file a previous recipe step wrote, and can write the
// deterministic candidate set to a file for the nuclei step to consume.
func bannerCVETool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "banner_cve",
		Description: "Parse a service banner (nmap/service version text), look up CVE/exploit knowledge in the local reference corpus, " +
			"and return a bounded list of candidate nuclei CVE template IDs. Deterministic, no LLM, no network. " +
			"Read the banner from `banner` or `banner_file` and optionally write the candidates, one per line, to `candidates_file`.",
		Schema: objSchema(map[string]any{
			"banner":          strParam("Service banner text, for example the nmap service/version line"),
			"banner_file":     strParam("Optional relative path to a file holding the banner/nmap output"),
			"k":               map[string]any{"type": "integer", "minimum": 1, "maximum": corpusKMax, "description": "Corpus hits to read (default 8, max 20)"},
			"candidates_file": strParam("Optional relative path to write the candidate template IDs to"),
		}),
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Banner         string `json:"banner"`
				BannerFile     string `json:"banner_file"`
				K              *int   `json:"k"`
				CandidatesFile string `json:"candidates_file"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("banner_cve: invalid arguments: %v", err)), nil
			}
			raw := a.Banner
			if strings.TrimSpace(raw) == "" && strings.TrimSpace(a.BannerFile) != "" {
				path, err := resolveToolPath(tc, a.BannerFile)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("banner_cve: %v", err)), nil
				}
				body, err := readBoundedFile(path, bannerMaxReadBytes)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("banner_cve: read banner_file: %v", err)), nil
				}
				raw = string(body)
			}
			if strings.TrimSpace(raw) == "" {
				return actool.Errorf("banner_cve: banner or banner_file is required"), nil
			}
			k := bannerCorpusK
			if a.K != nil {
				k = clampCorpusK(*a.K)
			}
			p := parseServiceBanner(raw)
			candidates, query, available := bannerCandidates(p, k)
			out := bannerCVEResult{
				Banner: p, BannerBytes: len(raw), CorpusQuery: query,
				CorpusAvailable: available, Candidates: candidates,
			}
			if out.Candidates == nil {
				out.Candidates = []string{}
			}
			if strings.TrimSpace(a.CandidatesFile) != "" {
				path, err := resolveToolPath(tc, a.CandidatesFile)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("banner_cve: %v", err)), nil
				}
				body := ""
				if len(candidates) > 0 {
					body = strings.Join(candidates, "\n") + "\n"
				}
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					return actool.Errorf(fmt.Sprintf("banner_cve: write candidates: %v", err)), nil
				}
				out.CandidatesFile = a.CandidatesFile
			}
			return jsonResult(out)
		},
	})
}

// bannerCVEDefaultAgents keeps both banner tools task-bound, exactly like
// corpus_search: only the worker sees them.
var bannerCVEDefaultAgents = []string{"worker"}

func (s *Server) bannerCVETools() []actool.CoreTool {
	return []actool.CoreTool{bannerCVETool(), s.bannerExploitConfirmTool()}
}

// seedBannerCVETools seeds both host tools (first-insert only, exactly like
// seedCorpusSearchTool) so ToolResolve can gate them by per-agent binding.
func (s *Server) seedBannerCVETools() error {
	for _, t := range s.bannerCVETools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(bannerCVEDefaultAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}
