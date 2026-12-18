package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"forge/config"
	"forge/db"
	actool "forge/internal/norma/tool"
)

func assetInterceptCandidates(item assetInputItem) (domains, ips, urls []string) {
	add := func(dst *[]string, s string) {
		if s = strings.TrimSpace(s); s != "" {
			*dst = append(*dst, s)
		}
	}
	add(&domains, item.Domain)
	for _, d := range item.BoundDomains {
		add(&domains, d)
	}
	add(&ips, item.IP)
	add(&ips, item.ServiceIP)
	add(&urls, item.URL)
	if item.URL != "" {
		if u, err := url.Parse(item.URL); err == nil {
			if h := u.Hostname(); h != "" {
				if net.ParseIP(h) != nil {
					add(&ips, h)
				} else {
					add(&domains, h)
				}
			}
		}
	}
	return domains, ips, urls
}

func assetInputLabel(item assetInputItem) string {
	typ := strings.TrimSpace(item.Type)
	var target string
	switch {
	case strings.TrimSpace(item.Domain) != "":
		target = strings.TrimSpace(item.Domain)
	case strings.TrimSpace(item.URL) != "":
		target = strings.TrimSpace(item.URL)
	case strings.TrimSpace(item.IP) != "":
		target = strings.TrimSpace(item.IP)
	case strings.TrimSpace(item.ServiceIP) != "":
		target = strings.TrimSpace(item.ServiceIP)
	default:
		target = "(unknown)"
	}
	if typ != "" {
		return fmt.Sprintf("[%s] %s", typ, target)
	}
	return target
}

// =====================================================================
// Unified asset insertion tools
// =====================================================================

// SetAssetStore wires the asset store and company store onto this ToolSet
// so the insert_assets, add_company_scope, and list_assets tools are active.
func (t *ToolSet) SetAssetStore(as *db.AssetStore, cs *db.CompanyStore) {
	t.as = as
	t.cs = cs
}

// assetInputItem is one element of the insert_assets "assets" array.
type assetInputItem struct {
	Type string `json:"type"` // root_domain|ip|subdomain|app|service|endpoint|credential

	// ---- root_domain / subdomain ----
	Domain      string   `json:"domain"`
	ICP         string   `json:"icp"`
	RecordType  string   `json:"record_type"`
	RecordValue []string `json:"record_value"`

	// ---- ip ----
	IP           string           `json:"ip"`
	BoundDomains []string         `json:"bound_domains"`
	OpenPorts    []db.PortService `json:"open_ports"`

	// ---- app ----
	AppName     string `json:"app_name"`
	BundleID    string `json:"bundle_id"`
	Category    string `json:"category"`
	Description string `json:"description"`
	AppICP      string `json:"app_icp"`
	Role        string `json:"role"`       // peripheral role: partner_portal, employee_app, supplier_system, mobile_backend, mobile_app
	CompanyID   *int64 `json:"company_id"` // explicit company link (app only; others auto-attribute via scope)

	// ---- service (http) ----
	URL           string           `json:"url"`
	Technologies  []string         `json:"technologies"`
	StatusCode    *int             `json:"status_code"`
	ContentLength *int64           `json:"content_length"`
	PageTitle     string           `json:"page_title"`
	FaviconMMH3   string           `json:"favicon_mmh3"`
	Auth          []map[string]any `json:"auth"`
	ServiceName   string           `json:"service_name"`
	ServiceIP     string           `json:"service_ip"` // optional enrichment IP

	// ---- service (other) ----
	Port  int    `json:"port"`
	Proto string `json:"proto"`

	// ---- endpoint ----
	Method string           `json:"method"`
	Params []map[string]any `json:"params"`

	// ---- credential ----
	Credential string `json:"credential"`
}

// insertAssets is the unified insert_assets agent tool.
func (t *ToolSet) insertAssets() actool.CoreTool {
	return writeTool(
		"insert_assets",
		"Register newly discovered assets in a batch; mixed types are allowed (see the type enum).\n"+
			"Required fields by type: root_domain->domain; ip->ip (IPv4/IPv6 only, not hostname); subdomain->domain; app->app_name; service (HTTP)->url; service (non-HTTP)->service_name+port (at least one of ip/domain); endpoint->url+method. See each field for details.\n"+
			"auth, technologies, and params are appended and merged; existing values are not overwritten.\n"+
			"Returns: {results:[{index,id,type}], errors:[{index,error}]}",
		obj(map[string]any{

			"assets": map[string]any{
				"type":        "array",
				"description": "asset array; each element is one asset record",
				"items": obj(map[string]any{
					"type": map[string]any{
						"type":        "string",
						"enum":        []string{"root_domain", "ip", "subdomain", "app", "service", "endpoint", "credential"},
						"description": "asset type",
					},
					// root_domain / subdomain
					"domain":      str("root domain or subdomain (required for root_domain/subdomain)"),
					"icp":         str("ICP registration number (optional)"),
					"record_type": str("DNS record type: A/AAAA/CNAME/MX/etc. (optional for subdomain)"),
					"record_value": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "DNS record values (optional for subdomain), for example [\"1.2.3.4\",\"2.3.4.5\"]",
					},
					// ip
					"ip": str("IP address; must be IPv4/IPv6, not a hostname (use the domain field with type=subdomain for a hostname). Required for ip; optional for service/endpoint to associate an IP"),
					"bound_domains": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "domains bound to this IP (optional for ip)",
					},
					"open_ports": map[string]any{
						"type":        "array",
						"description": "open ports (optional for ip)",
						"items": obj(map[string]any{
							"port":    intp("port number"),
							"service": str("service name, such as http/ssh/mysql (optional)"),
						}, "port"),
					},
					// app
					"app_name":    str("application name (required for app)"),
					"bundle_id":   str("bundle ID (optional for app)"),
					"category":    str("application category (optional)"),
					"description": str("application description (optional)"),
					"app_icp":     str("application ICP registration (optional)"),
					"role":        str("application role (optional): partner_portal/employee_app/supplier_system/mobile_backend/mobile_app"),
					"company_id":  intp("owning company ID (optional for app; apps cannot be attributed from scope automatically, so specify it explicitly; returned by add_company_scope)"),
					// service (http)
					"url":         str("complete URL including scheme and port (required for HTTP service; service_type becomes http)"),
					"status_code": intp("HTTP response status, such as 200/301/403/404 (optional)"),
					"content_length": map[string]any{
						"type":        "integer",
						"description": "HTTP response-body bytes (optional)",
					},
					"page_title":   str("page <title> content (optional)"),
					"favicon_mmh3": str("favicon MMH3 hash (optional)"),
					"technologies": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "fingerprints or technology stack, for example [\"Nginx\",\"Vue\",\"Bootstrap\"] (optional)",
					},
					"auth": map[string]any{
						"type":        "array",
						"description": "discovered authentication entries with type/username/password/etc. (optional; append without overwriting)",
						"items":       map[string]any{"type": "object"},
					},

					"service_name": str("service name, such as ssh/mysql/redis (required for non-HTTP service)"),
					"port":         intp("port number (required for non-HTTP service)"),
					// endpoint
					"method": str("HTTP method: GET/POST/PUT/PATCH/DELETE/etc. (required for endpoint)"),
					"params": map[string]any{
						"type":        "array",
						"description": "request parameters with location (query/body/header/path), name, value, and type (optional; append without overwriting)",
						"items":       map[string]any{"type": "object"},
					},
					"credential": str("Credential value (credential type required; stored as plaintext by policy)"),
				}, "type"),
			},
		}, "assets"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("insert_assets is unavailable: AssetStore is not initialized"), nil
			}
			var a struct {
				Assets []assetInputItem `json:"assets"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}

			taskID := t.taskID

			type result struct {
				Index int    `json:"index"`
				ID    int64  `json:"id"`
				Type  string `json:"type"`
			}
			type errEntry struct {
				Index int    `json:"index"`
				Error string `json:"error"`
			}

			var results []result
			var errs []errEntry

			blockRules, _ := t.as.ListAssetInterceptRules()
			var allowRules []db.AssetInterceptRule
			if t.taskID > 0 {
				if tb, ta, err := t.as.TaskInterceptRulesSplit(t.taskID); err == nil {
					blockRules = append(blockRules, tb...)
					allowRules = ta
				}
			}

			for i, item := range a.Assets {
				// Asset gate: deny before allow; rejected assets skip Upsert and side effects.
				domains, ips, urls := assetInterceptCandidates(item)
				if !config.AllowTargetBoundary() {
					if d := db.EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !d.Allowed {
						errs = append(errs, errEntry{
							Index: i,
							Error: fmt.Sprintf("Asset %s %s; insertion is blocked", assetInputLabel(item), d.Reason),
						})
						continue
					}
				}

				typ := strings.TrimSpace(item.Type)
				var id int64
				var err error

				switch typ {
				case "root_domain":
					id, err = t.as.UpsertRootDomain(db.UpsertRootDomainReq{
						Domain: item.Domain,
						ICP:    item.ICP,
						TaskID: taskID,
					})

				case "ip":
					id, err = t.as.UpsertIP(db.UpsertIPReq{
						IP:           item.IP,
						BoundDomains: item.BoundDomains,
						OpenPorts:    item.OpenPorts,
						TaskID:       taskID,
					})

				case "subdomain":
					id, err = t.as.UpsertSubdomain(db.UpsertSubdomainReq{
						Domain:      item.Domain,
						RecordType:  item.RecordType,
						RecordValue: item.RecordValue,
						ICP:         item.ICP,
						TaskID:      taskID,
					})

				case "app":
					id, err = t.as.UpsertApp(db.UpsertAppReq{
						Name:        item.AppName,
						BundleID:    item.BundleID,
						Category:    item.Category,
						Description: item.Description,
						ICP:         item.AppICP,
						Role:        item.Role,
						CompanyID:   item.CompanyID,
						TaskID:      taskID,
					})

				case "service":
					// distinguish HTTP vs other by presence of url
					if item.URL != "" {
						// agent may send "ip" or "service_ip" for the enrichment IP; accept both
						svcIP := item.ServiceIP
						if svcIP == "" {
							svcIP = item.IP
						}
						id, err = t.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
							URL:           item.URL,
							Technologies:  item.Technologies,
							StatusCode:    item.StatusCode,
							ContentLength: item.ContentLength,
							PageTitle:     item.PageTitle,
							FaviconMMH3:   item.FaviconMMH3,
							Auth:          item.Auth,
							IP:            svcIP,
							TaskID:        taskID,
						})
					} else {
						id, err = t.as.UpsertOtherService(db.UpsertOtherServiceReq{
							Domain:      item.Domain,
							IP:          item.IP,
							Port:        item.Port,
							ServiceName: item.ServiceName,
							Auth:        item.Auth,
							TaskID:      taskID,
						})
					}

				case "endpoint":
					id, err = t.as.UpsertEndpoint(db.UpsertEndpointReq{
						URL:    item.URL,
						Method: item.Method,
						Params: item.Params,
						IP:     item.ServiceIP,
						TaskID: taskID,
					})

				case "credential":
					id, err = t.as.UpsertCredential(db.UpsertCredentialReq{
						Credential: item.Credential,
						TaskID:     taskID,
					})

				default:
					errs = append(errs, errEntry{Index: i, Error: "unknown type: " + typ})
					continue
				}

				if err != nil {
					errs = append(errs, errEntry{Index: i, Error: err.Error()})
					continue
				}
				results = append(results, result{Index: i, ID: id, Type: typ})
				t.writes.Assets++
				t.anchorOwner(id)
				t.enrichIOCHints(taskID, typ, item.Domain, item.IP)
				t.enqueueDiscoveredTarget(taskID, typ, item)
				if taskID > 0 {
					var sourceNodeID *int64
					if t.ownerNode > 0 {
						nodeID := t.ownerNode
						sourceNodeID = &nodeID
					}
					summary := "Agent registered assets through insert_assets"
					if t.ownerNode > 0 {
						summary = fmt.Sprintf("Worker intent #%d registered assets through insert_assets", t.ownerNode)
					}
					_ = t.as.SetTaskAssetSource(taskID, id, "agent", summary, sourceNodeID)
				}

				{
					svcIP := item.ServiceIP
					if svcIP == "" {
						svcIP = item.IP
					}
					_ = t.as.AddAutoScope(taskID, typ, item.Domain, item.URL, svcIP)
				}
			}

			return jsonResult(map[string]any{
				"results": results,
				"errors":  errs,
			})
		},
	)
}

// recordAssetRelationship records a directed edge between existing asset IDs.
func (t *ToolSet) recordAssetRelationship() actool.CoreTool {
	return writeTool(
		"record_asset_relationship",
		"Record a directed relationship between two existing assets. Use asset IDs returned by insert_assets or list_assets. Valid edge types: subdomain_of, hosts, hosted_on, routes_to, accesses, pivots_to, depends_on, same_segment, owned_by_company, company_asset, exposes, connects_to, trusts, federates_with, delegates_to, builds, publishes_to.",
		obj(map[string]any{
			"from_asset_id": intp("Source asset ID"),
			"to_asset_id":   intp("Destination asset ID"),
			"edge_type":     str("Relationship type"),
			"evidence_ref":  str("Optional evidence reference"),
			"weight":        map[string]any{"type": "number", "description": "Optional positive confidence weight (defaults to 1)"},
		}, "from_asset_id", "to_asset_id", "edge_type"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("record_asset_relationship is unavailable: asset store is not initialized"), nil
			}
			var input db.AssetRelationship
			if err := json.Unmarshal(in, &input); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			rel, err := t.as.CreateAssetRelationship(input)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(rel)
		},
	)
}

// enrichIOCHints captures certificate, ASN and registrar evidence for an asset.
func (t *ToolSet) enrichIOCHints(taskID int64, typ, domain, ip string) {
	if t.enrich == nil || taskID <= 0 {
		return
	}
	switch typ {
	case "root_domain", "subdomain":
		if d := strings.TrimSpace(domain); d != "" {
			t.enrich.ProbeTLS(taskID, d)
			t.enrich.ProbeRegistrar(taskID, d)
		}
	case "ip":
		if v := strings.TrimSpace(ip); v != "" {
			t.enrich.ProbeASN(taskID, v)
		}
	}
}

// enqueueDiscoveredTarget extends the target feed with a newly inserted target.
func (t *ToolSet) enqueueDiscoveredTarget(taskID int64, typ string, item assetInputItem) {
	if t.enrich == nil {
		return
	}
	switch typ {
	case "root_domain", "subdomain":
		if d := strings.TrimSpace(item.Domain); d != "" {
			t.enrich.EnqueueTarget(taskID, typ, d)
		}
	case "ip":
		if v := strings.TrimSpace(item.IP); v != "" {
			t.enrich.EnqueueTarget(taskID, "ip", v)
		}
	case "service", "endpoint":
		var target string
		if uStr := strings.TrimSpace(item.URL); uStr != "" {
			if strings.Contains(uStr, "://") {
				if u, err := url.Parse(uStr); err == nil && u.Hostname() != "" {
					target = u.Hostname()
				}
			} else {
				if host, _, err := net.SplitHostPort(uStr); err == nil {
					target = host
				} else {
					target = strings.Split(uStr, "/")[0]
				}
			}
		}
		if target == "" {
			target = strings.TrimSpace(item.Domain)
		}
		if target == "" {
			target = strings.TrimSpace(item.IP)
			if target == "" {
				target = strings.TrimSpace(item.ServiceIP)
			}
		}
		if target == "" {
			return
		}
		kind := "subdomain"
		if net.ParseIP(target) != nil {
			kind = "ip"
		}
		t.enrich.EnqueueTarget(taskID, kind, target)
	}
}

// addCompanyScope writes to company_scope table and triggers asset attribution.
func (t *ToolSet) addCompanyScope() actool.CoreTool {
	return writeTool(
		"add_company_scope",
		"Add domains, IPs, CIDRs, ICP registrations, or company keywords to a company's asset scope. Domains, networks, and ICP registrations automatically claim matching assets; keywords are scope hints for the agent only.\n"+
			"Company names are unique: create company when absent, otherwise reuse it and merge only the new scope.\n"+
			"Use one scope entry per line. The system recognizes root domain, URL, individual IP, CIDR network, ICP registration, and company keyword.\n"+
			"Always provide reason with attribution evidence such as WHOIS, certificate, or ASN.\n"+
			"Guardrails reject a bare TLD and overly broad networks (IPv4 /16-/32, IPv6 /32-/128); invalid lines are skipped and returned in errors.",
		obj(map[string]any{
			"company": str("company name (create when absent, otherwise reuse; names are unique)"),
			"scope":   str("asset scope, one per line: domain / URL / IP / CIDR / ICP registration / company keyword"),
			"reason":  str("attribution evidence or source; required"),
			"logo":    str("company logo URL (optional; applied only when creating a company)"),
		}, "company", "scope"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.cs == nil {
				return actool.Errorf("add_company_scope is unavailable: CompanyStore is not initialized"), nil
			}
			var a struct {
				Company string `json:"company"`
				Scope   string `json:"scope"`
				Reason  string `json:"reason"`
				Logo    string `json:"logo"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Company) == "" {
				return actool.Errorf("company is required"), nil
			}
			companyID, _, err := t.cs.UpsertCompany(a.Company, a.Logo)
			if err != nil {
				return actool.Errorf("create or get company: " + err.Error()), nil
			}
			lines := splitLines(a.Scope)
			added, skipped, invalid, errMsgs := t.cs.AddScope(companyID, lines, a.Reason)
			out := map[string]any{
				"company_id": companyID,
				"added":      added,
				"skipped":    skipped,
				"invalid":    invalid,
			}
			if len(errMsgs) > 0 {
				out["errors"] = errMsgs
			}
			return jsonResult(out)
		},
	)
}

// addTaskScope lets the plan agent add test scope to THE CURRENT TASK -- the coverage
// denominator and the task's authorization edge. Worker discoveries are auto-scoped
// (precise host) by insertAssets; this tool is for DELIBERATELY WIDENING: pull a whole
// root domain or whole company into scope, or add a specific subdomain / ip.
func (t *ToolSet) addTaskScope() actool.CoreTool {
	return writeTool(
		"add_task_scope",
		"Add scope to this task. It is the task authorization boundary and the denominator for asset-test coverage.\n"+
			"kind supports: company (all company assets), root_domain (a root domain and all subdomains), subdomain (one exact subdomain), ip, cidr, icp, and keyword.\n"+
			"Hosts a worker encounters are automatically added as exact-subdomain scope. Use this tool to expand scope proactively with a root domain, company, or specified subdomain/IP.\n"+
			"value: company takes company name or ID (company must exist); root_domain/subdomain takes domain; ip/cidr takes an IP or network; icp/keyword takes registration number or company keyword.\n"+
			"Always provide an auditable reason. Use entries for multiple values.",
		obj(map[string]any{
			"entries": map[string]any{"type": "array", "description": "batch: [{kind, value}], where kind is company/root_domain/subdomain/ip/cidr/icp/keyword", "items": map[string]any{"type": "object"}},
			"kind":    str("[single] company / root_domain / subdomain / ip / cidr / icp / keyword"),
			"value":   str("[single] company name or ID / domain / IP / CIDR / ICP / keyword"),
			"reason":  str("reason for inclusion (auditable); required"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("add_task_scope is unavailable: AssetStore is not initialized"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("add_task_scope requires task context (no current task)"), nil
			}
			type scopeEntry struct {
				Kind  string `json:"kind"`
				Value string `json:"value"`
			}
			var a struct {
				Entries    []scopeEntry `json:"entries"`
				scopeEntry              // single-item mode
				Reason     string       `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			items := a.Entries
			if len(items) == 0 {
				items = []scopeEntry{a.scopeEntry}
			}
			var added []map[string]any
			errs := map[string]string{}
			for i, e := range items {
				ts, err := t.as.AddAgentScope(t.taskID, strings.TrimSpace(e.Kind), e.Value, a.Reason, "agent")
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				added = append(added, map[string]any{"kind": ts.Kind, "domain": ts.Domain, "net": ts.Net, "value": ts.Value, "company_id": ts.CompanyID})
			}
			out := map[string]any{"added": added}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		},
	)
}

// listUntestedAssets lets the plan agent pull the current + directly inherited
// scope's not-yet-tested assets on demand (filter by type, paginated).
func (t *ToolSet) listUntestedAssets() actool.CoreTool {
	return readTool(
		"list_untested_assets",
		"List assets in this task's scope and directly related task scopes that are not covered by a fact anchor. Related scope is read-only and informs your decision; it does not decide whether to test.\n"+
			"Optionally filter by asset type: root_domain/subdomain/service/app/endpoint/ip.\n"+
			"Pagination starts at page 1; page_size defaults to 10. Returns {assets:[{id,type,label}], total, page, page_size}. Available only in task context.",
		obj(map[string]any{
			"type":      str("optional asset type filter: root_domain/subdomain/service/app/endpoint/ip"),
			"page":      intp("page number starting at 1 (default 1)"),
			"page_size": intp("items per page (default 10)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("list_untested_assets is unavailable: AssetStore is not initialized"), nil
			}
			if t.taskID <= 0 || t.ts == nil {
				return actool.Errorf("list_untested_assets requires task context"), nil
			}
			var a struct {
				Type     string `json:"type"`
				Page     int    `json:"page"`
				PageSize int    `json:"page_size"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Page <= 0 {
				a.Page = 1
			}
			if a.PageSize <= 0 {
				a.PageSize = 10
			}
			offset := (a.Page - 1) * a.PageSize
			assets, total, err := t.as.ListUntestedAssetsWithSources(t.taskID, strings.TrimSpace(a.Type), a.PageSize, offset)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"assets": assets, "total": total, "page": a.Page, "page_size": a.PageSize,
			})
		},
	)
}

// listAssets lets an agent query the asset table.
func (t *ToolSet) listAssets() actool.CoreTool {
	return readTool(
		"list_assets",
		"Search the asset store with a DSL expression or fetch by id/ids; results are paginated and limited to this task and directly related tasks.\n"+
			"DSL: field=value for substring match (ILIKE), field==value for exact match, field!=value to exclude, numeric fields support > >= < <=, and bare words match across fields. Combine terms with AND/OR (AND takes precedence) and parentheses. Set asset type with the separate type parameter.\n"+
			"When id/ids are omitted, dsl is required; unfiltered queries are not allowed.\n"+
			"Fields: domain, root_domain, ip, url, page_title, icp, service_name, app_name, method (e.g. GET/POST), service_type (http|other), record_type (e.g. A/CNAME), technology (array; = substring, == exact), port/status_code/company_id (integers).\n"+
			"Example: status_code>=400 AND technology=shiro; (port==80 OR port==443) AND technology=nginx",
		obj(map[string]any{
			"dsl":    str(`Asset DSL expression (see tool description for syntax and fields); required when id/ids are omitted.`),
			"type":   str("Optional asset type filter: root_domain|ip|subdomain|app|service|endpoint. Can be combined with dsl; type alone is not a query."),
			"id":     intp("Fetch one asset by ID (optional; mutually exclusive with dsl/type)."),
			"ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Fetch several assets by ID (optional; mutually exclusive with dsl/type)."},
			"limit":  intp("Maximum results; defaults to 10 (optional)."),
			"offset": intp("Pagination offset; defaults to 0 (optional)."),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("list_assets is unavailable: asset store is not initialized"), nil
			}
			var a struct {
				DSL    string  `json:"dsl"`
				Type   string  `json:"type"`
				ID     int64   `json:"id"`
				IDs    []int64 `json:"ids"`
				Limit  int     `json:"limit"`
				Offset int     `json:"offset"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Limit <= 0 {
				a.Limit = 10
			}

			var assets []*db.Asset
			var err error
			switch {
			case a.ID > 0:
				assets, err = t.as.GetByIDsInScope(t.taskID, []int64{a.ID})
			case len(a.IDs) > 0:
				assets, err = t.as.GetByIDsInScope(t.taskID, a.IDs)
			case a.DSL != "":
				assets, err = t.as.QueryDSLInScope(a.DSL, a.Type, t.taskID, a.Limit, a.Offset)
			default:
				return actool.Errorf("dsl is required when id/ids are omitted; unfiltered asset queries are not allowed"), nil
			}
			if err != nil {
				return actool.Errorf("invalid asset DSL: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"count":  len(assets),
				"assets": assets,
			})
		},
	)
}

func (t *ToolSet) listCompanies() actool.CoreTool {
	return readTool(
		"list_companies",
		"List companies in the asset store with their scope and assigned asset count. Use this to find company IDs for associating apps with insert_assets or filtering list_assets by company_id. Optional search filters company names by case-insensitive substring; omit it to list all companies.",
		obj(map[string]any{
			"search": str("Optional case-insensitive substring filter for company names; omit to list all."),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.cs == nil {
				return actool.Errorf("list_companies is unavailable: company store is not initialized"), nil
			}
			var a struct {
				Search string `json:"search"`
			}
			_ = json.Unmarshal(in, &a)
			cos, err := t.cs.ListCompanies()
			if err != nil {
				return actool.Errorf("failed to list companies: " + err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Search))
			type companyOut struct {
				ID         int64    `json:"id"`
				Name       string   `json:"name"`
				AssetCount int      `json:"asset_count"`
				Scope      []string `json:"scope"`
			}
			out := make([]companyOut, 0, len(cos))
			for _, c := range cos {
				if q != "" && !strings.Contains(strings.ToLower(c.Name), q) {
					continue
				}
				scope := make([]string, 0, len(c.Scope))
				for _, r := range c.Scope {
					scope = append(scope, r.Raw)
				}
				out = append(out, companyOut{ID: c.ID, Name: c.Name, AssetCount: c.AssetCount, Scope: scope})
			}
			return jsonResult(map[string]any{"count": len(out), "companies": out})
		},
	)
}

// splitLines splits a multi-line string into non-empty trimmed lines.
func splitLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

// WorkerTools returns the tool set for a work agent.
func (t *ToolSet) WorkerTools() []actool.CoreTool {
	return []actool.CoreTool{

		t.listFindings(),
		t.addFinding(), t.recordFact(),
		// asset management (handlers guard nil store internally).

		t.insertAssets(), t.recordAssetRelationship(), t.listAssets(),

		t.searchAllWorkerTraces(), t.getWorkerTrace(),

		t.nodeDetail(), t.addHint(),
	}
}

// MainAgentTools returns the human-interface tool set.
func (t *ToolSet) MainAgentTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		t.expandDigest(), // cold-digest section 6.1
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.addHint(), t.addIntent(),

		t.steerWorkTool(),

		t.setGoals(),

		t.setConstraints(),
		// asset management (handlers guard nil store internally)
		t.insertAssets(), t.recordAssetRelationship(), t.addCompanyScope(), t.listAssets(),
		t.addFinding(), t.recordFact(),
		t.addTaskScope(),

		t.listUntestedAssets(),
	}
}

// AllDomainTools returns the union of all domain tools across all agent types,
// deduped by name (mainagent order wins). Used by the server to build a registry
// for injecting domain tools into agents (Auto, custom) that don't own a per-task
// ToolSet. The caller provides real stores; tools are callable at taskID=0 scope.
func (t *ToolSet) AllDomainTools() []actool.CoreTool {
	seen := map[string]bool{}
	var out []actool.CoreTool
	all := append(append(t.MainAgentTools(), t.PlannerTools()...), t.WorkerTools()...)
	for _, tool := range all {
		if !seen[tool.Name()] {
			seen[tool.Name()] = true
			out = append(out, tool)
		}
	}
	return out
}
