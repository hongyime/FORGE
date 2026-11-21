package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

// peripheralTool discovers non-obvious attack surfaces.
// Actions: partner_portal, employee_app, supplier_portal, mobile_backend
//
// These peripheral surfaces are often less monitored than primary assets
// and can provide initial access or lateral movement paths.

type PeripheralRequest struct {
	Action     string `json:"action"`      // partner_portal, employee_app, supplier_portal, mobile_backend
	TargetHost string `json:"target_host"` // Base target for discovery
	Depth      int    `json:"depth,omitempty"`
}

type PeripheralResult struct {
	Status     string              `json:"status"`
	Action     string              `json:"action"`
	Discovered []PeripheralSurface `json:"discovered,omitempty"`
	Summary    string              `json:"summary,omitempty"`
	NextSteps  []string            `json:"next_steps,omitempty"`
}

type PeripheralSurface struct {
	Type       string   `json:"type"` // partner_portal, employee_app, supplier_portal, mobile_backend
	Host       string   `json:"host"`
	URL        string   `json:"url,omitempty"`
	Title      string   `json:"title,omitempty"`
	TechStack  []string `json:"tech_stack,omitempty"`
	Confidence float64  `json:"confidence"` // 0.0-1.0
	Indicators []string `json:"indicators"` // Evidence for classification
}

// partnerPortalFingerprints identifies B2B/partner portals.
var partnerPortalFingerprints = []struct {
	Pattern    string
	Platform   string
	Confidence float64
}{
	{"/partner", "generic partner portal", 0.6},
	{"/partners", "generic partner portal", 0.6},
	{"/b2b", "B2B portal", 0.7},
	{"/vendor", "vendor portal", 0.7},
	{"/supplier", "supplier portal", 0.7},
	{"/portal", "generic portal", 0.4},
	{"/reseller", "reseller portal", 0.7},
	{"/dealer", "dealer portal", 0.7},
	{"sso/partner", "partner SSO", 0.8},
	{"/channel", "channel partner portal", 0.7},
	{"/wholesale", "wholesale portal", 0.7},
	{"/distributor", "distributor portal", 0.7},
	{"/affiliate", "affiliate portal", 0.6},
	{"partnerportal", "partner portal", 0.9},
	{"/workday", "Workday partner", 0.8},
	{"/salesforce", "Salesforce partner", 0.8},
	{"/sfdc", "Salesforce partner", 0.8},
	{"/sap", "SAP partner portal", 0.8},
	{"/oracle", "Oracle partner portal", 0.8},
	{"/netSuite", "NetSuite partner", 0.8},
	{"/servicenow", "ServiceNow partner", 0.8},
	{"/zendesk", "Zendesk partner portal", 0.7},
	{"/hubspot", "HubSpot partner", 0.7},
	{"/marketplace", "marketplace portal", 0.7},
	{"/commerce", "commerce portal", 0.6},
	{"/api/partner", "partner API", 0.8},
	{"/graphql/partner", "partner GraphQL", 0.8},
}

// employeeAppFingerprints identifies internal/employee applications.
var employeeAppFingerprints = []struct {
	Pattern    string
	AppType    string
	Confidence float64
}{
	{"/hr", "HR application", 0.5},
	{"/employee", "employee portal", 0.6},
	{"/staff", "staff portal", 0.6},
	{"/intranet", "intranet", 0.8},
	{"/internal", "internal app", 0.7},
	{"/my", "employee self-service", 0.5},
	{"/self-service", "self-service portal", 0.7},
	{"/payroll", "payroll system", 0.8},
	{"/benefits", "benefits portal", 0.8},
	{"/time", "time tracking", 0.7},
	{"/leave", "leave management", 0.7},
	{"/expense", "expense management", 0.8},
	{"/travel", "travel booking", 0.7},
	{"/learning", "learning platform", 0.7},
	{"/training", "training portal", 0.7},
	{"/performance", "performance management", 0.7},
	{"/recruit", "recruitment portal", 0.8},
	{"/jobs", "internal job board", 0.6},
	{"/workday", "Workday HR", 0.9},
	{"/sap", "SAP HR", 0.8},
	{"/oraclehr", "Oracle HR", 0.9},
	{"/peoplesoft", "PeopleSoft", 0.9},
	{"/successfactors", "SuccessFactors", 0.9},
	{"/service-now", "ServiceNow ITSM", 0.9},
	{"/servicenow", "ServiceNow ITSM", 0.9},
	{"/zendesk", "Zendesk support", 0.8},
	{"/confluence", "Confluence wiki", 0.9},
	{"/jira", "Jira issue tracker", 0.9},
	{"/slack", "Slack workspace", 0.8},
	{"/teams", "Microsoft Teams", 0.8},
	{"/sharepoint", "SharePoint", 0.9},
	{"/office365", "Office 365", 0.8},
	{"/owa", "Outlook Web Access", 0.9},
	{"/mail", "webmail", 0.7},
	{"/webmail", "webmail", 0.8},
}

// supplierPortalFingerprints identifies supplier/vendor systems.
var supplierPortalFingerprints = []struct {
	Pattern    string
	VendorType string
	Confidence float64
}{
	{"/supplier", "supplier portal", 0.8},
	{"/vendor", "vendor portal", 0.8},
	{"/procurement", "procurement system", 0.8},
	{"/purchasing", "purchasing portal", 0.8},
	{"/sourcing", "sourcing platform", 0.8},
	{"/scm", "supply chain management", 0.8},
	{"/inventory", "inventory system", 0.7},
	{"/order", "order management", 0.6},
	{"/po", "purchase order system", 0.8},
	{"/invoice", "invoice portal", 0.7},
	{"/ap", "accounts payable", 0.8},
	{"/ariba", "SAP Ariba", 0.9},
	{"/coupa", "Coupa procurement", 0.9},
	{"/sap/srm", "SAP SRM", 0.9},
	{"/oracle/procurement", "Oracle procurement", 0.9},
	{"/gtnexus", "GT Nexus supply chain", 0.9},
	{"/flex", "Flex supply chain", 0.9},
	{"/jda", "JDA supply chain", 0.9},
	{"/manhattan", "Manhattan WMS", 0.9},
	{"/blueyonder", "Blue Yonder", 0.9},
}

// mobileBackendFingerprints identifies mobile API backends.
var mobileBackendFingerprints = []struct {
	Pattern     string
	BackendType string
	Confidence  float64
}{
	{"/api/mobile", "mobile API", 0.9},
	{"/api/v1/mobile", "mobile API v1", 0.9},
	{"/api/v2/mobile", "mobile API v2", 0.9},
	{"/mobile/api", "mobile API", 0.9},
	{"/m/api", "mobile API", 0.8},
	{"/mobi", "mobile endpoint", 0.7},
	{"/mobile", "mobile endpoint", 0.6},
	{"/ios", "iOS API", 0.8},
	{"/android", "Android API", 0.8},
	{"/app/api", "app API", 0.8},
	{"/app/v1", "app API v1", 0.8},
	{"/graphql", "GraphQL API", 0.7},
	{"/graphql/mobile", "mobile GraphQL", 0.9},
	{"firebase", "Firebase backend", 0.9},
	{".firebaseapp.com", "Firebase hosted", 0.9},
	{".firebaseio.com", "Firebase database", 0.9},
	{"/aws", "AWS mobile backend", 0.7},
	{"/amplify", "AWS Amplify", 0.9},
	{"/cognito", "AWS Cognito", 0.9},
	{"/parse", "Parse backend", 0.9},
	{"/kinvey", "Kinvey backend", 0.9},
	{"/backendless", "Backendless", 0.9},
	{"apollo-router", "Apollo GraphQL", 0.8},
	{"apollo", "Apollo GraphQL", 0.7},
	{"/hasura", "Hasura GraphQL", 0.9},
	{"/postgrest", "PostgREST API", 0.8},
	{"/supabase", "Supabase backend", 0.9},
}

func peripheralTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "peripheral",
		Description: "Discover peripheral attack surfaces: partner portals, employee apps, " +
			"supplier systems, mobile backends. These surfaces are often less monitored and " +
			"can provide initial access or lateral movement paths.",
		Schema: objSchema(map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"partner_portal", "employee_app", "supplier_portal", "mobile_backend"},
				"description": "Type of peripheral surface to discover",
			},
			"target_host": strParam("Base target host for discovery"),
			"depth": map[string]any{
				"type":        "integer",
				"minimum":     1,
				"maximum":     5,
				"description": "Discovery depth (default 1)",
			},
		}),
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var req PeripheralRequest
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf(fmt.Sprintf("peripheral: invalid arguments: %v", err)), nil
			}

			switch req.Action {
			case "partner_portal":
				return discoverPartnerPortal(ctx, &req, tc)
			case "employee_app":
				return discoverEmployeeApp(ctx, &req, tc)
			case "supplier_portal":
				return discoverSupplierPortal(ctx, &req, tc)
			case "mobile_backend":
				return discoverMobileBackend(ctx, &req, tc)
			default:
				return actool.Errorf(fmt.Sprintf("peripheral: unknown action: %s", req.Action)), nil
			}
		},
	})
}

func discoverPartnerPortal(ctx context.Context, req *PeripheralRequest, tc *actool.ToolContext) (actool.Result, error) {
	result := &PeripheralResult{
		Status:     "discovered",
		Action:     "partner_portal",
		Discovered: []PeripheralSurface{},
		Summary:    fmt.Sprintf("Partner portal discovery for %s", req.TargetHost),
		NextSteps: []string{
			"Test for default credentials on partner portals",
			"Check for password reset flaws",
			"Enumerate partner users and relationships",
			"Test for IDOR in partner context",
		},
	}

	for _, fp := range partnerPortalFingerprints[:10] {
		surface := PeripheralSurface{
			Type:       "partner_portal",
			Host:       req.TargetHost,
			URL:        peripheralURL(req.TargetHost, fp.Pattern),
			Title:      fp.Platform,
			Confidence: fp.Confidence,
			Indicators: []string{fp.Pattern},
		}
		if peripheralSurfaceExists(ctx, surface.URL) {
			result.Discovered = append(result.Discovered, surface)
		}
	}

	return jsonResult(result)
}

func discoverEmployeeApp(ctx context.Context, req *PeripheralRequest, tc *actool.ToolContext) (actool.Result, error) {
	result := &PeripheralResult{
		Status:     "discovered",
		Action:     "employee_app",
		Discovered: []PeripheralSurface{},
		Summary:    fmt.Sprintf("Employee app discovery for %s", req.TargetHost),
		NextSteps: []string{
			"Test for authentication bypass on employee apps",
			"Check for privilege escalation paths",
			"Enumerate internal users and roles",
			"Test for sensitive data exposure",
		},
	}

	for _, fp := range employeeAppFingerprints[:10] {
		surface := PeripheralSurface{
			Type:       "employee_app",
			Host:       req.TargetHost,
			URL:        peripheralURL(req.TargetHost, fp.Pattern),
			Title:      fp.AppType,
			Confidence: fp.Confidence,
			Indicators: []string{fp.Pattern},
		}
		if peripheralSurfaceExists(ctx, surface.URL) {
			result.Discovered = append(result.Discovered, surface)
		}
	}

	return jsonResult(result)
}

func discoverSupplierPortal(ctx context.Context, req *PeripheralRequest, tc *actool.ToolContext) (actool.Result, error) {
	result := &PeripheralResult{
		Status:     "discovered",
		Action:     "supplier_portal",
		Discovered: []PeripheralSurface{},
		Summary:    fmt.Sprintf("Supplier portal discovery for %s", req.TargetHost),
		NextSteps: []string{
			"Test for supplier registration flaws",
			"Check for supplier data leakage",
			"Enumerate supplier relationships",
			"Test for PO/invoice manipulation",
		},
	}

	for _, fp := range supplierPortalFingerprints[:10] {
		surface := PeripheralSurface{
			Type:       "supplier_portal",
			Host:       req.TargetHost,
			URL:        peripheralURL(req.TargetHost, fp.Pattern),
			Title:      fp.VendorType,
			Confidence: fp.Confidence,
			Indicators: []string{fp.Pattern},
		}
		if peripheralSurfaceExists(ctx, surface.URL) {
			result.Discovered = append(result.Discovered, surface)
		}
	}

	return jsonResult(result)
}

func discoverMobileBackend(ctx context.Context, req *PeripheralRequest, tc *actool.ToolContext) (actool.Result, error) {
	result := &PeripheralResult{
		Status:     "discovered",
		Action:     "mobile_backend",
		Discovered: []PeripheralSurface{},
		Summary:    fmt.Sprintf("Mobile backend discovery for %s", req.TargetHost),
		NextSteps: []string{
			"Test mobile API for authentication flaws",
			"Check for JWT/Firebase token issues",
			"Enumerate mobile app users",
			"Test for certificate pinning bypass",
		},
	}

	for _, fp := range mobileBackendFingerprints[:10] {
		surface := PeripheralSurface{
			Type:       "mobile_backend",
			Host:       req.TargetHost,
			URL:        peripheralURL(req.TargetHost, fp.Pattern),
			Title:      fp.BackendType,
			Confidence: fp.Confidence,
			Indicators: []string{fp.Pattern},
		}
		if peripheralSurfaceExists(ctx, surface.URL) {
			result.Discovered = append(result.Discovered, surface)
		}
	}

	return jsonResult(result)
}

func peripheralURL(target, path string) string {
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	return strings.TrimRight(target, "/") + "/" + strings.TrimLeft(path, "/")
}

func peripheralSurfaceExists(ctx context.Context, rawURL string) bool {
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, rawURL, nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err == nil && resp.StatusCode == http.StatusMethodNotAllowed {
		resp.Body.Close()
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err == nil {
			resp, err = client.Do(req)
		}
	}
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusMovedPermanently || resp.StatusCode == http.StatusFound
}

var peripheralDefaultAgents = []string{"worker"}

func (s *Server) peripheralTools() []actool.CoreTool {
	return []actool.CoreTool{peripheralTool()}
}

func (s *Server) seedPeripheralTools() error {
	for _, t := range s.peripheralTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(peripheralDefaultAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}
