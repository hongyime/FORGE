package server

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

// Azure capability parsing covers three inputs: CloudPEASS AzurePEAS analysis
// documents, CloudFox Azure artifacts, and ROADrecon Entra objects. Malformed
// input degrades to no facts; it never invents a permission.
const azureCapabilityMaxFacts = 200

var (
	// azureJWTPattern matches Entra/ARM bearer tokens and SAS-less JWTs.
	azureJWTPattern = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	// azureSASSignature matches a SAS `sig` query component.
	azureSASSignature = regexp.MustCompile(`(?i)\b(?:sig|skoid|sktid)=([^&\s"']+)`)
	// azureStorageKey matches a storage AccountKey assignment.
	azureStorageKey = regexp.MustCompile(`(?i)(AccountKey=)[A-Za-z0-9+/=]{20,}`)
	// azureJSONSecret scrubs secret-bearing JSON fields from any text.
	azureJSONSecret = regexp.MustCompile(`"(access_token|accessToken|refresh_token|refreshToken|client_secret|clientSecret|password|secret)"\s*:\s*"[^"]*"`)
	// azureARMPermissionPattern is the plain-text fallback for ARM actions.
	azureARMPermissionPattern = regexp.MustCompile(`\b(Microsoft\.[A-Za-z][A-Za-z0-9]*/[A-Za-z0-9][A-Za-z0-9/._-]{2,120})\b`)
	// azureGraphPermissionPattern is the plain-text fallback for Graph scopes.
	azureGraphPermissionPattern = regexp.MustCompile(`\b([A-Z][A-Za-z0-9]+\.(?:Read|ReadWrite|Write|Manage|Create|Delete|Send|FullControl|AccessAsUser)[A-Za-z.]*)\b`)
)

// parseAzureCapabilityFacts parses stdout plus optional loot documents.
func parseAzureCapabilityFacts(stdout string, loot [][]byte, source string) []azureCapabilityFact {
	var out []azureCapabilityFact
	if strings.TrimSpace(stdout) != "" {
		out = append(out, parseAzureCapabilityDocument([]byte(stdout), source)...)
	}
	for _, doc := range loot {
		out = append(out, parseAzureCapabilityDocument(doc, source)...)
		if len(out) >= azureCapabilityMaxFacts {
			break
		}
	}
	return out
}

// AzureCredentialType represents a classified Azure credential type.
type AzureCredentialType struct {
	Type     string `json:"type"`     // sas_token, service_principal, storage_key, kudu_token
	Scope    string `json:"scope"`    // Resource scope (e.g., "https://storage.azure.com")
	Expiry   string `json:"expiry"`   // Expiration timestamp if present
	Masked   string `json:"masked"`   // Masked credential (never raw secret)
	Source   string `json:"source"`   // Where credential was found
}

// ClassifyAzureCredential attempts to classify an Azure credential string.
// Returns nil if the string is not a recognized credential type.
func ClassifyAzureCredential(s, source string) *AzureCredentialType {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}

	// SAS token detection
	if strings.Contains(strings.ToLower(s), "sig=") || strings.Contains(strings.ToLower(s), "sv=") {
		scope := "storage"
		if strings.Contains(s, "?") {
			if u, err := parseSASURL(s); err == nil && u != "" {
				scope = u
			}
		}
		return &AzureCredentialType{
			Type:   "sas_token",
			Scope:  scope,
			Masked: "sig=***",
			Source: source,
		}
	}

	// Storage key detection
	if azureStorageKey.MatchString(s) {
		return &AzureCredentialType{
			Type:   "storage_key",
			Scope:  "storage",
			Masked: "AccountKey=***",
			Source: source,
		}
	}

	// Service principal (client_id + client_secret pattern)
	if strings.Contains(strings.ToLower(s), "client_id") && strings.Contains(strings.ToLower(s), "client_secret") {
		return &AzureCredentialType{
			Type:   "service_principal",
			Scope:  "https://graph.microsoft.com",
			Masked: "client_secret=***",
			Source: source,
		}
	}

	// Kudu token (SCM endpoint with JWT)
	if strings.Contains(strings.ToLower(s), "scm") && strings.Contains(s, "eyJ") {
		return &AzureCredentialType{
			Type:   "kudu_token",
			Scope:  "scm",
			Masked: "token=***",
			Source: source,
		}
	}

	return nil
}

func parseSASURL(s string) (string, error) {
	// Extract host from URL or return empty
	if idx := strings.Index(s, "https://"); idx >= 0 {
		rest := s[idx+8:]
		if end := strings.Index(rest, "/"); end > 0 {
			return rest[:end], nil
		}
		if end := strings.Index(rest, "?"); end > 0 {
			return rest[:end], nil
		}
	}
	return "", nil
}

func parseAzureCapabilityDocument(data []byte, source string) []azureCapabilityFact {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil
	}
	if !json.Valid([]byte(trimmed)) {
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			return nil
		}
		return textAzureCapabilityFacts(trimmed, source)
	}
	var doc any
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return nil
	}
	var out []azureCapabilityFact
	collectAzureCapabilityNode(doc, source, 0, &out)
	return out
}

func collectAzureCapabilityNode(node any, source string, depth int, out *[]azureCapabilityFact) {
	if depth > 8 || len(*out) >= azureCapabilityMaxFacts {
		return
	}
	switch v := node.(type) {
	case map[string]any:
		if collectAzurePEASObject(v, source, out) {
			return
		}
		if collectAzurePermissionObject(v, source, out) {
			return
		}
		if collectAzureIdentityObject(v, source, out) {
			return
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			collectAzureCapabilityNode(v[k], source, depth+1, out)
			if len(*out) >= azureCapabilityMaxFacts {
				return
			}
		}
	case []any:
		for _, child := range v {
			collectAzureCapabilityNode(child, source, depth+1, out)
			if len(*out) >= azureCapabilityMaxFacts {
				return
			}
		}
	}
}

// collectAzurePEASObject handles one AzurePEAS analysis element.
func collectAzurePEASObject(m map[string]any, source string, out *[]azureCapabilityFact) bool {
	perms := stringList(m["permissions"])
	if len(perms) == 0 {
		return false
	}
	principal := azurePrincipalFrom(m)
	resource := "*"
	if resources := stringList(m["resources"]); len(resources) > 0 {
		resource = truncateAWSCapabilityValue(resources[0])
	}
	risks := awsRiskByAction(m["permissions_cat"])
	for _, perm := range perms {
		if strings.HasPrefix(strings.TrimSpace(perm), "-") {
			continue
		}
		service, action, ok := splitAzurePermission(perm)
		if !ok {
			continue
		}
		addAzureCapabilityFact(out, azureCapabilityFact{
			Principal: principal,
			Service:   service,
			Action:    action,
			Resource:  resource,
			Risk:      risks[strings.ToLower(perm)],
			Source:    source,
		})
	}
	return true
}

// collectAzurePermissionObject handles CloudFox rows and flat role/action rows.
func collectAzurePermissionObject(m map[string]any, source string, out *[]azureCapabilityFact) bool {
	perm := fieldString(m, "permission")
	if perm == "" {
		perm = fieldString(m, "action")
	}
	if perm == "" {
		perm = fieldString(m, "role")
	}
	if perm == "" {
		return false
	}
	if effect := strings.ToLower(fieldString(m, "effect")); effect == "deny" {
		return true
	}
	service, action, ok := splitAzurePermission(perm)
	if !ok {
		return true
	}
	resource := fieldString(m, "resource")
	if resource == "" {
		resource = fieldString(m, "scope")
	}
	if resource == "" {
		resource = fieldString(m, "name")
	}
	if resource == "" {
		resource = "*"
	}
	addAzureCapabilityFact(out, azureCapabilityFact{
		Principal: azurePrincipalFrom(m),
		Service:   service,
		Action:    action,
		Resource:  truncateAWSCapabilityValue(resource),
		Risk:      normalizeGCPRisk(fieldString(m, "risk") + fieldString(m, "severity")),
		Source:    source,
	})
	return true
}

// collectAzureIdentityObject records one Entra object (user, service principal,
// application, group or directory role) as an identity fact.
func collectAzureIdentityObject(m map[string]any, source string, out *[]azureCapabilityFact) bool {
	if len(stringList(m["permissions"])) > 0 {
		return false
	}
	upn := fieldString(m, "userPrincipalName")
	appID := fieldString(m, "appId")
	display := fieldString(m, "displayName")
	role := fieldString(m, "roleTemplateId")
	objectID := fieldString(m, "objectId")
	if upn == "" && appID == "" && display == "" && role == "" && objectID == "" {
		return false
	}
	typ := strings.ToLower(fieldString(m, "type") + fieldString(m, "odata.type"))
	action := "object"
	switch {
	case role != "":
		action = "directoryRole"
	case strings.Contains(typ, "application"):
		action = "application"
	case upn != "":
		action = "user"
	case appID != "":
		action = "servicePrincipal"
	case strings.Contains(typ, "group"):
		action = "group"
	}
	resource := display
	if resource == "" {
		resource = upn
	}
	if resource == "" {
		resource = appID
	}
	if resource == "" {
		resource = objectID
	}
	principal := upn
	if principal == "" {
		principal = appID
	}
	addAzureCapabilityFact(out, azureCapabilityFact{
		Principal: principal,
		Service:   "entra-id",
		Action:    action,
		Resource:  truncateAWSCapabilityValue(resource),
		Risk:      "unknown",
		Source:    source,
	})
	return true
}

// textAzureCapabilityFacts is the bounded plain-text fallback for CloudFox
// tables. It recognises ARM actions and Graph scopes only.
func textAzureCapabilityFacts(text, source string) []azureCapabilityFact {
	var out []azureCapabilityFact
	for _, match := range azureARMPermissionPattern.FindAllStringSubmatch(text, azureCapabilityMaxFacts) {
		service, action, ok := splitAzurePermission(match[1])
		if !ok {
			continue
		}
		addAzureCapabilityFact(&out, azureCapabilityFact{
			Service: service, Action: action, Resource: "*", Risk: "unknown", Source: source,
		})
		if len(out) >= azureCapabilityMaxFacts {
			return out
		}
	}
	for _, match := range azureGraphPermissionPattern.FindAllStringSubmatch(text, azureCapabilityMaxFacts) {
		service, action, ok := splitAzurePermission(match[1])
		if !ok {
			continue
		}
		addAzureCapabilityFact(&out, azureCapabilityFact{
			Service: service, Action: action, Resource: "*", Risk: "unknown", Source: source,
		})
		if len(out) >= azureCapabilityMaxFacts {
			return out
		}
	}
	return out
}

func addAzureCapabilityFact(out *[]azureCapabilityFact, f azureCapabilityFact) {
	if f.Service == "" || f.Action == "" || len(*out) >= azureCapabilityMaxFacts {
		return
	}
	f.Service = strings.ToLower(strings.TrimSpace(f.Service))
	f.Action = strings.TrimSpace(f.Action)
	f.Risk = normalizeGCPRisk(f.Risk)
	if f.Resource == "" {
		f.Resource = "*"
	}
	*out = append(*out, f)
}

// splitAzurePermission splits an ARM action at the first slash (service =
// resource provider) and keeps a Graph scope whole under service "graph".
func splitAzurePermission(perm string) (string, string, bool) {
	perm = strings.TrimSpace(perm)
	if perm == "" || strings.HasPrefix(perm, "-") {
		return "", "", false
	}
	if i := strings.Index(perm, "/"); i > 0 && i < len(perm)-1 {
		return strings.ToLower(perm[:i]), perm[i+1:], true
	}
	if strings.Contains(perm, ".") {
		return "graph", perm, true
	}
	return "azure", perm, true
}

func azurePrincipalFrom(raw any) string {
	switch v := raw.(type) {
	case string:
		return truncateAWSCapabilityValue(strings.TrimSpace(v))
	case map[string]any:
		for _, key := range []string{"userPrincipalName", "email", "principal", "name", "displayName", "appId", "objectId", "id"} {
			if s, ok := v[key].(string); ok && strings.TrimSpace(s) != "" {
				return truncateAWSCapabilityValue(s)
			}
		}
	}
	return ""
}

// azureCapabilityCredentialFacts extracts only credential values that already
// appeared in tool output; each fact stores a masked hint, never the value.
func azureCapabilityCredentialFacts(raw, originTarget, principal string) []CredFact {
	seen := map[string]bool{}
	var out []CredFact
	add := func(kind, secret string) {
		if secret == "" || seen[secret] {
			return
		}
		seen[secret] = true
		out = append(out, newCredFact("azure_capabilities", originTarget, principal, "", kind, secret))
	}
	for _, token := range azureJWTPattern.FindAllString(raw, azureCapabilityMaxFacts) {
		add("azure-access-token", token)
	}
	for _, match := range azureSASSignature.FindAllStringSubmatch(raw, azureCapabilityMaxFacts) {
		if len(match) == 2 {
			add("azure-sas-token", match[1])
		}
	}
	for _, match := range azureStorageKey.FindAllStringSubmatch(raw, azureCapabilityMaxFacts) {
		if len(match) == 2 {
			add("azure-storage-key", match[1])
		}
	}
	return out
}

// redactAzureCapabilityText removes token, SAS and storage-key material from
// any text that could reach a log, note or tool result.
func redactAzureCapabilityText(text string, secrets ...string) string {
	for _, secret := range secrets {
		if secret = strings.TrimSpace(secret); secret != "" {
			text = strings.ReplaceAll(text, secret, "[redacted]")
		}
	}
	text = azureStorageKey.ReplaceAllString(text, "${1}[redacted]")
	text = azureSASSignature.ReplaceAllStringFunc(text, func(match string) string {
		key, _, _ := strings.Cut(match, "=")
		return key + "=[redacted]"
	})
	text = azureJSONSecret.ReplaceAllString(text, `"${1}":"[redacted]"`)
	return azureJWTPattern.ReplaceAllStringFunc(text, func(tok string) string { return maskHint(tok, 4) })
}
