package server

import (
	"encoding/json"
	"sort"
	"strings"
)

// Cloud CLI artifacts: AWS shared credentials/config (INI), gcloud application
// default credentials, and any JSON credential document whose keys name a
// token, secret or private key. Only values matching a known secret key are
// read; harmless metadata (project, region, token_type) is ignored.

// ParseCloudCLIConfig reads an AWS-style INI file or a JSON credential
// document. Access key ids are treated as secrets too, so even an identifier
// only ever appears as a masked hint.
func ParseCloudCLIConfig(source, originTarget string, content []byte) []CredFact {
	if strings.TrimSpace(originTarget) == "" {
		return nil
	}
	sink := newCredFactSink()
	text := limitCredInput(content)
	if strings.HasPrefix(strings.TrimSpace(text), "{") {
		var doc any
		if err := json.Unmarshal([]byte(text), &doc); err == nil {
			walkCloudJSON(source, originTarget, doc, 0, sink)
			return sink.list()
		}
	}
	profile := ""
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			profile = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, "[profile "), "["))
			profile = strings.TrimSuffix(profile, "]")
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		kind := cloudSecretKind(strings.ToLower(strings.TrimSpace(key)))
		if kind == "" || strings.TrimSpace(value) == "" {
			continue
		}
		sink.add(newCredFact(source, originTarget, profile, "", kind, value))
	}
	return sink.list()
}

// walkCloudJSON recurses through a credential document. Depth and fact count
// are bounded so a pathological document cannot stall the parser.
func walkCloudJSON(source, origin string, node any, depth int, sink *credFactSink) {
	const maxDepth = 6
	if depth > maxDepth || sink == nil || len(sink.facts) >= credFactLimit {
		return
	}
	switch v := node.(type) {
	case map[string]any:
		username := jsonIdentity(v)
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := v[k]
			if s, ok := child.(string); ok {
				if kind := cloudSecretKind(strings.ToLower(k)); kind != "" && strings.TrimSpace(s) != "" {
					sink.add(newCredFact(source, origin, username, "", kind, s))
					continue
				}
			}
			walkCloudJSON(source, origin, child, depth+1, sink)
		}
	case []any:
		for _, child := range v {
			walkCloudJSON(source, origin, child, depth+1, sink)
		}
	}
}

// jsonIdentity returns the account identifier a cloud document already exposes
// (an email or account name), never a secret value.
func jsonIdentity(m map[string]any) string {
	for _, key := range []string{"client_email", "account", "user", "username", "principal"} {
		if s, ok := m[key].(string); ok && strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

// cloudSecretKind maps a config key to a hash/secret kind. Keys naming metadata
// (client_id, token_type, project_id, private_key_id) are identifiers, not
// secrets, and stay out of the fact stream.
func cloudSecretKind(key string) string {
	switch key {
	case "aws_access_key_id":
		return "aws-access-key-id"
	case "aws_secret_access_key":
		return "aws-secret-access-key"
	case "aws_session_token":
		return "aws-session-token"
	case "access_token":
		return "oauth-access-token"
	case "refresh_token":
		return "oauth-refresh-token"
	case "client_secret":
		return "oauth-client-secret"
	case "private_key":
		return "service-account-private-key"
	case "id_token":
		return "oidc-id-token"
	}
	if cloudSafeKey(key) {
		return ""
	}
	switch {
	case strings.HasSuffix(key, "_secret"), key == "secret":
		return "api-secret"
	case strings.HasSuffix(key, "_token"), strings.HasSuffix(key, "_password"), key == "password":
		return "api-token"
	}
	return ""
}

func cloudSafeKey(key string) bool {
	switch key {
	case "client_id", "private_key_id", "token_type", "project_id", "quota_project_id",
		"universe_domain", "type", "scope", "expires_in", "token_uri", "auth_uri":
		return true
	}
	return false
}
