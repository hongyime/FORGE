package server

import (
	"encoding/base64"
	"encoding/json"
	"sort"
	"strings"
)

// CI and developer token files: .npmrc, .pypirc, .netrc, .git-credentials,
// Docker config auth blocks, GitHub CLI hosts.yml and .env-style files. Each
// token is masked at construction, and URL/netrc parsing keeps the host as the
// domain so a reuse decision can scope the credential.

// ParseCITokenFile reads token-bearing developer config files. A JSON document
// is handled as a Docker config (the only JSON token file in this set); all
// other formats are parsed line by line.
func ParseCITokenFile(source, originTarget string, content []byte) []CredFact {
	if strings.TrimSpace(originTarget) == "" {
		return nil
	}
	text := limitCredInput(content)
	if strings.HasPrefix(strings.TrimSpace(text), "{") {
		return parseDockerConfig(source, originTarget, text)
	}
	sink := newCredFactSink()
	if base := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(source), ".")); base == "netrc" || strings.HasSuffix(strings.ToLower(source), "/.netrc") {
		parseNetrc(source, originTarget, text, sink)
	}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(strings.ToLower(line), "machine ") ||
			strings.HasPrefix(strings.ToLower(line), "default ") ||
			strings.HasPrefix(strings.ToLower(line), "login ") {
			continue
		}
		if ciCredentialFromURL(source, originTarget, line, sink) {
			continue
		}
		key, value := splitConfigLine(line)
		if key == "" {
			continue
		}
		kind := ciSecretKind(strings.ToLower(key))
		if kind == "" || strings.TrimSpace(value) == "" {
			continue
		}
		sink.add(newCredFact(source, originTarget, "", "", kind, value))
	}
	return sink.list()
}

func parseDockerConfig(source, originTarget, text string) []CredFact {
	var doc struct {
		Auths map[string]struct {
			Auth          string `json:"auth"`
			IdentityToken string `json:"identitytoken"`
		} `json:"auths"`
	}
	if err := json.Unmarshal([]byte(text), &doc); err != nil || len(doc.Auths) == 0 {
		return nil
	}
	sink := newCredFactSink()
	registries := make([]string, 0, len(doc.Auths))
	for registry := range doc.Auths {
		registries = append(registries, registry)
	}
	sort.Strings(registries)
	for _, registry := range registries {
		entry := doc.Auths[registry]
		if entry.IdentityToken != "" {
			sink.add(newCredFact(source, originTarget, "", registry, "docker-token", entry.IdentityToken))
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(entry.Auth))
		if err != nil {
			continue
		}
		user, password, ok := strings.Cut(string(raw), ":")
		if !ok || password == "" {
			continue
		}
		sink.add(newCredFact(source, originTarget, user, registry, "docker-basic", password))
	}
	return sink.list()
}

func parseNetrc(source, originTarget, text string, sink *credFactSink) {
	fields := strings.Fields(text)
	host, user := "", ""
	for i := 0; i < len(fields); i++ {
		switch fields[i] {
		case "machine":
			if i+1 < len(fields) {
				host = fields[i+1]
				i++
			}
		case "default":
			host = ""
		case "login":
			if i+1 < len(fields) {
				user = fields[i+1]
				i++
			}
		case "password":
			if i+1 < len(fields) {
				if pass := fields[i+1]; pass != "" {
					sink.add(newCredFact(source, originTarget, user, host, "netrc-password", pass))
				}
				i++
			}
			user = ""
		}
	}
}

func ciCredentialFromURL(source, originTarget, line string, sink *credFactSink) bool {
	scheme := strings.Index(line, "://")
	if scheme < 0 {
		return false
	}
	rest := line[scheme+3:]
	at := strings.LastIndex(rest, "@")
	if at <= 0 {
		return false
	}
	userinfo, host := rest[:at], rest[at+1:]
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	user, pass, ok := strings.Cut(userinfo, ":")
	if !ok || pass == "" {
		return false
	}
	sink.add(newCredFact(source, originTarget, user, host, "url-credential", pass))
	return true
}

// splitConfigLine accepts both INI/key=value and YAML-style key: value forms.
func splitConfigLine(line string) (key, value string) {
	if i := strings.Index(line, "="); i > 0 {
		return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:])
	}
	if i := strings.Index(line, ":"); i > 0 {
		return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:])
	}
	return "", ""
}

func ciSecretKind(key string) string {
	switch {
	case strings.Contains(key, "authtoken"):
		return "npm-token"
	case strings.Contains(key, "oauth_token"):
		return "oauth-token"
	case strings.Contains(key, "api_key"), strings.Contains(key, "api-key"):
		return "api-key"
	case strings.Contains(key, "private_key"):
		return ""
	case strings.HasPrefix(key, "aws_"), strings.HasPrefix(key, "azure_"), strings.HasPrefix(key, "google_"):
		return ""
	case strings.Contains(key, "secret"):
		return "ci-secret"
	case strings.Contains(key, "token"):
		return "ci-token"
	case strings.Contains(key, "passwd"), strings.Contains(key, "password"):
		return "password"
	}
	return ""
}
