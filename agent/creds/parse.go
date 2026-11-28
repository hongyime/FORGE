package creds

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// harnessTrees lists the local config and credential stores of common AI agent
// harnesses. Paths are home-relative and missing entries are ignored, so the
// catalog also names harnesses this machine does not have -- discovery must know
// where to look on a target host, not only on the analyst's laptop.
var harnessTrees = []struct{ rel, provider string }{
	{".claude", "claude"},
	{".config/claude", "claude"},
	{".gemini", "gemini"},
	{".config/opencode", "opencode"},
	{".hermes", "hermes"},
	{".config/hermes", "hermes"},
	{".kiro", "kiro-cli"},
	{".arkcli", "arkcli"},
	{".cursor", "cursor"},
	{".config/Cursor", "cursor"},
	{".continue", "continue"},
	{".config/zed", "zed"},
	{".config/goose", "goose"},
	{".config/Code/User/globalStorage/saoudrizwan.claude-dev", "cline"},
	{".config/Code - Insiders/User/globalStorage/saoudrizwan.claude-dev", "cline"},
	{".codeium/windsurf", "windsurf"},
	{".openhands", "openhands"},
	{".config/amp", "amp"},
	{".config/crush", "crush"},
	{".qwen", "qwen"},
	{".factory", "droid"},
	{"Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev", "cline"},
	{"Library/Application Support/Cursor", "cursor"},
	{"Library/Application Support/Continue", "continue"},
	{"Library/Application Support/zed", "zed"},
	{"AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev", "cline"},
	{"AppData/Roaming/Cursor", "cursor"},
	{"AppData/Roaming/Continue", "continue"},
	{"AppData/Roaming/Zed", "zed"},
}

func (c *collector) collectCLI(ctx context.Context) {
	explicit := []struct{ rel, provider string }{
		{".claude.json", "claude"},
		{".codex/config.toml", "codex"},
		{".codex/auth.json", "codex"},
		{".config/gh/hosts.yml", "github"},
		{".aider.conf.yml", "aider"},
		// OpenCode keeps provider credentials in its data dir, not under
		// ~/.config (which only holds settings). Missing on either platform is
		// ignored, so listing both shapes is safe.
		{".local/share/opencode/auth.json", "opencode"},
		{"AppData/Roaming/opencode/auth.json", "opencode"},
		{"AppData/Local/opencode/auth.json", "opencode"},
	}
	for _, f := range explicit {
		if ctx.Err() != nil {
			return
		}
		c.scanFile(f.rel, f.rel, kindCLIConfig, f.provider)
	}
	for _, t := range harnessTrees {
		if ctx.Err() != nil {
			return
		}
		c.walkTree(ctx, t.rel, kindCLIConfig, t.provider, nil)
	}
}

// collectEnv scans token-bearing dotfiles. The .config sweep only accepts files
// literally named .env, so the walk stays bounded on large trees.
func (c *collector) collectEnv(ctx context.Context) {
	explicit := []struct{ rel, provider string }{
		{".env", ""},
		{".npmrc", "npm"},
		{".pypirc", "pypi"},
		{".aws/credentials", "aws"},
		{".netrc", "netrc"},
	}
	for _, f := range explicit {
		if ctx.Err() != nil {
			return
		}
		c.scanFile(f.rel, f.rel, kindEnvFile, f.provider)
	}
	c.walkTree(ctx, ".config", kindEnvFile, "", func(name string) bool {
		return strings.EqualFold(name, ".env")
	})
}

func (c *collector) scanFile(rel, source, kind, provider string) {
	path, err := safeJoin(c.home, rel)
	if err != nil {
		c.noteFailure(source, err)
		return
	}
	info, err := os.Lstat(path)
	if err != nil {
		c.noteFailure(source, err)
		return
	}
	if !info.Mode().IsRegular() || info.Size() > maxFileBytes {
		return
	}
	data, err := readBounded(path)
	if err != nil {
		c.noteFailure(source, err)
		return
	}
	c.parseContent(source, rel, kind, provider, data)
}

func (c *collector) parseContent(source, name, kind, provider string, data []byte) {
	if !looksText(data) {
		return
	}
	base := strings.ToLower(filepath.Base(name))
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') && json.Valid(trimmed) {
		var doc any
		if json.Unmarshal(trimmed, &doc) == nil {
			walkJSON(doc, func(path, key, value string) {
				// OpenCode-style auth documents use a bare "key" leaf under a
				// provider-map entry; accept it only when the path names a known
				// provider, so unrelated JSON keys stay ignored.
				if isCredentialKey(key) || (normalizeKey(key) == "key" && providerForKey(path, "") != "generic") {
					c.addValue(source, kind, providerForKey(path+" "+key, provider), normalizeSecret(value))
				}
			})
			return
		}
	}
	for _, line := range strings.Split(string(data), "\n") {
		if base == ".netrc" {
			fields := strings.Fields(line)
			if len(fields) >= 2 && isCredentialKey(fields[0]) {
				c.addValue(source, kind, providerForKey(fields[0], provider), normalizeSecret(fields[1]))
			}
			continue
		}
		key, raw, ok := splitKV(line)
		if !ok || !isCredentialKey(key) {
			continue
		}
		c.addValue(source, kind, providerForKey(key, provider), cleanValue(raw))
	}
}

// walkJSON emits every string leaf with the dotted path of its enclosing keys,
// so a provider held as a map key ({"deepseek":{"key":"..."}}) reaches
// providerForKey instead of falling back to the file's provider.
func walkJSON(v any, emit func(path, key, value string)) {
	walkJSONAt(v, "", emit)
}

func walkJSONAt(v any, path string, emit func(path, key, value string)) {
	switch doc := v.(type) {
	case map[string]any:
		for key, child := range doc {
			if s, ok := child.(string); ok {
				emit(path, key, s)
				continue
			}
			walkJSONAt(child, joinPath(path, key), emit)
		}
	case []any:
		for _, child := range doc {
			walkJSONAt(child, path, emit)
		}
	}
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func splitKV(line string) (key, value string, ok bool) {
	line = strings.TrimSpace(line)
	line = strings.TrimPrefix(line, "export ")
	line = strings.TrimPrefix(line, "- ")
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") ||
		strings.HasPrefix(line, "[") || strings.HasPrefix(line, "/*") {
		return "", "", false
	}
	eq := strings.IndexByte(line, '=')
	colon := strings.IndexByte(line, ':')
	switch {
	case eq > 0 && (colon < 0 || eq < colon || strings.HasPrefix(line, "//")):
		return strings.TrimSpace(line[:eq]), strings.TrimSpace(line[eq+1:]), true
	case colon > 0 && (colon+1 == len(line) || line[colon+1] == ' ' || line[colon+1] == '\t'):
		return strings.TrimSpace(line[:colon]), strings.TrimSpace(line[colon+1:]), true
	}
	return "", "", false
}

func cleanValue(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if s[0] == '"' || s[0] == '\'' {
		quote := s[0]
		if end := strings.IndexByte(s[1:], quote); end >= 0 {
			return normalizeSecret(s[1 : 1+end])
		}
		return normalizeSecret(s[1:])
	}
	if i := strings.Index(s, " #"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "\t#"); i >= 0 {
		s = s[:i]
	}
	return normalizeSecret(strings.TrimSuffix(s, ","))
}

func normalizeSecret(v string) string {
	s := strings.TrimSpace(v)
	for _, scheme := range []string{"Bearer ", "bearer ", "Basic ", "basic "} {
		if strings.HasPrefix(s, scheme) {
			s = strings.TrimSpace(s[len(scheme):])
			break
		}
	}
	return s
}

var credentialKeys = map[string]bool{
	"apikey": true, "token": true, "oauthtoken": true, "accesstoken": true,
	"refreshtoken": true, "secret": true, "password": true, "passwd": true,
	"clientsecret": true, "authtoken": true, "credential": true,
	"credentials": true, "secretkey": true, "privatekey": true,
	"sessiontoken": true, "idtoken": true, "bearer": true,
	"passwordvalue": true,
}

var credentialSuffixes = []string{
	"token", "apikey", "secret", "password", "passwd", "accesskey",
	"authtoken", "credential", "credentials", "auth",
}

func isCredentialKey(key string) bool {
	norm := normalizeKey(key)
	if norm == "" {
		return false
	}
	if credentialKeys[norm] {
		return true
	}
	for _, suffix := range credentialSuffixes {
		if strings.HasSuffix(norm, suffix) {
			return true
		}
	}
	return false
}

func normalizeKey(key string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(key) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func providerForKey(key, fallback string) string {
	up := strings.ToUpper(key)
	switch {
	case strings.Contains(up, "ANTHROPIC"), strings.Contains(up, "CLAUDE"):
		return "anthropic"
	case strings.Contains(up, "OPENAI"):
		return "openai"
	case strings.Contains(up, "DEEPSEEK"):
		return "deepseek"
	case strings.Contains(up, "GEMINI"), strings.Contains(up, "GOOGLE"):
		return "gemini"
	case strings.Contains(up, "OPENROUTER"):
		return "openrouter"
	case strings.Contains(up, "GITHUB"), strings.Contains(up, "GH_"):
		return "github"
	case strings.Contains(up, "AWS"):
		return "aws"
	case strings.Contains(up, "NPM"):
		return "npm"
	case strings.Contains(up, "PYPI"):
		return "pypi"
	}
	if fallback != "" {
		return fallback
	}
	return "generic"
}
