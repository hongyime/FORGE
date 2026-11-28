package server

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

// HTTP realism is the default-on half of OPSEC doctrine H2 that applies to
// non-browser scanners. Recipe steps that shell out to curl, nuclei or ffuf get
// a human-like header profile injected into the command, because a tool-default
// user agent (nuclei's in particular) is a known indicator of compromise.
//
// Authenticated portal flows are deliberately out of scope: they go through
// real Chromium via the shipped playwright-cli skill. Spoofing a browser with
// headers alone does not produce a credible portal session, so the profile does
// not try. See README "HTTP realism and canary discipline".
//
// The profile has no off switch. Only the behavior pacing thresholds are
// operator-tunable; this one is fixed.

// httpProfileTools are the shell HTTP clients the profile rewrites.
var httpProfileTools = map[string]bool{
	"curl":   true,
	"nuclei": true,
	"ffuf":   true,
}

// HTTPHeader is one header in canonical browser order.
type HTTPHeader struct {
	Name  string
	Value string
}

// HTTPProfile is the human-like request profile injected into scanner commands.
type HTTPProfile struct {
	UserAgent string
	// Headers are emitted in this order so the request looks like one browser,
	// not a client that happens to have copied its user agent.
	Headers []HTTPHeader

	// Persona identity. These describe who the profile claims to be so every
	// layer below the header injection (TLS at the proxy, the capture browser)
	// can present a surface consistent with the advertised User-Agent. A zero
	// value is the Chrome/Windows persona (index 0) for backward compatibility.
	Platform       string    // navigator.platform, e.g. "Win32", "MacIntel"
	AcceptLanguage string    // the Accept-Language this persona sends
	TLSTarget      TLSTarget // the ClientHello the proxy must impersonate

	// ProxyURL, when set, routes proxy-capable tools (curl/nuclei/ffuf) through
	// the recording proxy via their explicit proxy flag, so their upstream TLS
	// also gets the persona's uTLS ClientHello (L2-2). Empty = no proxy flag
	// (honest header-only fallback).
	ProxyURL string
}

// TLSTarget names the ClientHello fingerprint the recording proxy impersonates
// for a persona. The proxy maps it to a uTLS ClientHelloID (L2-1); until then it
// records the intended target in evidence.
type TLSTarget string

const (
	TLSChrome  TLSTarget = "chrome"
	TLSFirefox TLSTarget = "firefox"
	TLSSafari  TLSTarget = "safari"
)

// DefaultHTTPProfile returns the built-in desktop-Chrome profile. The version
// is kept current with the Chrome stable line so it does not read as a stale
// client.
func DefaultHTTPProfile() *HTTPProfile {
	return &HTTPProfile{
		UserAgent:      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
		Platform:       "Win32",
		AcceptLanguage: "en-US,en;q=0.9",
		TLSTarget:      TLSChrome,
		Headers: []HTTPHeader{
			{"User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"},
			{"Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"},
			{"Accept-Encoding", "gzip, deflate, br, zstd"},
			{"Accept-Language", "en-US,en;q=0.9"},
			{"Upgrade-Insecure-Requests", "1"},
			{"Sec-Fetch-Dest", "document"},
			{"Sec-Fetch-Mode", "navigate"},
			{"Sec-Fetch-Site", "none"},
			{"Sec-Fetch-User", "?1"},
		},
	}
}

// personaSet is the curated, rotatable persona list. Index 0 is byte-identical
// to DefaultHTTPProfile() so nothing changes until a rotator selects another.
// Each persona is hand-verified internally consistent: the UA platform token,
// the Sec-CH-UA-Platform header, the Platform field, and the TLSTarget all name
// the same OS/browser. A generator is deliberately avoided -- it reintroduces the
// UA/TLS mismatch this persona model exists to remove.
//
// Refresh cadence: bump these UAs and TLS targets in the same change that bumps
// DefaultHTTPProfile's Chrome version (see the package doc).
func personaSet() []*HTTPProfile {
	chromeWin := DefaultHTTPProfile()
	chromeWin.Headers = withClientHints(chromeWin.Headers,
		`"Chromium";v="141", "Google Chrome";v="141", "Not?A_Brand";v="24"`, "?0", `"Windows"`)

	chromeMac := &HTTPProfile{
		UserAgent:      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
		Platform:       "MacIntel",
		AcceptLanguage: "en-US,en;q=0.9",
		TLSTarget:      TLSChrome,
		Headers: withClientHints([]HTTPHeader{
			{"User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"},
			{"Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"},
			{"Accept-Encoding", "gzip, deflate, br, zstd"},
			{"Accept-Language", "en-US,en;q=0.9"},
			{"Upgrade-Insecure-Requests", "1"},
			{"Sec-Fetch-Dest", "document"},
			{"Sec-Fetch-Mode", "navigate"},
			{"Sec-Fetch-Site", "none"},
			{"Sec-Fetch-User", "?1"},
		}, `"Chromium";v="141", "Google Chrome";v="141", "Not?A_Brand";v="24"`, "?0", `"macOS"`),
	}

	firefoxWin := &HTTPProfile{
		UserAgent:      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
		Platform:       "Win32",
		AcceptLanguage: "en-US,en;q=0.5",
		TLSTarget:      TLSFirefox,
		// Firefox sends no Sec-CH-UA client hints and no Sec-Fetch-User; its
		// header set and order differ from Chrome's on purpose.
		Headers: []HTTPHeader{
			{"User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"},
			{"Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"},
			{"Accept-Encoding", "gzip, deflate, br, zstd"},
			{"Accept-Language", "en-US,en;q=0.5"},
			{"Upgrade-Insecure-Requests", "1"},
			{"Sec-Fetch-Dest", "document"},
			{"Sec-Fetch-Mode", "navigate"},
			{"Sec-Fetch-Site", "none"},
		},
	}

	safariMac := &HTTPProfile{
		UserAgent:      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
		Platform:       "MacIntel",
		AcceptLanguage: "en-US,en;q=0.9",
		TLSTarget:      TLSSafari,
		// Safari sends no Sec-CH-UA and no Sec-Fetch-User; header order follows
		// WebKit, not Chromium.
		Headers: []HTTPHeader{
			{"User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"},
			{"Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
			{"Accept-Encoding", "gzip, deflate, br"},
			{"Accept-Language", "en-US,en;q=0.9"},
			{"Upgrade-Insecure-Requests", "1"},
			{"Sec-Fetch-Dest", "document"},
			{"Sec-Fetch-Mode", "navigate"},
			{"Sec-Fetch-Site", "none"},
		},
	}

	return []*HTTPProfile{chromeWin, chromeMac, firefoxWin, safariMac}
}

// withClientHints inserts the Chromium Sec-CH-UA client-hint trio right after
// the User-Agent header, preserving browser order (client hints follow UA).
func withClientHints(h []HTTPHeader, ua, mobile, platform string) []HTTPHeader {
	hints := []HTTPHeader{
		{"Sec-CH-UA", ua},
		{"Sec-CH-UA-Mobile", mobile},
		{"Sec-CH-UA-Platform", platform},
	}
	out := make([]HTTPHeader, 0, len(h)+len(hints))
	out = append(out, h[0])
	out = append(out, hints...)
	out = append(out, h[1:]...)
	return out
}

// PersonaByIndex returns persona i, wrapping modulo the set size. Index 0 is the
// default Chrome/Windows persona. Never returns nil.
func PersonaByIndex(i int) *HTTPProfile {
	set := personaSet()
	if i < 0 {
		i = -i
	}
	return set[i%len(set)]
}

// PersonaCount is the number of curated personas.
func PersonaCount() int { return len(personaSet()) }

// RandomPersona returns a persona chosen deterministically from seed, so a given
// task id always maps to the same persona across resume.
func RandomPersona(seed int64) *HTTPProfile {
	if seed < 0 {
		seed = -seed
	}
	return PersonaByIndex(int(seed % int64(PersonaCount())))
}

// PersonaForTaskID returns the persona index and persona for a task, seeded by
// task id and stable across resume. It is the single selection rule shared by
// the recipe harden seam (L1-2) and the browser capture path (L3-1) so a task's
// tool traffic and its browser capture wear the same identity.
func PersonaForTaskID(taskID int64) (int, *HTTPProfile) {
	n := PersonaCount()
	if n == 0 {
		return 0, DefaultHTTPProfile()
	}
	idx := int(((taskID % int64(n)) + int64(n)) % int64(n))
	return idx, PersonaByIndex(idx)
}

// withProxy returns a shallow copy of the persona with ProxyURL set, so routing
// is per-task without mutating the shared curated persona in personaSet().
func (p *HTTPProfile) withProxy(proxyURL string) *HTTPProfile {
	if p == nil {
		return nil
	}
	cp := *p
	cp.ProxyURL = proxyURL
	return &cp
}

// defaultHTTPProfile is the process-wide profile the recipe hook uses.
var defaultHTTPProfile = DefaultHTTPProfile()

// curlUAFlag matches `-A` as a standalone curl flag. `-a` is a different,
// case-sensitive flag, so the match is case-sensitive on purpose.
var curlUAFlag = regexp.MustCompile(`(^|\s)-A(\s|$)`)

// ApplyToCommand injects the default profile into command. It is the
// package-level entry point for callers that do not need a custom profile.
func ApplyToCommand(tool, command string) (string, bool) {
	return defaultHTTPProfile.ApplyToCommand(tool, command)
}

// ApplyToCommand injects the profile into command when tool is one of the
// supported HTTP clients and appears at a shell command position. It reports
// whether the profile applies (injected now or already present).
//
// The operator's explicit choice wins: a command that already sets a user
// agent through -A, --user-agent or a User-Agent header is left untouched.
//
// Applying twice is idempotent because the injected user agent is itself the
// marker. Flags are inserted immediately after the tool word, so every quoted
// argument in the original command is preserved byte-for-byte.
func (p *HTTPProfile) ApplyToCommand(tool, command string) (string, bool) {
	tool = strings.ToLower(strings.TrimSpace(tool))
	if !httpProfileTools[tool] || strings.TrimSpace(command) == "" {
		return command, false
	}
	if p == nil {
		p = DefaultHTTPProfile()
	}
	if strings.Contains(command, p.UserAgent) {
		return command, true
	}
	if hasExplicitUserAgent(tool, command) {
		return command, false
	}
	ends := commandToolOffsets(command, tool)
	if len(ends) == 0 {
		return command, false
	}
	flags := p.flagsFor(tool)
	out := command
	for i := len(ends) - 1; i >= 0; i-- {
		out = out[:ends[i]] + " " + flags + out[ends[i]:]
	}
	return out, true
}

// flagsFor renders the tool-specific flag string. Values are single-quoted, so
// spaces and `;q=` do not need escaping and cannot break the shell.
//
// shortcut: nuclei and ffuf are Go clients that sort headers themselves and
// decompress gzip only when they set Accept-Encoding, so they get the header
// values (including a browser user agent) but not Accept-Encoding; curl gets
// --compressed, which negotiates and decodes. Upgrade if a target is shown to
// fingerprint header order on those tools.
func (p *HTTPProfile) flagsFor(tool string) string {
	parts := make([]string, 0, 2*len(p.Headers)+3)
	if tool == "curl" {
		parts = append(parts, "--compressed")
	}
	// Route proxy-capable tools through the recording proxy via their EXPLICIT
	// proxy flag (verified 2026-11-02: these take flags, not HTTP_PROXY env), so
	// their upstream TLS gets the persona's uTLS ClientHello too (L2-2). A tool
	// with no known proxy flag silently keeps header-only realism; the capability
	// assertion (ProxyFlagForTool) is what makes that gap visible to the caller.
	if p.ProxyURL != "" {
		if flag := proxyFlagForTool(tool); flag != "" {
			parts = append(parts, flag, shellQuote(p.ProxyURL))
		}
	}
	for _, h := range p.Headers {
		if h.Name == "Accept-Encoding" {
			continue
		}
		parts = append(parts, "-H", shellQuote(h.Name+": "+h.Value))
	}
	return strings.Join(parts, " ")
}

// proxyFlagForTool returns the explicit proxy flag for a tool, or "" when the
// tool has no known proxy flag (-> honest header-only fallback). Verified flags:
// curl -x, nuclei -proxy, ffuf -x.
func proxyFlagForTool(tool string) string {
	switch strings.ToLower(tool) {
	case "curl", "ffuf":
		return "-x"
	case "nuclei":
		return "-proxy"
	default:
		return ""
	}
}

// hasExplicitUserAgent reports whether the command already chooses a user agent.
func hasExplicitUserAgent(tool, command string) bool {
	low := strings.ToLower(command)
	if strings.Contains(low, "user-agent:") || strings.Contains(low, "--user-agent") {
		return true
	}
	return tool == "curl" && curlUAFlag.MatchString(command)
}

// registerCommandHosts extracts the target hosts a bash command will contact
// (from http(s):// URLs in the command) and registers each with the given TLS
// target via reg, so the recording proxy presents the matching uTLS ClientHello
// per host. Best-effort: a command with no parseable URL registers nothing.
func registerCommandHosts(input json.RawMessage, target string, reg func(host, target string)) {
	if reg == nil || target == "" {
		return
	}
	var in map[string]any
	if err := json.Unmarshal(input, &in); err != nil {
		return
	}
	command, _ := in["command"].(string)
	if command == "" {
		return
	}
	for _, raw := range urlToken.FindAllString(command, -1) {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			reg(u.Hostname(), target)
		}
	}
}

// hardenRecipeBashInput applies the HTTP profile and the canary guard to one
// Bash tool input. It is the single seam at the recipe step boundary: a command
// that touches a canary host is refused before the shell runs, and an HTTP
// scanner command is rewritten in place. Non-Bash inputs pass through.
//
// profile selects the persona whose headers are injected; a nil profile falls
// back to the process-wide default (persona 0), so existing callers are
// unchanged.
func hardenRecipeBashInput(input json.RawMessage, profile *HTTPProfile) (json.RawMessage, error) {
	if profile == nil {
		profile = defaultHTTPProfile
	}
	var in map[string]any
	if err := json.Unmarshal(input, &in); err != nil {
		return input, nil
	}
	command, _ := in["command"].(string)
	if strings.TrimSpace(command) == "" {
		return input, nil
	}
	if err := CheckDiscoveredCommand(command); err != nil {
		return input, err
	}
	tool := primaryCommandTool(command)
	if tool == "" {
		return input, nil
	}
	rewritten, applied := profile.ApplyToCommand(tool, command)
	if !applied || rewritten == command {
		return input, nil
	}
	in["command"] = rewritten
	encoded, err := json.Marshal(in)
	if err != nil {
		return input, err
	}
	return encoded, nil
}

// primaryCommandTool returns the supported HTTP client invoked earliest in the
// command, or "" when none appears at a command position.
func primaryCommandTool(command string) string {
	best := ""
	bestEnd := -1
	for tool := range httpProfileTools {
		for _, end := range commandToolOffsets(command, tool) {
			if bestEnd == -1 || end < bestEnd {
				best, bestEnd = tool, end
			}
		}
	}
	return best
}

// commandToolOffsets returns the byte offsets immediately after each occurrence
// of tool as a shell command word (start of string, or after ; && || | newline
// or a subshell paren). Quoted regions are skipped so a tool name inside an
// argument never matches. Leading env assignments (`FOO=bar curl ...`) are
// skipped too.
func commandToolOffsets(command, tool string) []int {
	var offsets []int
	atCommandStart := true
	i := 0
	for i < len(command) {
		c := command[i]
		if c == ' ' || c == '\t' || c == '\r' {
			i++
			continue
		}
		if c == '\n' || c == ';' || c == '|' || c == '&' || c == '(' || c == ')' {
			atCommandStart = true
			i++
			continue
		}
		if c == '#' {
			for i < len(command) && command[i] != '\n' {
				i++
			}
			continue
		}
		if c == '<' || c == '>' {
			// Redirection operator: the next word is a file, not a command.
			// Consume it so the scan always advances (scanShellWord stops on
			// these bytes without consuming them).
			i++
			continue
		}
		word, end := scanShellWord(command, i)
		i = end
		if !atCommandStart {
			continue
		}
		if isEnvAssignment(word) {
			continue
		}
		atCommandStart = false
		if strings.EqualFold(word, tool) {
			offsets = append(offsets, end)
		}
	}
	return offsets
}

// scanShellWord consumes one shell word starting at i, honouring single and
// double quotes and backslash escapes. It returns the unquoted word and the
// index of the first byte that is not part of it.
func scanShellWord(s string, i int) (string, int) {
	var b strings.Builder
	quote := byte(0)
	for i < len(s) {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
				i++
				continue
			}
			if quote == '"' && c == '\\' && i+1 < len(s) {
				b.WriteByte(s[i+1])
				i += 2
				continue
			}
			b.WriteByte(c)
			i++
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			i++
		case '\\':
			if i+1 < len(s) {
				b.WriteByte(s[i+1])
				i += 2
			} else {
				i++
			}
		case ' ', '\t', '\r', '\n', ';', '|', '&', '(', ')', '<', '>':
			return b.String(), i
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String(), i
}

// isEnvAssignment reports whether word is a leading shell variable assignment.
func isEnvAssignment(word string) bool {
	eq := strings.IndexByte(word, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := word[i]
		if c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (i > 0 && c >= '0' && c <= '9') {
			continue
		}
		return false
	}
	return true
}
