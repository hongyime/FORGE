package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// statusTimeout is a hard bound: a status probe must never hang discovery
// (opencode auth list blocks forever without a TTY). stdin is always closed by
// the runner, and the child gets a non-interactive environment.
//
// Default 8s (was 3s): agy/codex fetch their account catalog over the network on
// the status call, which intermittently exceeds a tight 3s and flips a logged-in
// CLI to "needs probe". 8s absorbs a cold catalog fetch without hanging the page
// (discovery probes adapters concurrently). Override with FORGE_CLI_PROBE_TIMEOUT_SECONDS.
var statusTimeout = cliProbeTimeout()

const cliModelTurnTimeoutEnv = "FORGE_CLI_MODEL_TURN_TIMEOUT_SECONDS"

// DefaultModelTurnTimeout is the provider-specific bound for a real CLI model
// turn. Readiness/status commands use statusTimeout instead.
func DefaultModelTurnTimeout(adapter string) time.Duration {
	switch adapter {
	case "opencode", "agy":
		return 90 * time.Second
	default:
		return 60 * time.Second
	}
}

// ModelTurnTimeout resolves the optional process-wide override over the
// provider default. It applies only to model-turn probes/verification.
func ModelTurnTimeout(adapter string) time.Duration {
	if v := strings.TrimSpace(os.Getenv(cliModelTurnTimeoutEnv)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 300 {
			return time.Duration(n) * time.Second
		}
	}
	return DefaultModelTurnTimeout(adapter)
}

func cliProbeTimeout() time.Duration {
	if v := strings.TrimSpace(os.Getenv("FORGE_CLI_PROBE_TIMEOUT_SECONDS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 60 {
			return time.Duration(n) * time.Second
		}
	}
	return 8 * time.Second
}

// cliConfigPaths mirrors the credential-discovery path knowledge in
// agent/creds: only file presence is inspected, never a file's contents.
var cliConfigPaths = map[string][]string{
	AdapterCodex: {".codex/auth.json"},
	"claude":     {".claude/.credentials.json", ".claude.json"},
	"gemini":     {".gemini/oauth_creds.json"},
	"opencode":   {".local/share/opencode/auth.json", ".config/opencode/auth.json"},
	"agy":        {".gemini/antigravity-cli", ".antigravity-agent/cloud_accounts.db"},
	"pi":         {".pi/agent"},
	"copilot":    {".config/gh/hosts.yml"},
	"kiro-cli":   {".local/share/kiro-cli/data.sqlite3", ".kiro/settings"},
}

// cliConfigAppData covers Windows-only stores (APPDATA/LOCALAPPDATA).
var cliConfigAppData = map[string][]string{
	"opencode": {"opencode/auth.json"},
	"copilot":  {"GitHub CLI/hosts.yml"},
}

var cliRemediation = map[string]string{
	AdapterCodex: "run: codex login",
	"claude":     "run: claude",
	"gemini":     "run: gemini",
	"opencode":   "run: opencode auth login",
	"agy":        "run: agy",
	"copilot":    "run: gh auth login",
	"pi":         "run: pi",
	"kiro-cli":   "run: kiro-cli login",
}

var (
	reClaudeLoggedInTrue  = regexp.MustCompile(`(?i)"loggedIn"\s*:\s*true`)
	reClaudeLoggedInFalse = regexp.MustCompile(`(?i)"loggedIn"\s*:\s*false`)
	// agy models prints one `<model-id>\t<description>` row per catalog entry.
	reAgyModelRow = regexp.MustCompile(`(?m)^[A-Za-z0-9][\w.:/-]*\t`)
)

type statusOutcome struct {
	definitive  bool
	loggedIn    bool
	accountHint string
	quotaStatus string
	note        string
	authType    string
}

func authStateFromOutcome(st statusOutcome) AuthState {
	a := AuthState{Status: "unknown", Type: st.authType, Label: st.accountHint}
	if st.definitive {
		if st.loggedIn {
			a.Status = "authenticated"
		} else {
			a.Status = "unauthenticated"
		}
	}
	return a
}

var ansiRe = regexp.MustCompile(`(?:\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-9:;<=>?]*[ -/]*[@-~]|\x1b[ -~])`)

func stripANSI(s string) string {
	return ansiRe.ReplaceAllString(s, "")
}

// maskIdentifier masks an account username or identifier, e.g. "bryanseah234" -> "br...34".
func maskIdentifier(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	r := []rune(id)
	if len(r) <= 3 {
		return string(r[:1]) + "..."
	}
	if len(r) <= 5 {
		return string(r[:1]) + "..." + string(r[len(r)-1:])
	}
	return string(r[:2]) + "..." + string(r[len(r)-2:])
}

// MaskAccountHint sanitizes personal usernames or emails in an account hint while preserving provider labels.
// Every non-static hint is masked token-by-token so full usernames or display names with spaces are never returned raw.
func MaskAccountHint(hint string) string {
	return maskAccountHint(hint)
}

func maskAccountHint(hint string) string {
	hint = stripANSI(strings.TrimSpace(hint))
	if hint == "" {
		return ""
	}
	switch hint {
	case "ChatGPT", "Claude Pro", "claude-user", "Google / Antigravity", "Google / Antigravity (broker)", "AWS / Kiro", "opencode-auth", "OpenAI oauth":
		return hint
	}
	fields := strings.Fields(hint)
	if len(fields) == 0 {
		return ""
	}
	masked := make([]string, len(fields))
	for i, f := range fields {
		masked[i] = maskSingleToken(f)
	}
	return strings.Join(masked, " ")
}

// maskSingleToken masks a single token or segment within an account hint.
func maskSingleToken(token string) string {
	token = strings.TrimSpace(token)
	if token == "" {
		return ""
	}
	// Pure punctuation or delimiters (e.g. "/", "-", "|", etc.) are preserved.
	if strings.Trim(token, "()[]{}<>/-|&:;,.#*\"'`") == "" {
		return token
	}

	// Strip and preserve surrounding brackets/quotes/punctuation
	prefix := ""
	suffix := ""
	for len(token) > 0 && strings.ContainsRune("([{<\"'`", rune(token[0])) {
		prefix += string(token[0])
		token = token[1:]
	}
	for len(token) > 0 && strings.ContainsRune(")]}>\"'`,:;.", rune(token[len(token)-1])) {
		suffix = string(token[len(token)-1]) + suffix
		token = token[:len(token)-1]
	}
	if token == "" {
		return prefix + suffix
	}

	// Prefix with separator: prefix:identifier or prefix:email
	if colon := strings.Index(token, ":"); colon > 0 {
		pfx := token[:colon+1]
		rest := token[colon+1:]
		if at := strings.Index(rest, "@"); at > 0 {
			user := rest[:at]
			domain := rest[at:]
			return prefix + pfx + maskIdentifier(user) + domain + suffix
		}
		return prefix + pfx + maskIdentifier(rest) + suffix
	}

	// Email address: user@domain
	if at := strings.Index(token, "@"); at > 0 {
		user := token[:at]
		domain := token[at:]
		return prefix + maskIdentifier(user) + domain + suffix
	}

	return prefix + maskIdentifier(token) + suffix
}

func discoveryHome(seam discoverySeam) (string, bool) {
	if seam.homeDir != "" {
		return seam.homeDir, false
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", false
	}
	return home, true
}

func configPresent(name, home string, withAppData bool) bool {
	if m, err := LoadCredentialManifest(""); err == nil {
		for _, s := range m.Sources {
			if s.Adapter == name && pathExists(s.Path) {
				return true
			}
		}
	}
	for _, rel := range cliConfigPaths[name] {
		if pathExists(filepath.Join(home, filepath.FromSlash(rel))) {
			return true
		}
	}
	if !withAppData {
		return false
	}
	for _, rel := range cliConfigAppData[name] {
		for _, root := range []string{os.Getenv("APPDATA"), os.Getenv("LOCALAPPDATA")} {
			if root != "" && pathExists(filepath.Join(root, filepath.FromSlash(rel))) {
				return true
			}
		}
	}
	return false
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// socketExists requires a real Unix socket: a stale regular file at the
// broker path must never be reported as a ready broker.
func socketExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.Mode()&os.ModeSocket != 0
}

func remediationFor(name string) string {
	if name == "copilot" {
		if _, err := exec.LookPath("gh"); err != nil {
			return "install gh, then run: gh auth login"
		}
	}
	return cliRemediation[name]
}

func checkStatus(ctx context.Context, name, exe string, lead []string, seam discoverySeam) statusOutcome {
	if sock := brokerSocketFor(name); sock != "" {
		if socketExists(sock) {
			hint := name + " (broker)"
			if name == "agy" {
				hint = "Google / Antigravity (broker)"
			}
			return statusOutcome{definitive: true, loggedIn: true, accountHint: hint, quotaStatus: "unproven", note: "broker socket verified; quota unproven"}
		}
		return statusOutcome{definitive: true, note: fmt.Sprintf("broker socket %s not found; start the host broker: forge cli-broker --cli %s --exe <path>", sock, name)}
	}
	var credEnv []string
	var credPath string
	if src, ok := manifestSource(name, seam.credSourceID); ok {
		if m, err := LoadCredentialManifest(""); err == nil {
			if pathExists(src.Path) {
				credPath = src.Path
				_, env, err := m.ResolveCredentialSource(src.ID, name)
				if err != nil {
					return statusOutcome{definitive: true, note: fmt.Sprintf("credential source check failed: %v", err)}
				}
				credEnv = env
			} else if pathExists("/run/forge-cli") {
				return statusOutcome{definitive: true, note: fmt.Sprintf("credential source %s is not mounted at %s", src.ID, src.Path)}
			}
		}
	}
	switch name {
	case AdapterCodex:
		return codexStatus(ctx, exe, lead, seam.codexHome, credEnv...)
	case "claude":
		return claudeStatus(ctx, exe, lead, seam.codexHome, credEnv...)
	case "opencode":
		if out, ok := opencodeAuthFileStatus(credPath); ok {
			return out
		}
		return opencodeStatus(ctx, exe, lead, seam.codexHome, credEnv...)
	case "pi":
		return piAuthFileStatus(credPath)
	case "agy":
		return agyStatus(ctx, exe, lead, seam.codexHome, credEnv...)
	case "copilot":
		gh := seam.ghPath
		if gh == "" {
			if p, err := exec.LookPath("gh"); err == nil {
				gh = p
			}
		}
		if gh == "" {
			return statusOutcome{note: "gh not found; copilot auth cannot be verified"}
		}
		return ghStatus(ctx, gh, seam.codexHome, credEnv...)
	case "kiro-cli":
		if out, ok := kiroStoreStatus(credPath); ok {
			return out
		}
		return kiroStatus(ctx, exe, lead, seam.codexHome, credEnv...)
	}
	return statusOutcome{}
}

func codexStatus(ctx context.Context, exe string, lead []string, codexHome string, extraEnv ...string) statusOutcome {
	out, ok, timedOut := runStatusCmd(ctx, exe, append(append([]string{}, lead...), "login", "status"), codexHome, extraEnv...)
	if timedOut {
		return statusOutcome{note: "codex login probe timed out; not verified"}
	}
	low := strings.ToLower(out)
	switch {
	case ok && strings.Contains(low, "logged in"):
		hint := "ChatGPT"
		if m := regexp.MustCompile(`(?i)logged in (?:using|as)\s+([^\r\n]+)`).FindStringSubmatch(out); m != nil {
			raw := strings.TrimSpace(m[1])
			if strings.EqualFold(raw, "chatgpt") {
				hint = "ChatGPT"
			} else {
				hint = maskAccountHint(raw)
			}
		}
		return statusOutcome{definitive: true, loggedIn: true, accountHint: hint, quotaStatus: "unproven", note: "login verified; quota unproven"}
	case !ok:
		return statusOutcome{definitive: true, note: "codex reports it is not logged in"}
	case strings.Contains(low, "not logged in"):
		return statusOutcome{definitive: true, note: "codex reports it is not logged in"}
	}
	return statusOutcome{note: "codex login status gave no definitive answer"}
}

func claudeStatus(ctx context.Context, exe string, lead []string, codexHome string, extraEnv ...string) statusOutcome {
	out, ok, timedOut := runStatusCmd(ctx, exe, append(append([]string{}, lead...), "auth", "status"), codexHome, extraEnv...)
	if timedOut {
		return statusOutcome{note: "claude auth probe timed out; not verified"}
	}
	low := strings.ToLower(out)
	switch {
	case reClaudeLoggedInTrue.MatchString(out):
		return statusOutcome{definitive: true, loggedIn: true, accountHint: "claude-user", quotaStatus: "unproven", note: "login verified; quota unproven"}
	case reClaudeLoggedInFalse.MatchString(out):
		return statusOutcome{definitive: true, note: "claude reports it is not logged in"}
	case !ok && containsAny(low, "unknown command", "unexpected argument", "unrecognized", "usage:"):
		return statusOutcome{note: "claude auth status is unavailable on this version"}
	case ok && strings.Contains(low, "logged in"):
		return statusOutcome{definitive: true, loggedIn: true, accountHint: "claude-user", quotaStatus: "unproven", note: "login verified; quota unproven"}
	}
	return statusOutcome{note: "claude auth status gave no definitive answer"}
}

func opencodeStatus(ctx context.Context, exe string, lead []string, codexHome string, extraEnv ...string) statusOutcome {
	out, ok, timedOut := runStatusCmd(ctx, exe, append(append([]string{}, lead...), "auth", "list"), codexHome, extraEnv...)
	if timedOut {
		return statusOutcome{note: "opencode auth list hung; bounded at 3s; not verified, needs_probe"}
	}
	low := strings.ToLower(out)
	switch {
	case !ok:
		return statusOutcome{definitive: true, note: "opencode auth list reported no usable auth"}
	case containsAny(low, "no credentials", "not logged in", "no auth"):
		return statusOutcome{definitive: true, note: "opencode reports no credentials"}
	case containsAny(low, "oauth", "api key", "token", "logged in", "github", "anthropic", "openai", "google"):
		hint := "opencode-auth"
		if strings.Contains(low, "openai oauth") {
			hint = "OpenAI oauth"
		} else if m := regexp.MustCompile(`(?m)^\s*[**]\s+([^\r\n]+)`).FindStringSubmatch(out); m != nil {
			hint = maskAccountHint(strings.TrimSpace(m[1]))
		}
		return statusOutcome{definitive: true, loggedIn: true, accountHint: hint, quotaStatus: "unproven", note: "login verified; quota unproven"}
	}
	return statusOutcome{note: "opencode auth list gave no definitive answer"}
}

// agyStatus uses `agy models` as the cheap login signal: the command fetches
// the account catalog, so a parseable model row proves a live signed-in
// session. It runs no model turn and stays inside the 3s bound.
func agyStatus(ctx context.Context, exe string, lead []string, codexHome string, extraEnv ...string) statusOutcome {
	if sock := os.Getenv(AgyBrokerSocketEnv); strings.TrimSpace(sock) != "" {
		if pathExists(sock) {
			return statusOutcome{definitive: true, loggedIn: true, accountHint: "Google / Antigravity (broker)", quotaStatus: "unproven", note: "broker socket verified; quota unproven"}
		}
	}
	out, ok, timedOut := runStatusCmd(ctx, exe, append(append([]string{}, lead...), "models"), codexHome, extraEnv...)
	if timedOut {
		return statusOutcome{note: "agy models probe timed out; not verified"}
	}
	low := strings.ToLower(out)
	switch {
	case ok && reAgyModelRow.MatchString(out):
		return statusOutcome{definitive: true, loggedIn: true, accountHint: "Google / Antigravity", quotaStatus: "unproven", note: "catalog verified; quota unproven"}
	case !ok:
		return statusOutcome{definitive: true, note: "agy reports it is not logged in"}
	case containsAny(low, "not logged in", "no models", "unauthenticated", "unauthorized", "authentication required"):
		return statusOutcome{definitive: true, note: "agy reports it is not logged in"}
	}
	return statusOutcome{note: "agy models gave no definitive answer"}
}

func ghStatus(ctx context.Context, gh, codexHome string, extraEnv ...string) statusOutcome {
	out, ok, timedOut := runStatusCmd(ctx, gh, []string{"auth", "status"}, codexHome, extraEnv...)
	if timedOut {
		return statusOutcome{note: "gh auth probe timed out; not verified"}
	}
	if ok {
		hint := "copilot"
		if m := regexp.MustCompile(`(?i)account\s+([A-Za-z0-9_-]+)`).FindStringSubmatch(out); m != nil {
			hint = "github.com:" + maskIdentifier(m[1])
		}
		return statusOutcome{
			definitive:  true,
			loggedIn:    true,
			accountHint: hint,
			quotaStatus: "unproven",
			note:        "login verified; quota unproven",
		}
	}
	return statusOutcome{definitive: true, note: "gh reports it is not logged in"}
}

// modelIDRe accepts one provider-qualified model id token and nothing that
// could be prose or a secret.
var modelIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:+@-]*(/[A-Za-z0-9._:+@-]+)+$`)

// listModels runs the adapter's catalog command under the usual short bound and
// keeps only well-formed, provider-qualified ids (deduplicated, capped).
func listModels(ctx context.Context, exe string, args []string, codexHome string) []string {
	out, _, timedOut := runStatusCmd(ctx, exe, args, codexHome)
	if timedOut {
		return nil
	}
	return parseModelList(out)
}

// parseModelList keeps the first token of each line when it is a
// provider-qualified model id; banners, descriptions and errors are dropped.
func parseModelList(out string) []string {
	out = stripANSI(out)
	seen := map[string]bool{}
	var models []string
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		id := fields[0]
		if len(id) > 128 || seen[id] || !modelIDRe.MatchString(id) {
			continue
		}
		seen[id] = true
		models = append(models, id)
		if len(models) == 200 {
			break
		}
	}
	return models
}

func kiroStatus(ctx context.Context, exe string, lead []string, codexHome string, extraEnv ...string) statusOutcome {
	out, ok, timedOut := runStatusCmd(ctx, exe, append(append([]string{}, lead...), "whoami", "--format", "json"), codexHome, extraEnv...)
	if timedOut {
		return statusOutcome{note: "kiro-cli whoami probe timed out; not verified"}
	}
	if strings.Contains(out, "{") {
		_, apiKeyEnv := os.LookupEnv("KIRO_API_KEY")
		return kiroAuthFromWhoami(out, ok, apiKeyEnv)
	}
	out, ok, timedOut = runStatusCmd(ctx, exe, append(append([]string{}, lead...), "whoami"), codexHome, extraEnv...)
	if timedOut {
		return statusOutcome{note: "kiro-cli whoami probe timed out; not verified"}
	}
	return kiroTextAuth(out, ok)
}

// kiroAuthFromWhoami reads the first line of `kiro-cli whoami --format json`;
// an Identity Center login appends a plain-text Profile block after it.
func kiroAuthFromWhoami(out string, ok, apiKeyEnv bool) statusOutcome {
	first := strings.TrimSpace(out)
	if i := strings.IndexByte(first, '\n'); i >= 0 {
		first = first[:i]
	}
	var who struct {
		AccountType *string `json:"accountType"`
		Email       *string `json:"email"`
		Account     *string `json:"account"`
	}
	decoded := json.Unmarshal([]byte(first), &who) == nil
	switch {
	case !ok && strings.Contains(out, `"account":null`):
		return statusOutcome{definitive: true, note: "kiro-cli reports it is not logged in"}
	case !ok || !decoded:
		return statusOutcome{note: "kiro-cli whoami gave no definitive answer"}
	case who.AccountType == nil && who.Email == nil:
		return statusOutcome{note: "kiro-cli whoami JSON had no account fields"}
	case apiKeyEnv || strings.EqualFold(deref(who.AccountType), "ApiKey"):
		return statusOutcome{definitive: true, loggedIn: true, authType: "api_key", accountHint: "AWS / Kiro", quotaStatus: "unproven", note: "API key verified; quota unproven"}
	}
	hint := "AWS / Kiro"
	if email := strings.TrimSpace(deref(who.Email)); email != "" {
		hint = maskAccountHint(email)
	}
	return statusOutcome{definitive: true, loggedIn: true, authType: "oauth", accountHint: hint, quotaStatus: "unproven", note: "login verified; quota unproven"}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func kiroTextAuth(out string, ok bool) statusOutcome {
	low := strings.ToLower(out)
	switch {
	case ok && (strings.Contains(low, "logged in with") || strings.Contains(low, "email:")):
		hint := "AWS / Kiro"
		if m := regexp.MustCompile(`(?i)email:\s*([^\r\n]+)`).FindStringSubmatch(out); m != nil {
			hint = maskAccountHint(strings.TrimSpace(m[1]))
		}
		return statusOutcome{
			definitive:  true,
			loggedIn:    true,
			accountHint: hint,
			quotaStatus: "unproven",
			note:        "login verified; quota unproven",
		}
	case !ok || strings.Contains(low, "not logged in"):
		return statusOutcome{definitive: true, note: "kiro-cli reports it is not logged in"}
	}
	return statusOutcome{note: "kiro-cli gave no definitive answer"}
}

// parseAuthProviders returns the provider names in an auth store, never values.
func parseAuthProviders(raw []byte) ([]string, bool) {
	var entries map[string]struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, false
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, true
}

func authStoreOutcome(raw []byte, label string) statusOutcome {
	providers, ok := parseAuthProviders(raw)
	if !ok {
		return statusOutcome{note: label + " auth store is unreadable; not verified"}
	}
	if len(providers) == 0 {
		return statusOutcome{definitive: true, note: label + " reports no credentials"}
	}
	return statusOutcome{
		definitive: true, loggedIn: true, authType: "oauth",
		accountHint: label + ": " + strings.Join(providers, ", "),
		quotaStatus: "unproven", note: "login verified; quota unproven",
	}
}

// opencodeAuthFileStatus reads opencode's auth.json when the deployment mounts
// it; ok=false falls back to the bounded `auth list` probe.
func opencodeAuthFileStatus(path string) (statusOutcome, bool) {
	if path == "" {
		return statusOutcome{}, false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return statusOutcome{}, false
	}
	return authStoreOutcome(raw, "opencode"), true
}

// piAuthFileStatus reads Pi's agent-dir auth.json (provider names only).
func piAuthFileStatus(agentDir string) statusOutcome {
	if agentDir == "" {
		return statusOutcome{note: "pi credential source is not configured"}
	}
	raw, err := os.ReadFile(filepath.Join(agentDir, "auth.json"))
	if err != nil {
		return statusOutcome{note: "pi auth store not readable; not verified"}
	}
	return authStoreOutcome(raw, "pi")
}

func runStatusCmd(ctx context.Context, exe string, argv []string, codexHome string, extraEnv ...string) (out string, ok, timedOut bool) {
	var b strings.Builder
	sctx, cancel := context.WithTimeout(ctx, statusTimeout)
	defer cancel()
	env := statusEnv(codexHome)
	for _, e := range extraEnv {
		if strings.TrimSpace(e) != "" {
			k, _, _ := strings.Cut(e, "=")
			for i := len(env) - 1; i >= 0; i-- {
				if ek, _, _ := strings.Cut(env[i], "="); ek == k {
					env = append(env[:i], env[i+1:]...)
				}
			}
			env = append(env, e)
		}
	}
	tempDir, err := os.MkdirTemp("", "forge-cli-status-")
	if err == nil {
		defer os.RemoveAll(tempDir)
		env = ensureWritableRuntime(tempDir, env)
	}
	rr := runProcess(sctx, execCmd{
		exe:       exe,
		argv:      argv,
		env:       env,
		maxPrompt: 1 << 20,
		maxStdout: 1 << 16,
		maxStderr: 1 << 16,
		onLine: func(line string) error {
			b.WriteString(line)
			b.WriteByte('\n')
			return nil
		},
	})
	timedOut = errors.Is(sctx.Err(), context.DeadlineExceeded)
	if rr.startErr != nil {
		return "", false, timedOut
	}
	return stripANSI(b.String() + "\n" + rr.stderrTail), rr.exitErr == nil, timedOut
}

// statusEnv is the allowlisted child environment plus explicit non-interactive
// markers. stdin stays closed (the runner feeds an empty prompt and EOF), so a
// CLI that would prompt for a TTY fails fast instead of blocking.
func statusEnv(codexHome string) []string {
	base := buildChildEnv(Options{CodexHome: codexHome})
	out := make([]string, 0, len(base)+3)
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "CI", "NO_COLOR", "TERM":
			continue
		}
		out = append(out, kv)
	}
	return append(out, "CI=1", "NO_COLOR=1", "TERM=dumb")
}

// Usable reports whether one adapter is dispatch-ready right now (configured
// and verified through the cheap ladder; no model turn).
func Usable(name string) (Discovery, bool) {
	return CheckUsable(Options{Adapter: name})
}

// CheckUsable is the profile-aware form used by the provider selection path.
func CheckUsable(opts Options) (Discovery, bool) {
	return usableWith(opts, discoverySeam{})
}

func usableWith(opts Options, seam discoverySeam) (Discovery, bool) {
	name := strings.ToLower(strings.TrimSpace(opts.Adapter))
	if name == "" {
		name = AdapterCodex
	}
	if opts.ExePath != "" {
		if seam.exePaths == nil {
			seam.exePaths = make(map[string]string, 1)
		}
		seam.exePaths[name] = opts.ExePath
	}
	if opts.CodexHome != "" && seam.codexHome == "" {
		seam.codexHome = opts.CodexHome
	}
	seam.profileID = opts.ProfileID
	seam.credSourceID = opts.CredentialSourceRef
	d := discoverOne(context.Background(), name, DiscoverOptions{Deep: 1}, seam)
	return d, d.Usable()
}
