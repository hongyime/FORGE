package server

import (
	"context"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"forge/agent"
	"forge/db"
	actool "forge/internal/norma/tool"
)

// AWS capability discovery: CloudFox (read-only binary) and the vendored
// CloudPEASS AWSPEAS.py script are wrapped as one worker-bound host tool. Both
// are separate processes with argv-only invocation, a timeout, a bounded output
// buffer and a strict env whitelist. The adapter records the resulting
// permission map as exploration facts and never returns or logs a secret.
//
// The canary guard runs before either process starts: it decodes the account id
// encoded in a modern AKIA/ASIA access key id locally and refuses to continue
// when the account matches a known canary. No network call is made by the guard.
const (
	settingCloudFoxPath  = "cloudfox_path"
	settingAWSPEASPath   = "awspeas_path"
	settingAWSPEASPython = "awspeas_python"

	awsCapabilityMaxFacts      = 200
	awsCapabilityMaxLootFiles  = 32
	awsCapabilityMaxServices   = 32
	awsCapabilityDefaultEngine = "cloudfox"

	awsCapabilityFactKind = "cloud_capability"
)

// awsCapabilityDefaultAgents mirrors the other worker-only host tools: this
// adapter records task facts and must never become globally bound.
var awsCapabilityDefaultAgents = []string{"worker"}

// awsAccessKeyIDPattern finds modern access key ids in tool output. Only the
// identifier is ever turned into a masked credential fact; the secret access
// key and session token are never matched or stored.
var awsAccessKeyIDPattern = regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)

// awsPermissionTokenPattern is the plain-text fallback for CloudFox's tables.
var awsPermissionTokenPattern = regexp.MustCompile(`\b([a-z][a-z0-9-]{1,24}):([A-Za-z][A-Za-z0-9*]{1,64})\b`)

// awsPermissionTokenDeny keeps ARNs, URLs and encodings out of the fallback.
var awsPermissionTokenDeny = map[string]bool{
	"arn": true, "http": true, "https": true, "aws": true, "www": true,
	"json": true, "yaml": true, "file": true, "s3a": true, "gcs": true,
}

// knownCanaryAccounts are the account ids CloudPEASS treats as canaries.
var knownCanaryAccounts = map[string]string{
	"534261010715": "canarytokens/AWS canary account",
	"717712589309": "SpaceCrab canary account",
	"266735846894": "SpaceSiren canary account",
}

// knownSuspectKeyIDs are documentation/canary placeholders: they must never be
// used against a live account because they decode to a real-looking identity.
var knownSuspectKeyIDs = map[string]bool{
	"AKIAIOSFODNN7EXAMPLE": true,
	"ASIAIOSFODNN7EXAMPLE": true,
}

// awsCanaryVerdict is what the local guard learned without touching the network.
type awsCanaryVerdict struct {
	AccountID string `json:"account_id,omitempty"`
	KeyHint   string `json:"key_hint,omitempty"`
}

// decodeAWSAccountID decodes the account id embedded in a modern AKIA/ASIA
// access key id. It is a pure local operation.
func decodeAWSAccountID(accessKeyID string) (string, error) {
	key := strings.ToUpper(strings.TrimSpace(accessKeyID))
	if len(key) != 20 {
		return "", fmt.Errorf("access key id must be 20 characters, got %d", len(key))
	}
	switch key[:4] {
	case "AKIA", "ASIA":
	default:
		return "", fmt.Errorf("access key id must start with AKIA or ASIA")
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(key[4:])
	if err != nil {
		return "", fmt.Errorf("access key id is not valid base32: %w", err)
	}
	if len(raw) < 6 {
		return "", fmt.Errorf("access key id decoded to %d bytes, need at least 6", len(raw))
	}
	var buf [8]byte
	copy(buf[2:], raw[:6])
	value := binary.BigEndian.Uint64(buf[:])
	account := (value & 0x7fffffffff80) >> 7
	return fmt.Sprintf("%012d", account), nil
}

// awsCanaryGuard refuses known canaries before any STS/API call. It is a pure
// function: a test can prove that a canary input never reaches a transport.
func awsCanaryGuard(accessKeyID string) (awsCanaryVerdict, error) {
	key := strings.ToUpper(strings.TrimSpace(accessKeyID))
	account, err := decodeAWSAccountID(key)
	if err != nil {
		return awsCanaryVerdict{}, fmt.Errorf("aws canary guard: %w; refusing to make any STS/API call", err)
	}
	verdict := awsCanaryVerdict{AccountID: account, KeyHint: maskHint(key, 4)}
	if reason, ok := knownCanaryAccounts[account]; ok {
		return verdict, fmt.Errorf("aws canary guard: access key id decodes to known canary account %s (%s); refusing to make any STS/API call", account, reason)
	}
	if knownSuspectKeyIDs[key] || strings.Contains(key, "CANARY") {
		return verdict, fmt.Errorf("aws canary guard: access key id matches a known canary/placeholder pattern; refusing to make any STS/API call")
	}
	return verdict, nil
}

// awsCapabilityFact is one permission in the enumerator output.
type awsCapabilityFact struct {
	Principal string `json:"principal,omitempty"`
	Service   string `json:"service"`
	Action    string `json:"action"`
	Resource  string `json:"resource"`
	Risk      string `json:"risk"`
	Source    string `json:"source"`
}

func (f awsCapabilityFact) payload() map[string]any {
	summary := "aws capability: " + f.Service + ":" + f.Action
	if f.Risk != "" && f.Risk != "unknown" {
		summary += " (" + f.Risk + ")"
	}
	return map[string]any{
		"summary":    summary,
		"detail":     "Read-only AWS capability enumeration (" + f.Source + "); permission map only, no mutating API calls.",
		"kind":       awsCapabilityFactKind,
		"principal":  f.Principal,
		"service":    f.Service,
		"action":     f.Action,
		"resource":   f.Resource,
		"risk":       f.Risk,
		"source":     f.Source,
		"confidence": "observed",
	}
}

// awsCapabilityConfig is one bounded enumeration run.
type awsCapabilityConfig struct {
	Profile      string
	Engine       string
	Services     string
	Region       string
	OriginTarget string
	AccessKeyID  string
	Creds        awsCreds
	CloudFoxPath string
	AWSPEASPath  string
	PythonPath   string
	Timeout      time.Duration
}

// awsCapabilityResult carries parsed facts, never raw tool output. rawOutput is
// kept unexported for credential scanning and is never serialised.
type awsCapabilityResult struct {
	Engine    string
	Profile   string
	Principal string
	AccountID string
	Canary    awsCanaryVerdict
	Facts     []awsCapabilityFact
	CredFacts []CredFact
	Notes     []string
	rawOutput string
}

// awsCapabilityRunner is the process seam. Nil means the production runner.
type awsCapabilityRunner func(ctx context.Context, label, exe string, argv, env []string, timeout time.Duration) (string, error)

// normalizeAWSCapabilityEngine validates the engine selector.
func normalizeAWSCapabilityEngine(engine string) (string, error) {
	engine = strings.ToLower(strings.TrimSpace(engine))
	if engine == "" {
		return awsCapabilityDefaultEngine, nil
	}
	switch engine {
	case "cloudfox", "awspeas", "both":
		return engine, nil
	}
	return "", fmt.Errorf("engine must be cloudfox, awspeas, or both")
}

// normalizeAWSCapabilityServices trims and caps the optional service list.
func normalizeAWSCapabilityServices(services string) (string, error) {
	services = strings.TrimSpace(services)
	if services == "" {
		return "", nil
	}
	parts := strings.Split(services, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return "", nil
	}
	if len(out) > awsCapabilityMaxServices {
		return "", fmt.Errorf("at most %d services are allowed", awsCapabilityMaxServices)
	}
	return strings.Join(out, ","), nil
}

// runAWSCapabilities is the pure-ish adapter entry: the guard first, then the
// selected engines, then defensive parsing into facts.
func runAWSCapabilities(ctx context.Context, cfg awsCapabilityConfig, run awsCapabilityRunner) (awsCapabilityResult, error) {
	engine, err := normalizeAWSCapabilityEngine(cfg.Engine)
	if err != nil {
		return awsCapabilityResult{}, err
	}
	profile := strings.TrimSpace(cfg.Profile)
	if profile == "" {
		return awsCapabilityResult{}, fmt.Errorf("profile is required")
	}
	services, err := normalizeAWSCapabilityServices(cfg.Services)
	if err != nil {
		return awsCapabilityResult{}, err
	}
	key := strings.TrimSpace(cfg.AccessKeyID)
	if key == "" {
		key = strings.TrimSpace(cfg.Creds.AccessKeyID)
	}
	if key == "" {
		key = awsProfileAccessKeyID(profile)
	}
	if key == "" {
		return awsCapabilityResult{}, fmt.Errorf("no AWS access key id available for the canary guard; configure aws_enum_creds or the named profile")
	}
	verdict, err := awsCanaryGuard(key)
	if err != nil {
		return awsCapabilityResult{}, err
	}
	if run == nil {
		run = runEnumBinary
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = cloudEnumTimeout
	}
	home, err := os.MkdirTemp("", "forge-aws-capabilities-")
	if err != nil {
		return awsCapabilityResult{}, fmt.Errorf("create isolated HOME: %w", err)
	}
	defer func() { _ = os.RemoveAll(home) }()

	res := awsCapabilityResult{Engine: engine, Profile: profile, AccountID: verdict.AccountID, Canary: verdict}
	var raw strings.Builder

	if engine == "cloudfox" || engine == "both" {
		facts, out, notes := runCloudFoxCapabilities(ctx, cfg, profile, home, timeout, run)
		res.Facts = append(res.Facts, facts...)
		res.Notes = append(res.Notes, notes...)
		raw.WriteString(out)
	}
	if engine == "awspeas" || engine == "both" {
		facts, out, notes := runAWSPEASCapabilities(ctx, cfg, profile, services, home, timeout, run)
		res.Facts = append(res.Facts, facts...)
		res.Notes = append(res.Notes, notes...)
		raw.WriteString(out)
	}
	res.rawOutput = raw.String()
	res.Facts = dedupeAWSCapabilityFacts(res.Facts)
	if len(res.Facts) > awsCapabilityMaxFacts {
		res.Facts = res.Facts[:awsCapabilityMaxFacts]
	}
	for _, f := range res.Facts {
		if res.Principal == "" && f.Principal != "" {
			res.Principal = f.Principal
		}
	}
	if strings.TrimSpace(cfg.OriginTarget) != "" {
		res.CredFacts = awsCapabilityCredentialFacts(res.rawOutput, cfg.OriginTarget, res.Principal)
	}
	return res, nil
}

// runCloudFoxCapabilities runs `cloudfox aws --profile <p> all-checks`.
func runCloudFoxCapabilities(ctx context.Context, cfg awsCapabilityConfig, profile, home string, timeout time.Duration, run awsCapabilityRunner) ([]awsCapabilityFact, string, []string) {
	exe := strings.TrimSpace(cfg.CloudFoxPath)
	if exe == "" {
		found, err := exec.LookPath("cloudfox")
		if err != nil {
			return nil, "", []string{"cloudfox not found in PATH; set cloudfox_path to enable it"}
		}
		exe = found
	}
	argv := []string{"aws", "--profile", profile, "all-checks"}
	env := append(cloudEnumEnv(cfg.Creds), "HOME="+home, "AWS_PROFILE="+profile)
	out, err := run(ctx, "cloudfox", exe, argv, env, timeout)
	if err != nil {
		return nil, out, []string{"cloudfox: " + err.Error()}
	}
	loot := readCloudFoxLoot(home)
	return parseAWSCapabilityFacts(out, loot, "cloudfox"), out, nil
}

// runAWSPEASCapabilities runs the vendored AWSPEAS.py as a separate process.
func runAWSPEASCapabilities(ctx context.Context, cfg awsCapabilityConfig, profile, services, home string, timeout time.Duration, run awsCapabilityRunner) ([]awsCapabilityFact, string, []string) {
	script := strings.TrimSpace(cfg.AWSPEASPath)
	if script == "" {
		return nil, "", []string{"AWSPEAS.py not found; set awspeas_path to enable it"}
	}
	python := strings.TrimSpace(cfg.PythonPath)
	if python == "" {
		found, err := exec.LookPath("python3")
		if err != nil {
			return nil, "", []string{"python3 not found; AWSPEAS skipped"}
		}
		python = found
	}
	outFile := filepath.Join(home, "awspeas.json")
	argv := buildAWSPEASArgv(script, profile, services, cfg.Region, outFile)
	env := append(cloudEnumEnv(cfg.Creds), "HOME="+home)
	out, err := run(ctx, "awspeas", python, argv, env, timeout)
	data, readErr := os.ReadFile(outFile)
	if err != nil {
		if readErr != nil {
			return nil, out, []string{"awspeas: " + err.Error()}
		}
	}
	raw := out + "\n" + string(data)
	return parseAWSCapabilityFacts(raw, nil, "awspeas"), raw, nil
}

// buildAWSPEASArgv keeps the child invocation bounded and non-interactive.
func buildAWSPEASArgv(script, profile, services, region, outFile string) []string {
	argv := []string{script, "--profile", profile, "--no-update-rules", "--no-ask", "--out-json-path", outFile}
	if strings.TrimSpace(region) != "" {
		argv = append(argv, "--region", strings.TrimSpace(region))
	}
	if strings.TrimSpace(services) != "" {
		argv = append(argv, "--aws-services", strings.TrimSpace(services))
	}
	return argv
}

// readCloudFoxLoot reads the JSON artifacts CloudFox writes under the isolated
// HOME, bounded by file count and the existing output cap.
func readCloudFoxLoot(home string) [][]byte {
	root := filepath.Join(home, ".cloudfox", "cloudfox-output")
	var files []string
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		if len(files) >= awsCapabilityMaxLootFiles {
			return filepath.SkipAll
		}
		if filepath.Ext(path) == ".json" {
			files = append(files, path)
		}
		return nil
	})
	out := make([][]byte, 0, len(files))
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err == nil && len(data) > 0 {
			out = append(out, data)
		}
	}
	return out
}

// parseAWSCapabilityFacts parses stdout plus optional loot documents. Malformed
// or partial JSON degrades to no facts; it never panics.
func parseAWSCapabilityFacts(stdout string, loot [][]byte, source string) []awsCapabilityFact {
	var out []awsCapabilityFact
	if strings.TrimSpace(stdout) != "" {
		out = append(out, parseAWSCapabilityDocument([]byte(stdout), source)...)
	}
	for _, doc := range loot {
		out = append(out, parseAWSCapabilityDocument(doc, source)...)
		if len(out) >= awsCapabilityMaxFacts {
			break
		}
	}
	return out
}

func parseAWSCapabilityDocument(data []byte, source string) []awsCapabilityFact {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil
	}
	if !json.Valid([]byte(trimmed)) {
		// A document that looks like malformed JSON must not be reinterpreted
		// as prose: degrade to no facts instead of inventing permissions.
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			return nil
		}
		return textAWSCapabilityFacts(trimmed, source)
	}
	var doc any
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return nil
	}
	var out []awsCapabilityFact
	collectAWSCapabilityNode(doc, source, 0, &out)
	return out
}

func collectAWSCapabilityNode(node any, source string, depth int, out *[]awsCapabilityFact) {
	if depth > 8 || len(*out) >= awsCapabilityMaxFacts {
		return
	}
	switch v := node.(type) {
	case map[string]any:
		if collectAWSPEASObject(v, source, out) {
			return
		}
		if collectGenericCapabilityObject(v, source, out) {
			return
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			collectAWSCapabilityNode(v[k], source, depth+1, out)
			if len(*out) >= awsCapabilityMaxFacts {
				return
			}
		}
	case []any:
		for _, child := range v {
			collectAWSCapabilityNode(child, source, depth+1, out)
			if len(*out) >= awsCapabilityMaxFacts {
				return
			}
		}
	}
}

// collectAWSPEASObject handles one AWSPEAS result element: principal,
// permissions, permissions_cat, resources.
func collectAWSPEASObject(m map[string]any, source string, out *[]awsCapabilityFact) bool {
	rawPerms, ok := m["permissions"]
	if !ok {
		return false
	}
	perms := stringList(rawPerms)
	if len(perms) == 0 {
		return false
	}
	principal := principalFrom(m["principal"])
	resource := "*"
	if resources := stringList(m["resources"]); len(resources) > 0 {
		resource = truncateAWSCapabilityValue(resources[0])
	}
	risks := awsRiskByAction(m["permissions_cat"])
	for _, perm := range perms {
		service, action, ok := splitAWSPermission(perm)
		if !ok {
			continue
		}
		addAWSCapabilityFact(out, awsCapabilityFact{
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

// collectGenericCapabilityObject handles CloudFox JSON artifacts whose fields
// name a service/action/resource row.
func collectGenericCapabilityObject(m map[string]any, source string, out *[]awsCapabilityFact) bool {
	action := fieldString(m, "action")
	if action == "" {
		return false
	}
	if effect := strings.ToLower(fieldString(m, "effect")); effect == "deny" {
		return true
	}
	service := fieldString(m, "service")
	if service == "" {
		service, action, _ = splitAWSPermission(action)
	}
	if service == "" || action == "" {
		return true
	}
	resource := fieldString(m, "resource")
	if resource == "" {
		resource = fieldString(m, "arn")
	}
	if resource == "" {
		resource = "*"
	}
	principal := fieldString(m, "principal")
	for _, key := range []string{"principalarn", "name", "arn"} {
		if principal == "" {
			principal = fieldString(m, key)
		}
	}
	addAWSCapabilityFact(out, awsCapabilityFact{
		Principal: principal,
		Service:   strings.ToLower(service),
		Action:    action,
		Resource:  truncateAWSCapabilityValue(resource),
		Risk:      normalizeAWSRisk(fieldString(m, "risk") + fieldString(m, "severity") + fieldString(m, "risklevel")),
		Source:    source,
	})
	return true
}

// textAWSCapabilityFacts is the bounded plain-text fallback (CloudFox tables).
func textAWSCapabilityFacts(text, source string) []awsCapabilityFact {
	var out []awsCapabilityFact
	for _, match := range awsPermissionTokenPattern.FindAllStringSubmatch(text, awsCapabilityMaxFacts) {
		if len(match) != 3 {
			continue
		}
		service := strings.ToLower(match[1])
		if awsPermissionTokenDeny[service] {
			continue
		}
		addAWSCapabilityFact(&out, awsCapabilityFact{
			Service:  service,
			Action:   match[2],
			Resource: "*",
			Risk:     "unknown",
			Source:   source,
		})
		if len(out) >= awsCapabilityMaxFacts {
			break
		}
	}
	return out
}

func addAWSCapabilityFact(out *[]awsCapabilityFact, f awsCapabilityFact) {
	if f.Service == "" || f.Action == "" || len(*out) >= awsCapabilityMaxFacts {
		return
	}
	f.Service = strings.ToLower(strings.TrimSpace(f.Service))
	f.Action = strings.TrimSpace(f.Action)
	f.Risk = normalizeAWSRisk(f.Risk)
	if f.Resource == "" {
		f.Resource = "*"
	}
	*out = append(*out, f)
}

func dedupeAWSCapabilityFacts(in []awsCapabilityFact) []awsCapabilityFact {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]awsCapabilityFact, 0, len(in))
	for _, f := range in {
		key := strings.Join([]string{f.Principal, f.Service, strings.ToLower(f.Action), f.Resource, f.Risk, f.Source}, "\x00")
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}

func splitAWSPermission(perm string) (string, string, bool) {
	service, action, ok := strings.Cut(strings.TrimSpace(perm), ":")
	if !ok || service == "" || action == "" {
		return "", "", false
	}
	return strings.ToLower(service), strings.TrimSpace(action), true
}

func awsRiskByAction(raw any) map[string]string {
	out := map[string]string{}
	cat, ok := raw.(map[string]any)
	if !ok {
		return out
	}
	for level, list := range cat {
		for _, perm := range stringList(list) {
			out[strings.ToLower(perm)] = normalizeAWSRisk(level)
		}
	}
	return out
}

func normalizeAWSRisk(risk string) string {
	switch strings.ToLower(strings.TrimSpace(risk)) {
	case "critical", "high", "medium", "low":
		return strings.ToLower(strings.TrimSpace(risk))
	}
	return "unknown"
}

func principalFrom(raw any) string {
	if m, ok := raw.(map[string]any); ok {
		for _, key := range []string{"arn", "principal_arn", "name", "principal_name", "account_id"} {
			if s, ok := m[key].(string); ok && strings.TrimSpace(s) != "" {
				return truncateAWSCapabilityValue(s)
			}
		}
	}
	return ""
}

func fieldString(m map[string]any, key string) string {
	for k, v := range m {
		if strings.EqualFold(k, key) {
			if s, ok := v.(string); ok {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func stringList(raw any) []string {
	list, ok := raw.([]any)
	if !ok {
		if ss, ok := raw.([]string); ok {
			return ss
		}
		return nil
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func truncateAWSCapabilityValue(s string) string {
	const limit = 256
	if len(s) <= limit {
		return s
	}
	return s[:limit]
}

// awsCapabilityCredentialFacts extracts only access key identifiers from tool
// output. The secret access key and session token are never matched.
func awsCapabilityCredentialFacts(raw, originTarget, principal string) []CredFact {
	seen := map[string]bool{}
	var out []CredFact
	for _, key := range awsAccessKeyIDPattern.FindAllString(raw, awsCapabilityMaxFacts) {
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, newCredFact("aws_capabilities", originTarget, principal, "", "aws-access-key-id", key))
	}
	return out
}

// awsProfileAccessKeyID reads an access key id from the local shared
// credentials file. It is used only for the local canary decode.
func awsProfileAccessKeyID(profile string) string {
	profile = strings.TrimSpace(profile)
	if profile == "" {
		return ""
	}
	path := strings.TrimSpace(os.Getenv("AWS_SHARED_CREDENTIALS_FILE"))
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		path = filepath.Join(home, ".aws", "credentials")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	section := ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if section != profile {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "aws_access_key_id") {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// recordAWSCapabilityFacts writes the permission map through the same fact path
// as the other worker host tools.
func recordAWSCapabilityFacts(rec factRecorder, facts []awsCapabilityFact, anchors []int64) ([]int64, error) {
	if rec == nil || len(facts) == 0 {
		return nil, nil
	}
	ids := make([]int64, 0, len(facts))
	for _, f := range facts {
		id, err := rec.AddNode(db.KindFact, f.payload(), 4, "confirmed", "aws_capabilities", anchors)
		if err != nil {
			return ids, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// recordAWSCapabilityCredFacts applies ticket-3 containment to credential facts.
func recordAWSCapabilityCredFacts(rec credFactWriter, facts []CredFact, checker OriginChecker, anchors []int64) ([]int64, error) {
	var ids []int64
	for _, f := range facts {
		got, err := f.Record(rec, anchors, checker)
		if err != nil {
			return ids, err
		}
		ids = append(ids, got...)
	}
	return ids, nil
}

// redactAWSCapabilityText removes credential values from any text that could
// reach a log, note or tool result.
func redactAWSCapabilityText(text string, creds awsCreds) string {
	for _, secret := range []string{creds.SecretAccessKey, creds.SessionToken} {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "[redacted]")
		}
	}
	return awsAccessKeyIDPattern.ReplaceAllStringFunc(text, func(key string) string { return maskHint(key, 4) })
}

// awsCapabilityToolPayload is the exact shape returned to the model. Raw
// enumerator output is deliberately absent.
type awsCapabilityToolPayload struct {
	Engine            string              `json:"engine"`
	Profile           string              `json:"profile"`
	Principal         string              `json:"principal,omitempty"`
	AccountID         string              `json:"account_id,omitempty"`
	CanaryGuard       string              `json:"canary_guard"`
	Facts             []awsCapabilityFact `json:"facts"`
	FactIDs           []int64             `json:"fact_ids,omitempty"`
	CredentialFactIDs []int64             `json:"credential_fact_ids,omitempty"`
	Notes             []string            `json:"notes,omitempty"`
}

func buildAWSCapabilityPayload(res awsCapabilityResult, factIDs, credIDs []int64, creds awsCreds) awsCapabilityToolPayload {
	notes := make([]string, 0, len(res.Notes))
	for _, n := range res.Notes {
		notes = append(notes, redactAWSCapabilityText(n, creds))
	}
	return awsCapabilityToolPayload{
		Engine:            res.Engine,
		Profile:           res.Profile,
		Principal:         res.Principal,
		AccountID:         res.AccountID,
		CanaryGuard:       "passed (local decode, account " + res.AccountID + ")",
		Facts:             res.Facts,
		FactIDs:           factIDs,
		CredentialFactIDs: credIDs,
		Notes:             notes,
	}
}

// awspeasScript resolves the vendored script: setting override, then upward
// discovery from cwd. The reference corpus is never consulted at runtime.
func (s *Server) awspeasScript() (string, error) {
	if s.m != nil && s.m.pg != nil {
		if v, ok, _ := s.m.pg.GetSetting(settingAWSPEASPath); ok && strings.TrimSpace(v) != "" {
			p := strings.TrimSpace(v)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p, nil
			}
			return "", fmt.Errorf("%s %q is not a file", settingAWSPEASPath, p)
		}
	}
	const rel = "capabilities/vendor/cloudpeass/AWSPEAS.py"
	var roots []string
	if wd, err := os.Getwd(); err == nil {
		roots = append(roots, wd)
	}
	if exe, err := os.Executable(); err == nil {
		roots = append(roots, filepath.Dir(exe))
	}
	for _, root := range roots {
		dir := root
		for i := 0; i < 8; i++ {
			p := filepath.Join(dir, rel)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p, nil
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return "", fmt.Errorf("AWSPEAS.py not found under %s; set %s", rel, settingAWSPEASPath)
}

func (s *Server) awsCapabilityTools() []actool.CoreTool {
	return []actool.CoreTool{s.awsCapabilityTool()}
}

func (s *Server) awsCapabilityTool() actool.CoreTool {
	return wrTool("aws_capabilities",
		"Enumerate the target AWS account's effective permissions with CloudFox (`cloudfox aws --profile <p> all-checks`) and/or the vendored CloudPEASS AWSPEAS.py, then record the permission map as exploration facts (principal, service, action, resource, risk). Read-only: both engines only issue Get/List/Describe/Simulate calls and the run is bounded by a timeout and an output cap. A local canary guard decodes the access key id (AKIA/ASIA account-id encoding) before anything starts and refuses known canary accounts, so no STS/API call is made for a suspect key. Credentials come from the aws_enum_creds setting or the named profile and are never returned or logged; a secret access key, session token or full access key id never appears in the result. config requires a task context because facts are written to the task graph. Set origin_target (an on-list asset) to also record any access key id found in the output as a masked credential fact.",
		objSchema(map[string]any{
			"profile":       strParam("AWS named profile to enumerate (required; also used to locate the access key id for the local canary guard)"),
			"engine":        map[string]any{"type": "string", "enum": []string{"cloudfox", "awspeas", "both"}, "description": "enumeration engine (default cloudfox)"},
			"services":      strParam("optional comma-separated AWS services for AWSPEAS (max 32); CloudFox all-checks ignores it"),
			"region":        strParam("optional AWS region for AWSPEAS"),
			"origin_target": strParam("optional on-list asset the credentials/output came from; required to record credential facts"),
		}, "profile"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Profile      string `json:"profile"`
				Engine       string `json:"engine"`
				Services     string `json:"services"`
				Region       string `json:"region"`
				OriginTarget string `json:"origin_target"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Profile) == "" {
				return actool.Errorf("aws_capabilities: profile is required"), nil
			}
			engine, err := normalizeAWSCapabilityEngine(a.Engine)
			if err != nil {
				return actool.Errorf("aws_capabilities: " + err.Error()), nil
			}
			services, err := normalizeAWSCapabilityServices(a.Services)
			if err != nil {
				return actool.Errorf("aws_capabilities: " + err.Error()), nil
			}
			taskID := agent.RunInfoFrom(ctx).TaskID
			if taskID <= 0 {
				return actool.Errorf("aws_capabilities: a task context is required (capabilities are recorded as task facts)"), nil
			}
			var rec factRecorder
			var credRec credFactWriter
			var checker OriginChecker
			if s.m != nil {
				if t, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok && t.Store != nil {
					rec = t.Store
					credRec = t.Store
				}
				if as := s.m.Assets(); as != nil {
					checker = func(origin string) (bool, error) { return as.TargetContained(taskID, origin) }
				}
			}
			if rec == nil {
				return actool.Errorf("aws_capabilities: task graph is not available for recording"), nil
			}
			creds, _, credErr := s.awsCreds()
			if credErr != nil {
				return actool.Errorf("aws_capabilities: " + credErr.Error()), nil
			}
			cfg := awsCapabilityConfig{
				Profile:      strings.TrimSpace(a.Profile),
				Engine:       engine,
				Services:     services,
				Region:       strings.TrimSpace(a.Region),
				OriginTarget: strings.TrimSpace(a.OriginTarget),
				Creds:        creds,
			}
			if p, err := s.enumExe(settingCloudFoxPath, "cloudfox"); err == nil {
				cfg.CloudFoxPath = p
			}
			if p, err := s.awspeasScript(); err == nil {
				cfg.AWSPEASPath = p
			}
			if p, err := s.enumExe(settingAWSPEASPython, "python3"); err == nil {
				cfg.PythonPath = p
			}
			res, err := runAWSCapabilities(ctx, cfg, nil)
			if err != nil {
				return actool.Errorf("aws_capabilities: " + redactAWSCapabilityText(err.Error(), creds)), nil
			}
			factIDs, err := recordAWSCapabilityFacts(rec, res.Facts, nil)
			if err != nil {
				return actool.Errorf("aws_capabilities: recording capabilities failed: " + err.Error()), nil
			}
			var credIDs []int64
			if len(res.CredFacts) > 0 {
				if checker == nil {
					return actool.Errorf("aws_capabilities: credential facts need the task asset store for containment"), nil
				}
				credIDs, err = recordAWSCapabilityCredFacts(credRec, res.CredFacts, checker, nil)
				if err != nil {
					return actool.Errorf("aws_capabilities: recording credential facts failed: " + err.Error()), nil
				}
			}
			return jsonResult(buildAWSCapabilityPayload(res, factIDs, credIDs, creds))
		})
}

func (s *Server) seedAWSCapabilityTool() error {
	for _, t := range s.awsCapabilityTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(awsCapabilityDefaultAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}
