package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Azure capability discovery wraps CloudFox (`cloudfox azure ... all-checks`),
// the vendored CloudPEASS AzurePEAS.py script and ROADtools `roadrecon` as one
// worker-bound host tool. Every engine is a separate process with argv-only
// invocation, a timeout, bounded output, an isolated working directory and a
// strict env whitelist. Tokens travel through the environment (AzurePEAS) or
// stdin (roadrecon), never argv. The adapter records the permission/identity
// map as exploration facts and never returns or logs a token, SAS or key.
const (
	settingAzurePEASPath       = "azurepeass_path"
	settingAzurePEASPython     = "azurepeass_python"
	settingRoadReconPath       = "roadrecon_path"
	settingAzureCapabilityCred = "azure_capability_creds"

	azureCapabilityDefaultEngine = "cloudfox"
	azureCapabilityFactKind      = "cloud_capability"
)

// azureCapabilityCreds is an optional sealed setting for bearer tokens. It is
// separate from azure_enum_creds (client secret) because tokens are short-lived
// and are never accepted as tool parameters.
type azureCapabilityCreds struct {
	TenantID       string `json:"tenant_id"`
	SubscriptionID string `json:"subscription_id"`
	ARMToken       string `json:"arm_token"`
	GraphToken     string `json:"graph_token"`
}

// azureCapabilityConfig is one bounded enumeration run.
type azureCapabilityConfig struct {
	Tenant        string
	Subscription  string
	Engine        string
	OriginTarget  string
	Creds         azureCreds
	ARMToken      string
	GraphToken    string
	CloudFoxPath  string
	AzurePEASPath string
	PythonPath    string
	RoadReconPath string
	Timeout       time.Duration
}

// azureCapabilityResult carries parsed facts; rawOutput stays unexported for
// credential scanning and is never serialised.
type azureCapabilityResult struct {
	Engine    string
	Tenant    string
	Principal string
	Facts     []azureCapabilityFact
	CredFacts []CredFact
	Notes     []string
	rawOutput string
}

// azureCapabilityRunner is the process seam: cwd, stdin and timeout included so
// ROADtools can be driven without ever passing a token in argv.
type azureCapabilityRunner func(ctx context.Context, label, exe string, argv, env []string, dir, stdin string, timeout time.Duration) (string, error)

// normalizeAzureCapabilityEngine validates the engine selector.
func normalizeAzureCapabilityEngine(engine string) (string, error) {
	engine = strings.ToLower(strings.TrimSpace(engine))
	if engine == "" {
		return azureCapabilityDefaultEngine, nil
	}
	switch engine {
	case "cloudfox", "azurepeass", "roadrecon", "both", "all":
		return engine, nil
	}
	return "", fmt.Errorf("engine must be cloudfox, azurepeass, roadrecon, both, or all")
}

var azureTenantToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// normalizeAzureTenant rejects flag-like tenant values; empty is allowed so the
// engine can use the current az session.
func normalizeAzureTenant(tenant string) (string, error) {
	tenant = strings.TrimSpace(tenant)
	if tenant == "" {
		return "", nil
	}
	if !azureTenantToken.MatchString(tenant) {
		return "", fmt.Errorf("invalid Azure tenant %q", tenant)
	}
	return tenant, nil
}

// normalizeAzureSubscription bounds the optional subscription id.
func normalizeAzureSubscription(sub string) (string, error) {
	sub = strings.TrimSpace(sub)
	if sub == "" {
		return "", nil
	}
	if !azureTenantToken.MatchString(sub) {
		return "", fmt.Errorf("invalid Azure subscription %q", sub)
	}
	return sub, nil
}

// runAzureCapabilities runs the selected engines and parses their output.
func runAzureCapabilities(ctx context.Context, cfg azureCapabilityConfig, run azureCapabilityRunner) (azureCapabilityResult, error) {
	engine, err := normalizeAzureCapabilityEngine(cfg.Engine)
	if err != nil {
		return azureCapabilityResult{}, err
	}
	tenant, err := normalizeAzureTenant(firstNonEmpty(cfg.Tenant, cfg.Creds.TenantID))
	if err != nil {
		return azureCapabilityResult{}, err
	}
	sub, err := normalizeAzureSubscription(firstNonEmpty(cfg.Subscription, cfg.Creds.SubscriptionID))
	if err != nil {
		return azureCapabilityResult{}, err
	}
	if run == nil {
		run = runAzureEnumBinary
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = cloudEnumTimeout
	}
	home, err := os.MkdirTemp("", "forge-azure-capabilities-")
	if err != nil {
		return azureCapabilityResult{}, fmt.Errorf("create isolated HOME: %w", err)
	}
	defer func() { _ = os.RemoveAll(home) }()

	res := azureCapabilityResult{Engine: engine, Tenant: tenant}
	var raw strings.Builder

	if engine == "cloudfox" || engine == "both" || engine == "all" {
		facts, out, notes := runCloudFoxAzureCapabilities(ctx, cfg, tenant, sub, home, timeout, run)
		res.Facts = append(res.Facts, facts...)
		res.Notes = append(res.Notes, notes...)
		raw.WriteString(out)
	}
	if engine == "azurepeass" || engine == "both" || engine == "all" {
		facts, out, notes := runAzurePEASCapabilities(ctx, cfg, home, timeout, run)
		res.Facts = append(res.Facts, facts...)
		res.Notes = append(res.Notes, notes...)
		raw.WriteString(out)
	}
	if engine == "roadrecon" || engine == "all" {
		facts, out, notes := runRoadReconCapabilities(ctx, cfg, tenant, home, timeout, run)
		res.Facts = append(res.Facts, facts...)
		res.Notes = append(res.Notes, notes...)
		raw.WriteString(out)
	}
	res.rawOutput = raw.String()
	res.Facts = dedupeAzureCapabilityFacts(res.Facts)
	if len(res.Facts) > azureCapabilityMaxFacts {
		res.Facts = res.Facts[:azureCapabilityMaxFacts]
	}
	for _, f := range res.Facts {
		if res.Principal == "" && f.Principal != "" {
			res.Principal = f.Principal
		}
	}
	if strings.TrimSpace(cfg.OriginTarget) != "" {
		res.CredFacts = azureCapabilityCredentialFacts(res.rawOutput, cfg.OriginTarget, res.Principal)
	}
	return res, nil
}

// runCloudFoxAzureCapabilities runs `cloudfox azure [--tenant T] [--subscription S] all-checks`.
func runCloudFoxAzureCapabilities(ctx context.Context, cfg azureCapabilityConfig, tenant, sub, home string, timeout time.Duration, run azureCapabilityRunner) ([]azureCapabilityFact, string, []string) {
	exe := strings.TrimSpace(cfg.CloudFoxPath)
	if exe == "" {
		found, err := exec.LookPath("cloudfox")
		if err != nil {
			return nil, "", []string{"cloudfox not found in PATH; set cloudfox_path to enable it"}
		}
		exe = found
	}
	argv := []string{"azure"}
	if tenant != "" {
		argv = append(argv, "--tenant", tenant)
	}
	if sub != "" {
		argv = append(argv, "--subscription", sub)
	}
	argv = append(argv, "all-checks")
	env := azureCapabilityEnv(cfg, home)
	out, err := run(ctx, "cloudfox-azure", exe, argv, env, home, "", timeout)
	if err != nil {
		return nil, out, []string{"cloudfox azure: " + err.Error()}
	}
	loot := readCloudFoxLoot(home)
	return parseAzureCapabilityFacts(out, loot, "cloudfox-azure"), out, nil
}

// azurePEASLauncher loads the vendored script as __main__ after moving tokens
// from the environment into argv in-process. /proc/<pid>/cmdline never sees a
// token, unlike passing --arm-token on the command line.
const azurePEASLauncher = `import os,runpy,sys
script=sys.argv[1]
sys.path.insert(0,os.path.dirname(os.path.abspath(script)))
extra=[]
arm=os.environ.get("FORGE_AZURE_ARM_TOKEN","")
graph=os.environ.get("FORGE_AZURE_GRAPH_TOKEN","")
if arm: extra += ["--arm-token",arm]
if graph: extra += ["--graph-token",graph]
sys.argv=[script]+sys.argv[2:]+extra
runpy.run_path(script,run_name="__main__")`

// runAzurePEASCapabilities runs the vendored AzurePEAS.py as a separate process.
func runAzurePEASCapabilities(ctx context.Context, cfg azureCapabilityConfig, home string, timeout time.Duration, run azureCapabilityRunner) ([]azureCapabilityFact, string, []string) {
	script := strings.TrimSpace(cfg.AzurePEASPath)
	if script == "" {
		return nil, "", []string{"AzurePEAS.py not found; set azurepeass_path to enable it"}
	}
	python := strings.TrimSpace(cfg.PythonPath)
	if python == "" {
		found, err := exec.LookPath("python3")
		if err != nil {
			return nil, "", []string{"python3 not found; AzurePEAS skipped"}
		}
		python = found
	}
	outFile := filepath.Join(home, "azurepeass.json")
	argv := buildAzurePEASArgv(script, outFile, strings.TrimSpace(cfg.ARMToken) == "" && strings.TrimSpace(cfg.GraphToken) == "")
	env := azureCapabilityEnv(cfg, home)
	out, err := run(ctx, "azurepeass", python, argv, env, home, "", timeout)
	data, readErr := os.ReadFile(outFile)
	if err != nil && readErr != nil {
		return nil, out, []string{"azurepeass: " + err.Error()}
	}
	raw := out + "\n" + string(data)
	return parseAzureCapabilityFacts(out, [][]byte{data}, "azurepeass"), raw, nil
}

// buildAzurePEASArgv keeps the child invocation bounded and non-interactive.
// Tokens are injected by azurePEASLauncher from the environment; argv never
// carries them. `--use-az-cli` is only used when no token is configured.
func buildAzurePEASArgv(script, outFile string, useAZCLI bool) []string {
	argv := []string{
		"-c", azurePEASLauncher, script,
		"--no-update-rules", "--no-ask", "--threads", "5",
		"--out-json-path", outFile,
	}
	if useAZCLI {
		argv = append(argv, "--use-az-cli")
	}
	return argv
}

// runRoadReconCapabilities drives ROADtools without a token in argv: `gather`
// reads the token JSON from stdin, then `dump` exports the local database.
func runRoadReconCapabilities(ctx context.Context, cfg azureCapabilityConfig, tenant, home string, timeout time.Duration, run azureCapabilityRunner) ([]azureCapabilityFact, string, []string) {
	exe := strings.TrimSpace(cfg.RoadReconPath)
	if exe == "" {
		found, err := exec.LookPath("roadrecon")
		if err != nil {
			return nil, "", []string{"roadrecon not found in PATH; set roadrecon_path to enable it"}
		}
		exe = found
	}
	if strings.TrimSpace(cfg.GraphToken) == "" {
		return nil, "", []string{"roadrecon needs graph_token in azure_capability_creds; skipped"}
	}
	tokenJSON, err := azureRoadReconToken(cfg.GraphToken, tenant)
	if err != nil {
		return nil, "", []string{"roadrecon: " + err.Error()}
	}
	env := azureCapabilityEnv(cfg, home)
	gatherArgv := []string{"gather", "--tokens-stdin", "--database", "roadrecon.db"}
	if tenant != "" {
		gatherArgv = append(gatherArgv, "--tenant", tenant)
	}
	out, err := run(ctx, "roadrecon-gather", exe, gatherArgv, env, home, tokenJSON, timeout)
	if err != nil {
		return nil, out, []string{"roadrecon gather: " + err.Error()}
	}
	outFile := filepath.Join(home, "roadrecon.json")
	dumpArgv := []string{"dump", "--format", "json", "--output", outFile}
	dumpOut, dumpErr := run(ctx, "roadrecon-dump", exe, dumpArgv, env, home, "", timeout)
	data, readErr := os.ReadFile(outFile)
	if dumpErr != nil && readErr != nil {
		return nil, out + dumpOut, []string{"roadrecon dump: " + dumpErr.Error()}
	}
	raw := out + dumpOut + "\n" + string(data)
	return parseAzureCapabilityFacts(dumpOut, [][]byte{data}, "roadrecon"), raw, nil
}

// azureCapabilityEnv is a strict whitelist: minimal system base plus the Azure
// credential snapshot and the two bearer tokens. FORGE secrets are never
// forwarded.
func azureCapabilityEnv(cfg azureCapabilityConfig, home string) []string {
	env := make([]string, 0, 16)
	for _, kv := range enumBaseEnv() {
		if strings.HasPrefix(kv, "HOME=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "HOME="+home)
	add := func(k, v string) {
		if v = strings.TrimSpace(v); v != "" {
			env = append(env, k+"="+v)
		}
	}
	add("AZURE_TENANT_ID", cfg.Creds.TenantID)
	add("AZURE_CLIENT_ID", cfg.Creds.ClientID)
	add("AZURE_CLIENT_SECRET", cfg.Creds.ClientSecret)
	add("AZURE_SUBSCRIPTION_ID", cfg.Creds.SubscriptionID)
	add("FORGE_AZURE_ARM_TOKEN", cfg.ARMToken)
	add("FORGE_AZURE_GRAPH_TOKEN", cfg.GraphToken)
	return env
}

// azureRoadReconToken builds the .roadtools_auth-compatible JSON that
// `roadrecon gather --tokens-stdin` expects, deriving expiry and tenant from
// the JWT itself so no extra configuration is required.
func azureRoadReconToken(token, tenant string) (string, error) {
	claims, err := azureJWTClaims(token)
	if err != nil {
		return "", err
	}
	if tenant == "" {
		tenant, _ = claims["tid"].(string)
	}
	exp := time.Now().Add(time.Hour)
	if raw, ok := claims["exp"].(float64); ok && raw > 0 {
		exp = time.Unix(int64(raw), 0)
	}
	doc := map[string]any{
		"accessToken": strings.TrimSpace(token),
		"tokenType":   "Bearer",
		"expiresOn":   exp.Local().Format("2006-01-02 15:04:05"),
	}
	if tenant != "" {
		doc["tenantId"] = tenant
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// azureJWTClaims decodes a JWT payload locally without verifying the signature;
// the adapter only needs the exp and tid claims.
func azureJWTClaims(token string) (map[string]any, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("graph_token is not a JWT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("graph_token payload is not base64url: %w", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, fmt.Errorf("graph_token payload is not JSON: %w", err)
	}
	return claims, nil
}

// runAzureEnumBinary mirrors runEnumBinary but also pins the child working
// directory and feeds optional stdin. It is the production azureCapabilityRunner.
func runAzureEnumBinary(ctx context.Context, label, exe string, argv, env []string, dir, stdin string, timeout time.Duration) (string, error) {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := exec.CommandContext(runCtx, exe, argv...)
	c.Env = env
	c.Dir = dir
	c.SysProcAttr = cloudEnumProcAttr()
	if stdin != "" {
		c.Stdin = strings.NewReader(stdin)
	}
	stdout := &limitedBuffer{limit: 1 << 20} // 1 MiB
	stderr := &limitedBuffer{limit: 64 << 10}
	c.Stdout = stdout
	c.Stderr = stderr
	if err := c.Start(); err != nil {
		return "", fmt.Errorf("start %s: %w", label, err)
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-runCtx.Done():
			killCloudEnumTree(c)
		case <-done:
		}
	}()
	waitErr := c.Wait()
	close(done)
	out := strings.TrimSpace(stdout.String() + "\n" + stderr.String())
	if runCtx.Err() == context.DeadlineExceeded {
		return out, fmt.Errorf("%s timed out after %s", label, timeout)
	}
	if waitErr != nil {
		return out, fmt.Errorf("%s failed: %w", label, waitErr)
	}
	return out, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func init() {
	registerCloudCapabilityProvider((*Server).azureCapabilityTools)
}
