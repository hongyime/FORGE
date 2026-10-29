package server

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// GCP capability discovery: CloudFox (`cloudfox gcp --project <p> all-checks`)
// and the vendored CloudPEASS GCPPEAS.py script are wrapped as one worker-bound
// host tool. Both run as separate processes with argv-only invocation, a
// timeout, bounded output and a strict env whitelist. The adapter records the
// resulting permission map as exploration facts and never returns or logs a
// token, service-account key or refresh token.
//
// When both engines are enabled a GCPPEAS failure degrades to a note; a
// malformed document degrades to no facts instead of inventing permissions.
const (
	settingGCPPEASPath   = "gcppeass_path"
	settingGCPPEASPython = "gcppeass_python"

	gcpCapabilityMaxFacts    = 200
	gcpCapabilityMaxProjects = 16
	gcpCapabilityDefault     = "cloudfox"
	gcpCapabilityFactKind    = "cloud_capability"
)

// gcpCapabilityConfig is one bounded enumeration run.
type gcpCapabilityConfig struct {
	Project      string
	Engine       string
	Token        string
	SAKeyPath    string
	OriginTarget string
	Creds        gcpCreds
	CloudFoxPath string
	GCPPEASPath  string
	PythonPath   string
	Timeout      time.Duration
}

// gcpCapabilityResult carries parsed facts; rawOutput stays unexported for
// credential scanning and is never serialised.
type gcpCapabilityResult struct {
	Engine    string
	Project   string
	Principal string
	Facts     []gcpCapabilityFact
	CredFacts []CredFact
	Notes     []string
	rawOutput string
}

// normalizeGCPCapabilityEngine validates the engine selector.
func normalizeGCPCapabilityEngine(engine string) (string, error) {
	engine = strings.ToLower(strings.TrimSpace(engine))
	if engine == "" {
		return gcpCapabilityDefault, nil
	}
	switch engine {
	case "cloudfox", "gcppeass", "both":
		return engine, nil
	}
	return "", fmt.Errorf("engine must be cloudfox, gcppeass, or both")
}

var gcpProjectToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)

// normalizeGCPProjects trims, caps and rejects flag-like project ids.
func normalizeGCPProjects(project string) (string, error) {
	var out []string
	for _, p := range strings.Split(project, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !gcpProjectToken.MatchString(p) {
			return "", fmt.Errorf("invalid GCP project %q", p)
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return "", fmt.Errorf("project is required")
	}
	if len(out) > gcpCapabilityMaxProjects {
		return "", fmt.Errorf("at most %d projects are allowed", gcpCapabilityMaxProjects)
	}
	return strings.Join(out, ","), nil
}

// runGCPCapabilities runs the selected engines and parses their output.
func runGCPCapabilities(ctx context.Context, cfg gcpCapabilityConfig, run awsCapabilityRunner) (gcpCapabilityResult, error) {
	engine, err := normalizeGCPCapabilityEngine(cfg.Engine)
	if err != nil {
		return gcpCapabilityResult{}, err
	}
	project := strings.TrimSpace(cfg.Project)
	if project == "" {
		project = strings.TrimSpace(cfg.Creds.ProjectID)
	}
	projects, err := normalizeGCPProjects(project)
	if err != nil {
		return gcpCapabilityResult{}, err
	}
	if run == nil {
		run = runEnumBinary
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = cloudEnumTimeout
	}
	home, err := os.MkdirTemp("", "forge-gcp-capabilities-")
	if err != nil {
		return gcpCapabilityResult{}, fmt.Errorf("create isolated HOME: %w", err)
	}
	defer func() { _ = os.RemoveAll(home) }()

	res := gcpCapabilityResult{Engine: engine, Project: projects}
	var raw strings.Builder

	if engine == "cloudfox" || engine == "both" {
		facts, out, notes := runCloudFoxGCPCapabilities(ctx, cfg, projects, home, timeout, run)
		res.Facts = append(res.Facts, facts...)
		res.Notes = append(res.Notes, notes...)
		raw.WriteString(out)
	}
	if engine == "gcppeass" || engine == "both" {
		facts, out, notes := runGCPPEASCapabilities(ctx, cfg, projects, home, timeout, run)
		res.Facts = append(res.Facts, facts...)
		res.Notes = append(res.Notes, notes...)
		raw.WriteString(out)
	}
	res.rawOutput = raw.String()
	res.Facts = dedupeGCPCapabilityFacts(res.Facts)
	if len(res.Facts) > gcpCapabilityMaxFacts {
		res.Facts = res.Facts[:gcpCapabilityMaxFacts]
	}
	for _, f := range res.Facts {
		if res.Principal == "" && f.Principal != "" {
			res.Principal = f.Principal
		}
	}
	if strings.TrimSpace(cfg.OriginTarget) != "" {
		res.CredFacts = gcpCapabilityCredentialFacts(res.rawOutput, cfg.OriginTarget, res.Principal)
	}
	return res, nil
}

// runCloudFoxGCPCapabilities runs `cloudfox gcp --project <p> all-checks`.
func runCloudFoxGCPCapabilities(ctx context.Context, cfg gcpCapabilityConfig, project, home string, timeout time.Duration, run awsCapabilityRunner) ([]gcpCapabilityFact, string, []string) {
	exe := strings.TrimSpace(cfg.CloudFoxPath)
	if exe == "" {
		found, err := exec.LookPath("cloudfox")
		if err != nil {
			return nil, "", []string{"cloudfox not found in PATH; set cloudfox_path to enable it"}
		}
		exe = found
	}
	argv := []string{"gcp"}
	for _, p := range strings.Split(project, ",") {
		argv = append(argv, "--project", strings.TrimSpace(p))
	}
	argv = append(argv, "all-checks")
	env := gcpCapabilityEnv(cfg, home, project)
	out, err := run(ctx, "cloudfox-gcp", exe, argv, env, timeout)
	if err != nil {
		return nil, out, []string{"cloudfox gcp: " + err.Error()}
	}
	loot := readCloudFoxLoot(home)
	return parseGCPCapabilityFacts(out, loot, "cloudfox-gcp"), out, nil
}

// runGCPPEASCapabilities runs the vendored GCPPEAS.py as a separate process.
func runGCPPEASCapabilities(ctx context.Context, cfg gcpCapabilityConfig, project, home string, timeout time.Duration, run awsCapabilityRunner) ([]gcpCapabilityFact, string, []string) {
	script := strings.TrimSpace(cfg.GCPPEASPath)
	if script == "" {
		return nil, "", []string{"GCPPEAS.py not found; set gcppeass_path to enable it"}
	}
	python := strings.TrimSpace(cfg.PythonPath)
	if python == "" {
		found, err := exec.LookPath("python3")
		if err != nil {
			return nil, "", []string{"python3 not found; GCPPEAS skipped"}
		}
		python = found
	}
	outFile := filepath.Join(home, "gcppeass.json")
	argv := buildGCPPEASArgv(script, project, outFile)
	env := gcpCapabilityEnv(cfg, home, project)
	out, err := run(ctx, "gcppeass", python, argv, env, timeout)
	data, readErr := os.ReadFile(outFile)
	if err != nil && readErr != nil {
		return nil, out, []string{"gcppeass: " + err.Error()}
	}
	raw := out + "\n" + string(data)
	return parseGCPCapabilityFacts(raw, nil, "gcppeass"), raw, nil
}

// buildGCPPEASArgv keeps the child invocation bounded and non-interactive. The
// token and key path travel only through the environment, never argv.
func buildGCPPEASArgv(script, project, outFile string) []string {
	return []string{
		script, "--no-update-rules", "--no-ask",
		"--projects", project, "--threads", "5",
		"--timeout", "20", "--retries", "2",
		"--out-json-path", outFile,
	}
}

// gcpCapabilityEnv is a strict whitelist: minimal system base plus the project,
// token and optional service-account path. FORGE secrets are never forwarded.
func gcpCapabilityEnv(cfg gcpCapabilityConfig, home, project string) []string {
	// Replace HOME rather than appending a second copy: a duplicate key leaves
	// the child's getenv result undefined, which would defeat the isolated
	// CloudFox loot directory.
	env := make([]string, 0, 16)
	for _, kv := range enumBaseEnv() {
		if strings.HasPrefix(kv, "HOME=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "HOME="+home,
		"CLOUDSDK_CORE_PROJECT="+project, "GOOGLE_CLOUD_PROJECT="+project)
	token := strings.TrimSpace(cfg.Token)
	if token == "" {
		token = strings.TrimSpace(cfg.Creds.AccessToken)
	}
	if token != "" {
		env = append(env, "CLOUDSDK_AUTH_ACCESS_TOKEN="+token)
	}
	if p := strings.TrimSpace(cfg.SAKeyPath); p != "" {
		env = append(env, "GOOGLE_APPLICATION_CREDENTIALS="+p)
	}
	return env
}
