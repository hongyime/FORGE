package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"

	actool "forge/internal/norma/tool"
)

// Multi-cloud enumeration adapters. cloud-enum.md and cloudenum.go define the
// AWS wrapper; this file adds Azure and GCP through the same external-binary
// discipline without duplicating it: exec.LookPath discovery, argv arrays with
// no shell, bounded stdout/stderr, ctx cancellation killing the process tree,
// and a strict env whitelist. Credentials live only in sealed settings
// (enc: AES-256-GCM, data/vault.key) and are injected into the child env at
// start time only. The three-state probe (present/supported/ready) mirrors AWS.
const (
	settingAzureCreds   = "azure_enum_creds"
	settingAzureEnumExe = "azure_enumerator_path"
	settingGCPCreds     = "gcp_enum_creds"
	settingGCPEnumExe   = "gcp_enumerator_path"

	azureEnumeratorBin = "azure-enumerator"
	gcpEnumeratorBin   = "gcp-enumerator"
)

// azureCreds is the credential snapshot for azure-enumerator. Field names map
// to the standard AZURE_* environment variables.
type azureCreds struct {
	TenantID       string `json:"tenant_id"`
	ClientID       string `json:"client_id"`
	ClientSecret   string `json:"client_secret"`
	SubscriptionID string `json:"subscription_id"`
}

func (c azureCreds) masked() string {
	return fmt.Sprintf("tenant_id=%s client_id=%s subscription_id=%s", maskHint(c.TenantID, 4), maskHint(c.ClientID, 4), maskHint(c.SubscriptionID, 4))
}

// gcpCreds is the credential snapshot for gcp-enumerator. An OAuth access
// token is enough for read-only enumeration; project scopes the calls.
type gcpCreds struct {
	AccessToken string `json:"access_token"`
	ProjectID   string `json:"project_id"`
}

func (c gcpCreds) masked() string {
	return fmt.Sprintf("project_id=%s access_token=%s", maskHint(c.ProjectID, 4), maskHint(c.AccessToken, 4))
}

// maskHint keeps a short prefix so an operator can identify a value without
// ever seeing it in full.
func maskHint(s string, keep int) string {
	if s == "" {
		return "(empty)"
	}
	if len(s) <= keep {
		return strings.Repeat("*", len(s))
	}
	return s[:keep] + strings.Repeat("*", len(s)-keep)
}

// enumBaseEnv is the minimal system base set every enumerator needs. It never
// forwards FORGE business secrets (LLM keys, JWT, admin password, proxies).
func enumBaseEnv() []string {
	env := make([]string, 0, 8)
	for _, k := range []string{"SystemRoot", "ComSpec", "TEMP", "TMP", "USERPROFILE", "HOME", "PATH", "PATHEXT"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// azureEnumEnv injects only Azure credentials plus the minimal base set.
func azureEnumEnv(creds azureCreds) []string {
	env := make([]string, 0, 12)
	add := func(k, v string) {
		if v != "" {
			env = append(env, k+"="+v)
		}
	}
	add("AZURE_TENANT_ID", creds.TenantID)
	add("AZURE_CLIENT_ID", creds.ClientID)
	add("AZURE_CLIENT_SECRET", creds.ClientSecret)
	add("AZURE_SUBSCRIPTION_ID", creds.SubscriptionID)
	return append(env, enumBaseEnv()...)
}

// gcpEnumEnv injects only GCP credentials plus the minimal base set.
func gcpEnumEnv(creds gcpCreds) []string {
	env := make([]string, 0, 12)
	add := func(k, v string) {
		if v != "" {
			env = append(env, k+"="+v)
		}
	}
	add("CLOUDSDK_AUTH_ACCESS_TOKEN", creds.AccessToken)
	add("GOOGLE_CLOUD_PROJECT", creds.ProjectID)
	add("CLOUDSDK_CORE_PROJECT", creds.ProjectID)
	return append(env, enumBaseEnv()...)
}

// runEnumBinary drives any enumerator child: argv array (no shell), bounded
// output, timeout, ctx cancellation kills the process tree. label names the
// binary in errors without echoing child output.
func runEnumBinary(ctx context.Context, label, exe string, argv, env []string, timeout time.Duration) (string, error) {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := exec.CommandContext(runCtx, exe, argv...)
	c.Env = env
	c.SysProcAttr = cloudEnumProcAttr()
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

// makeEnumProbe builds the three-state report for an arbitrary adapter.
func makeEnumProbe(adapter, presentHint, credsHint string, exeFound, credsReady bool) cloudEnumProbeResult {
	res := cloudEnumProbeResult{Adapter: adapter}
	if !exeFound {
		res.Hint = presentHint
		return res
	}
	res.Present = true
	res.Supported = true
	if credsReady {
		res.Ready = true
	} else {
		res.Hint = credsHint
	}
	return res
}

// loadSealedJSON reads a JSON credential setting through the vault. A legacy
// plaintext row is migrated to sealed form on the first read, so no plaintext
// row survives a read. An empty or malformed value reports unconfigured.
func (s *Server) loadSealedJSON(setting string, dst any) (bool, error) {
	v, ok, err := s.m.pg.GetSetting(setting)
	if err != nil {
		return false, fmt.Errorf("setting %s: %w", setting, err)
	}
	if !ok || strings.TrimSpace(v) == "" {
		return false, nil
	}
	plain := v
	switch {
	case strings.HasPrefix(v, sealedValuePrefix):
		plain, err = s.openSetting(setting, v)
		if err != nil {
			return false, err
		}
	case json.Valid([]byte(v)):
		sealed, err := s.sealSetting(setting, v)
		if err != nil {
			return false, err
		}
		if err := s.m.pg.SetSetting(setting, sealed); err != nil {
			return false, fmt.Errorf("setting %s: migrate plaintext: %w", setting, err)
		}
		log.Printf("[cloud-enum] setting %s was stored in plaintext; migrated to encrypted at rest", setting)
	}
	if err := json.Unmarshal([]byte(plain), dst); err != nil {
		return false, nil
	}
	return true, nil
}

// enumExe resolves an enumerator binary: explicit path override > PATH lookup.
func (s *Server) enumExe(setting, bin string) (string, error) {
	if v, ok, _ := s.m.pg.GetSetting(setting); ok && strings.TrimSpace(v) != "" {
		p := strings.TrimSpace(v)
		if _, err := os.Stat(p); err != nil {
			return "", fmt.Errorf("%s %q: %w", setting, p, err)
		}
		return p, nil
	}
	return exec.LookPath(bin)
}

// credsValidationError marks a client-supplied payload that is malformed, so
// putSettings answers 400 instead of 500 (seal failures stay 500).
type credsValidationError struct{ msg string }

func (e credsValidationError) Error() string { return e.msg }

// storeCredsSetting validates then seals a credential JSON setting. Empty
// clears; an already-sealed value is stored verbatim.
func (s *Server) storeCredsSetting(setting, raw string, validate func([]byte) error) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, sealedValuePrefix) {
		return raw, nil
	}
	if err := validate([]byte(raw)); err != nil {
		return "", err
	}
	return s.sealSetting(setting, raw)
}

func validateAWSCreds(raw []byte) error {
	var c awsCreds
	if err := json.Unmarshal(raw, &c); err != nil {
		return credsValidationError{"aws_enum_creds must be a JSON object"}
	}
	if strings.TrimSpace(c.AccessKeyID) == "" || strings.TrimSpace(c.SecretAccessKey) == "" {
		return credsValidationError{"aws_enum_creds requires access_key_id and secret_access_key"}
	}
	return nil
}

func validateAzureCreds(raw []byte) error {
	var c azureCreds
	if err := json.Unmarshal(raw, &c); err != nil {
		return credsValidationError{"azure_enum_creds must be a JSON object"}
	}
	if strings.TrimSpace(c.TenantID) == "" || strings.TrimSpace(c.ClientID) == "" || strings.TrimSpace(c.ClientSecret) == "" {
		return credsValidationError{"azure_enum_creds requires tenant_id, client_id and client_secret"}
	}
	return nil
}

func validateGCPCreds(raw []byte) error {
	var c gcpCreds
	if err := json.Unmarshal(raw, &c); err != nil {
		return credsValidationError{"gcp_enum_creds must be a JSON object"}
	}
	if strings.TrimSpace(c.AccessToken) == "" {
		return credsValidationError{"gcp_enum_creds requires access_token"}
	}
	return nil
}

func (s *Server) azureCreds() (azureCreds, bool, error) {
	var c azureCreds
	ok, err := s.loadSealedJSON(settingAzureCreds, &c)
	if err != nil || !ok {
		return azureCreds{}, false, err
	}
	if strings.TrimSpace(c.TenantID) == "" || strings.TrimSpace(c.ClientID) == "" || strings.TrimSpace(c.ClientSecret) == "" {
		return azureCreds{}, false, nil
	}
	return c, true, nil
}

func (s *Server) gcpCreds() (gcpCreds, bool, error) {
	var c gcpCreds
	ok, err := s.loadSealedJSON(settingGCPCreds, &c)
	if err != nil || !ok {
		return gcpCreds{}, false, err
	}
	if strings.TrimSpace(c.AccessToken) == "" {
		return gcpCreds{}, false, nil
	}
	return c, true, nil
}

// normalizeEnumArgs validates the shared services/speed arguments.
func normalizeEnumArgs(services, speed string) (string, string, error) {
	services = strings.TrimSpace(services)
	if services == "" {
		return "", "", fmt.Errorf("services is required (comma-separated, e.g. compute,storage,iam, or all)")
	}
	if speed == "" {
		speed = "normal"
	}
	if speed != "slow" && speed != "normal" && speed != "fast" {
		return "", "", fmt.Errorf("speed must be slow, normal, or fast")
	}
	return services, speed, nil
}

func (s *Server) runAzureEnum(ctx context.Context, services, speed string) (string, error) {
	exe, err := s.enumExe(settingAzureEnumExe, azureEnumeratorBin)
	if err != nil {
		return "", fmt.Errorf("%s unavailable: %w", azureEnumeratorBin, err)
	}
	creds, ok, err := s.azureCreds()
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("Azure credentials not configured; set %s in system settings (encrypted at rest; only hints are shown)", settingAzureCreds)
	}
	services, speed, err = normalizeEnumArgs(services, speed)
	if err != nil {
		return "", err
	}
	return runEnumBinary(ctx, azureEnumeratorBin, exe, []string{"enum", "-services", services, "-speed", speed}, azureEnumEnv(creds), cloudEnumTimeout)
}

func (s *Server) runGCPEnum(ctx context.Context, services, speed string) (string, error) {
	exe, err := s.enumExe(settingGCPEnumExe, gcpEnumeratorBin)
	if err != nil {
		return "", fmt.Errorf("%s unavailable: %w", gcpEnumeratorBin, err)
	}
	creds, ok, err := s.gcpCreds()
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("GCP credentials not configured; set %s in system settings (encrypted at rest; only hints are shown)", settingGCPCreds)
	}
	services, speed, err = normalizeEnumArgs(services, speed)
	if err != nil {
		return "", err
	}
	return runEnumBinary(ctx, gcpEnumeratorBin, exe, []string{"enum", "-services", services, "-speed", speed}, gcpEnumEnv(creds), cloudEnumTimeout)
}

const (
	azurePresentHint = "azure-enumerator not found in PATH; install it or set azure_enumerator_path in system settings"
	azureCredsHint   = "Azure credentials not configured; set azure_enum_creds in system settings before enumerating"
	gcpPresentHint   = "gcp-enumerator not found in PATH; install it or set gcp_enumerator_path in system settings"
	gcpCredsHint     = "GCP credentials not configured; set gcp_enum_creds in system settings before enumerating"
)

func (s *Server) azureEnumProbe() cloudEnumProbeResult {
	_, exeErr := s.enumExe(settingAzureEnumExe, azureEnumeratorBin)
	_, credsReady, credsErr := s.azureCreds()
	if credsErr != nil {
		log.Printf("[cloud-enum] %v", credsErr)
	}
	return makeEnumProbe(azureEnumeratorBin, azurePresentHint, azureCredsHint, exeErr == nil, credsReady)
}

func (s *Server) gcpEnumProbe() cloudEnumProbeResult {
	_, exeErr := s.enumExe(settingGCPEnumExe, gcpEnumeratorBin)
	_, credsReady, credsErr := s.gcpCreds()
	if credsErr != nil {
		log.Printf("[cloud-enum] %v", credsErr)
	}
	return makeEnumProbe(gcpEnumeratorBin, gcpPresentHint, gcpCredsHint, exeErr == nil, credsReady)
}

func (s *Server) azureEnumTool() actool.CoreTool {
	return wrTool("azure_enum",
		"Enumerate the target Azure subscription through the optional azure-enumerator binary (read-only Get/List APIs). Configure Azure credentials (tenant_id / client_id / client_secret, optional subscription_id) in system settings first -- they are encrypted at rest (AES-256-GCM), only hints are shown, and they never enter this tool's parameters or logs. Record key conclusions with record_fact / report_finding and set provenance=azure-enumerator. services is a comma-separated list (e.g. compute,storage,iam) or all; speed is slow, normal or fast (default normal).",
		objSchema(map[string]any{
			"services": strParam("comma-separated Azure service names (e.g. compute,storage,iam) or all"),
			"speed":    map[string]any{"type": "string", "enum": []string{"slow", "normal", "fast"}, "description": "enumeration speed (default normal)"},
		}, "services"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Services string `json:"services"`
				Speed    string `json:"speed"`
			}
			_ = json.Unmarshal(in, &a)
			out, err := s.runAzureEnum(ctx, a.Services, a.Speed)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(out), nil
		})
}

func (s *Server) gcpEnumTool() actool.CoreTool {
	return wrTool("gcp_enum",
		"Enumerate the target GCP project through the optional gcp-enumerator binary (read-only Get/List APIs). Configure GCP credentials (access_token, optional project_id) in system settings first -- they are encrypted at rest (AES-256-GCM), only hints are shown, and they never enter this tool's parameters or logs. Record key conclusions with record_fact / report_finding and set provenance=gcp-enumerator. services is a comma-separated list (e.g. compute,storage,iam) or all; speed is slow, normal or fast (default normal).",
		objSchema(map[string]any{
			"services": strParam("comma-separated GCP service names (e.g. compute,storage,iam) or all"),
			"speed":    map[string]any{"type": "string", "enum": []string{"slow", "normal", "fast"}, "description": "enumeration speed (default normal)"},
		}, "services"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Services string `json:"services"`
				Speed    string `json:"speed"`
			}
			_ = json.Unmarshal(in, &a)
			out, err := s.runGCPEnum(ctx, a.Services, a.Speed)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(out), nil
		})
}

// cloudEnumProbes reports every cloud adapter for the CLI discovery surface.
func (s *Server) cloudEnumProbes() []cloudEnumProbeResult {
	return []cloudEnumProbeResult{s.cloudEnumProbe(), s.azureEnumProbe(), s.gcpEnumProbe()}
}
