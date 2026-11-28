package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	actool "forge/internal/norma/tool"
)

// injected into the child process env only when it is started; at rest they are
// encrypted with AES-256-GCM (key in data/vault.key) and are never echoed to logs

const (
	settingAWSCreds   = "aws_enum_creds"
	settingAWSEnumExe = "aws_enumerator_path"
)

type awsCreds struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	Region          string `json:"region"`
	SessionToken    string `json:"session_token"`
}

func (c awsCreds) masked() string {
	hint := func(s string, keep int) string {
		if s == "" {
			return "(empty)"
		}
		if len(s) <= keep {
			return strings.Repeat("*", len(s))
		}
		return s[:keep] + strings.Repeat("*", len(s)-keep)
	}
	return fmt.Sprintf("access_key_id=%s region=%s", hint(c.AccessKeyID, 4), c.Region)
}

type cloudEnumProbeResult struct {
	Adapter   string `json:"adapter"`
	Present   bool   `json:"present"`
	Supported bool   `json:"supported"`
	Ready     bool   `json:"ready"`
	Version   string `json:"version,omitempty"`
	Hint      string `json:"hint,omitempty"`
}

const cloudEnumTimeout = 10 * time.Minute

func cloudEnumEnv(creds awsCreds) []string {
	env := make([]string, 0, 12)
	add := func(k, v string) {
		if v != "" {
			env = append(env, k+"="+v)
		}
	}
	add("AWS_ACCESS_KEY_ID", creds.AccessKeyID)
	add("AWS_SECRET_ACCESS_KEY", creds.SecretAccessKey)
	add("AWS_SESSION_TOKEN", creds.SessionToken)
	add("AWS_REGION", creds.Region)

	return append(env, enumBaseEnv()...)
}

type limitedBuffer struct {
	b     bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.limit > 0 && l.b.Len() >= l.limit {
		return len(p), nil
	}
	if l.limit > 0 && len(p) > l.limit-l.b.Len() {
		_, _ = l.b.Write(p[:l.limit-l.b.Len()])
		return len(p), nil
	}
	return l.b.Write(p)
}

func (l *limitedBuffer) String() string { return l.b.String() }

func killCloudEnumTree(c *exec.Cmd) {
	if c.Process == nil {
		return
	}
	_ = c.Process.Kill()
	if runtime.GOOS == "windows" {
		if tk, err := exec.LookPath("taskkill"); err == nil {
			tctx, tcancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer tcancel()
			k := exec.CommandContext(tctx, tk, "/T", "/F", "/PID", strconv.Itoa(c.Process.Pid))
			k.SysProcAttr = cloudEnumProcAttr()
			_ = k.Run()
		}
	}
}

func runCloudEnumBinary(ctx context.Context, exe string, argv []string, env []string, timeout time.Duration) (string, error) {
	return runEnumBinary(ctx, "aws-enumerator", exe, argv, env, timeout)
}

func makeCloudEnumProbe(exeFound, credsReady bool) cloudEnumProbeResult {
	return makeEnumProbe("aws-enumerator",
		"aws-enumerator not found in PATH; install it or set aws_enumerator_path in system settings",
		"AWS credentials not configured; set aws_enum_creds in system settings before enumerating",
		exeFound, credsReady)
}

// plaintext row is re-saved sealed in this same call; decryption or key failures
// are returned (not folded into "unset") so the operator sees the real cause.
func (s *Server) awsCreds() (awsCreds, bool, error) {
	var c awsCreds
	ok, err := s.loadSealedJSON(settingAWSCreds, &c)
	if err != nil || !ok {
		return awsCreds{}, false, err
	}
	if strings.TrimSpace(c.AccessKeyID) == "" || strings.TrimSpace(c.SecretAccessKey) == "" {
		return awsCreds{}, false, nil
	}
	return c, true, nil
}

func (s *Server) cloudEnumExe() (string, error) {
	return s.enumExe(settingAWSEnumExe, "aws-enumerator")
}

func (s *Server) runCloudEnum(ctx context.Context, services, speed string) (string, error) {
	exe, err := s.cloudEnumExe()
	if err != nil {
		return "", fmt.Errorf("aws-enumerator unavailable: %w", err)
	}
	creds, ok, err := s.awsCreds()
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("AWS credentials not configured; set aws_enum_creds in system settings (credentials are encrypted at rest; only hints are shown)")
	}
	services = strings.TrimSpace(services)
	if services == "" {
		return "", fmt.Errorf("services is required (comma-separated, e.g. iam,s3,sts,ec2, or all)")
	}
	if speed == "" {
		speed = "normal"
	}
	if speed != "slow" && speed != "normal" && speed != "fast" {
		return "", fmt.Errorf("speed must be slow, normal, or fast")
	}
	out, err := runCloudEnumBinary(ctx, exe, []string{"enum", "-services", services, "-speed", speed}, cloudEnumEnv(creds), cloudEnumTimeout)
	if err != nil {
		return "", err
	}
	return out, nil
}

func (s *Server) cloudEnumProbe() cloudEnumProbeResult {
	_, err := s.cloudEnumExe()
	_, credsReady, credsErr := s.awsCreds()
	if credsErr != nil {
		log.Printf("[cloud-enum] %v", credsErr)
	}
	return makeCloudEnumProbe(err == nil, credsReady)
}

func (s *Server) cloudEnumTool() actool.CoreTool {
	return wrTool("aws_enum",
		"Enumerate cloud resources in the target AWS account through read-only Get/List/Describe APIs (600+ calls; no writes). Configure AWS credentials (access_key_id, secret_access_key, region, and optional session_token) in system settings first. They are encrypted at rest on the server with AES-256-GCM; only hints are shown and they never enter tool parameters or logs. Results are stored as JSON in the workspace. Record key conclusions through record_fact or report_finding with provenance=aws-enumerator. services accepts comma-separated names such as iam,s3,sts,ec2 or all. speed controls concurrency (slow, normal, or fast; default normal).",
		objSchema(map[string]any{
			"services": strParam("Comma-separated AWS service names, such as iam,s3,sts,ec2, or all"),
			"speed":    map[string]any{"type": "string", "enum": []string{"slow", "normal", "fast"}, "description": "Enumeration speed (default normal)"},
		}, "services"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Services string `json:"services"`
				Speed    string `json:"speed"`
			}
			_ = json.Unmarshal(in, &a)
			out, err := s.runCloudEnum(ctx, a.Services, a.Speed)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(out), nil
		})
}

func (s *Server) cloudEnumTools() []actool.CoreTool {
	return []actool.CoreTool{s.cloudEnumTool(), s.azureEnumTool(), s.gcpEnumTool()}
}

func (s *Server) seedCloudEnum() error {
	for _, t := range s.cloudEnumTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal([]string{"worker"})
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}
