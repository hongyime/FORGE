package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	actool "forge/internal/norma/tool"
)

// 本文件实现 Phase 5「云枚举器」外部工具包装(依据 docs/phase5-cloud-enum-design.md
// 与 INTEGRATION_NOTES.md §5 D / §7 Phase 5)。aws-enumerator 是一个只读 AWS 枚举
// 二进制(600+ Get/List/Describe API,不含写入)。FORGE 以 host 工具方式把它包成
// `aws_enum`,遵循与 Phase 3 CLI 工作包相同的进程纪律:exec.LookPath 发现、参数数组
// 禁 shell、有界 stdout/stderr、ctx 取消 kills 进程树、env 严格白名单(不转发任何
// FORGE 机密)。Credentials are supplied by the owner in system settings and are
// injected into the child process env only when it is started; at rest they are
// encrypted with AES-256-GCM (key in data/vault.key) and are never echoed to logs
// or model records. 三态就绪:可执行存在(present)→ 适配器支持(supported)→ 凭证已配置(ready)。

// 设置键:云枚举 AWS 凭证(JSON,含 access_key_id / secret_access_key / region /
// session_token)与可选的二进制路径覆盖。凭证只在子进程 env 白名单里注入,绝不
// 进入 agent 工具面、日志或 llmrec。
const (
	settingAWSCreds   = "aws_enum_creds"
	settingAWSEnumExe = "aws_enumerator_path"
)

// awsCreds 是 aws-enumerator 需要的凭证快照。字段名与 AWS SDK 环境变量一一对应。
type awsCreds struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	Region          string `json:"region"`
	SessionToken    string `json:"session_token"`
}

// masked 返回仅保留提示的凭证视图(用于错误/审计,绝不打印明文)。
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

// cloudEnumProbeResult 是三态就绪报告。Hint 只陈述 FORGE 自己的结论,不回声子进程输出。
type cloudEnumProbeResult struct {
	Adapter   string `json:"adapter"`
	Present   bool   `json:"present"`
	Supported bool   `json:"supported"`
	Ready     bool   `json:"ready"`
	Version   string `json:"version,omitempty"`
	Hint      string `json:"hint,omitempty"`
}

// cloudEnumTimeout 是单次枚举的运行上限(全服务枚举可能较慢)。
const cloudEnumTimeout = 10 * time.Minute

// cloudEnumEnv 构造子进程的严格白名单环境:仅 AWS 凭证 + 一个最小安全基集。FORGE 自身
// 的机密(ANTHROPIC/OPENAI key、代理、JWT 等)一律不转发。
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
	// 二进制运行所需的最小系统基集(不含任何 FORGE 业务机密)。
	for _, k := range []string{"SystemRoot", "ComSpec", "TEMP", "TMP", "USERPROFILE", "HOME", "PATH", "PATHEXT"} {
		if v, ok := os.LookupEnv(k); ok {
			add(k, v)
		}
	}
	return env
}

// limitedBuffer 是有界的字节缓冲:超出 limit 的写入被丢弃,避免子进程输出把内存/上下文冲爆。
type limitedBuffer struct {
	b     bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.limit > 0 && l.b.Len() >= l.limit {
		return len(p), nil // 丢弃,但返回写入长度以保持 io.Writer 契约
	}
	if l.limit > 0 && len(p) > l.limit-l.b.Len() {
		_, _ = l.b.Write(p[:l.limit-l.b.Len()])
		return len(p), nil
	}
	return l.b.Write(p)
}

func (l *limitedBuffer) String() string { return l.b.String() }

// killCloudEnumTree 终止子进程(树)。Windows 用 taskkill /T /F 保证连同孙进程一起回收;
// 其余平台退回直接 Kill。与 agent/cli 的进程纪律一致。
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

// runCloudEnumBinary 驱动一个 aws-enumerator 子进程:参数数组(禁 shell)、有界输出、
// 超时、ctx 取消 kills 进程树。返回合并的 stdout+stderr。
func runCloudEnumBinary(ctx context.Context, exe string, argv []string, env []string, timeout time.Duration) (string, error) {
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
		return "", fmt.Errorf("start aws-enumerator: %w", err)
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
		return out, fmt.Errorf("aws-enumerator timed out after %s", timeout)
	}
	if waitErr != nil {
		return out, fmt.Errorf("aws-enumerator failed: %w", waitErr)
	}
	return out, nil
}

// makeCloudEnumProbe 组装三态就绪报告(exeFound = 二进制可发现,credsReady = 凭证已配置)。
func makeCloudEnumProbe(exeFound, credsReady bool) cloudEnumProbeResult {
	res := cloudEnumProbeResult{Adapter: "aws-enumerator"}
	if !exeFound {
		res.Hint = "aws-enumerator not found in PATH; install it or set aws_enumerator_path in system settings"
		return res
	}
	res.Present = true
	res.Supported = true
	if credsReady {
		res.Ready = true
	} else {
		res.Hint = "AWS credentials not configured; set aws_enum_creds in system settings before enumerating"
	}
	return res
}

// awsCreds 读取操作者配置的 AWS 凭证。ok=false 表示未配置或不完整。A legacy
// plaintext row is re-saved sealed in this same call; decryption or key failures
// are returned (not folded into "unset") so the operator sees the real cause.
func (s *Server) awsCreds() (awsCreds, bool, error) {
	v, ok, err := s.m.pg.GetSetting(settingAWSCreds)
	if err != nil {
		return awsCreds{}, false, fmt.Errorf("setting %s: %w", settingAWSCreds, err)
	}
	if !ok || strings.TrimSpace(v) == "" {
		return awsCreds{}, false, nil
	}
	plain := v
	switch {
	case strings.HasPrefix(v, sealedValuePrefix):
		plain, err = s.openSetting(settingAWSCreds, v)
		if err != nil {
			return awsCreds{}, false, err
		}
	case json.Valid([]byte(v)):
		sealed, err := s.sealSetting(settingAWSCreds, v)
		if err != nil {
			return awsCreds{}, false, err
		}
		if err := s.m.pg.SetSetting(settingAWSCreds, sealed); err != nil {
			return awsCreds{}, false, fmt.Errorf("setting %s: migrate plaintext: %w", settingAWSCreds, err)
		}
		log.Printf("[cloud-enum] setting %s was stored in plaintext; migrated to encrypted at rest", settingAWSCreds)
	}
	var c awsCreds
	if err := json.Unmarshal([]byte(plain), &c); err != nil {
		return awsCreds{}, false, nil
	}
	if strings.TrimSpace(c.AccessKeyID) == "" || strings.TrimSpace(c.SecretAccessKey) == "" {
		return awsCreds{}, false, nil
	}
	return c, true, nil
}

// cloudEnumExe 解析 aws-enumerator 二进制:显式路径覆盖 > PATH 查找。
func (s *Server) cloudEnumExe() (string, error) {
	if v, ok, _ := s.m.pg.GetSetting(settingAWSEnumExe); ok && strings.TrimSpace(v) != "" {
		p := strings.TrimSpace(v)
		if _, err := os.Stat(p); err != nil {
			return "", fmt.Errorf("aws_enumerator_path %q: %w", p, err)
		}
		return p, nil
	}
	return exec.LookPath("aws-enumerator")
}

// runCloudEnum 执行一次 AWS 枚举:发现二进制 → 校验凭证 → 参数数组调用 enum 子命令。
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

// cloudEnumProbe 报告 aws-enumerator 的三态就绪(present/supported/ready)。
func (s *Server) cloudEnumProbe() cloudEnumProbeResult {
	_, err := s.cloudEnumExe()
	_, credsReady, credsErr := s.awsCreds()
	if credsErr != nil {
		log.Printf("[cloud-enum] %v", credsErr)
	}
	return makeCloudEnumProbe(err == nil, credsReady)
}

// cloudEnumTool 返回 `aws_enum` 内置工具(host 工具,经 tools 表按 agent 绑定)。
func (s *Server) cloudEnumTool() actool.CoreTool {
	return wrTool("aws_enum",
		"枚举目标 AWS 账号的云资源(只读 Get/List/Describe API,600+ 调用,不执行写入)。Configure AWS credentials (access_key_id / secret_access_key / region, optional session_token) in system settings first — they are encrypted at rest on the server (AES-256-GCM), only hints are shown, and they never enter this tool's parameters or logs.结果以 JSON 落盘于工作区;把关键结论用 record_fact / report_finding 记入探索图并标注 provenance=aws-enumerator。services 传逗号分隔服务名(如 iam,s3,sts,ec2)或 all;speed 控制并发节奏(slow/normal/fast,默认 normal)。",
		objSchema(map[string]any{
			"services": strParam("逗号分隔的 AWS 服务名(如 iam,s3,sts,ec2)或 all"),
			"speed":    map[string]any{"type": "string", "enum": []string{"slow", "normal", "fast"}, "description": "枚举速度(默认 normal)"},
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

// cloudEnumTools 返回云枚举 host 工具集(目前仅 aws_enum)。
func (s *Server) cloudEnumTools() []actool.CoreTool {
	return []actool.CoreTool{s.cloudEnumTool()}
}

// seedCloudEnum 把 aws_enum 播种进 tools 表(首插入 only),默认绑定给 worker。绑定可
// 在工具管理页按 agent 调整。与 traffic 工具同构。
func (s *Server) seedCloudEnum() error {
	t := s.cloudEnumTool()
	schema, _ := json.Marshal(t.InputSchema())
	bindings, _ := json.Marshal([]string{"worker"})
	return s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings)
}
