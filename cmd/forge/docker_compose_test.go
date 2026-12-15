package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"forge/server"
)

type composeService struct {
	Environment map[string]string `json:"environment"`
	Ports       []struct {
		HostIP string `json:"host_ip"`
		Target int    `json:"target"`
	} `json:"ports"`
	Volumes []struct {
		Source string `json:"source"`
		Target string `json:"target"`
	} `json:"volumes"`
	Entrypoint []string `json:"entrypoint"`
	Command    []string `json:"command"`
}

func TestComposePlaintextOverrideRequiresLoopbackPublication(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker is required to resolve the Compose deployment")
	}

	loopback := composeForgeService(t, nil)
	if len(loopback.Ports) == 0 || loopback.Ports[0].HostIP != "127.0.0.1" || loopback.Ports[0].Target != 8787 {
		t.Fatalf("default Compose publication = %#v, want loopback port 8787", loopback.Ports)
	}
	if strings.Join(loopback.Command, " ") != "-addr :8787 -proxy :8788" {
		t.Fatalf("default Compose command = %#v, want internal listener command", loopback.Command)
	}
	allow := composeEntrypointEnv(t, loopback)["FORGE_ALLOW_INSECURE_HTTP"]
	if allow != "1" {
		t.Fatalf("default Compose entrypoint FORGE_ALLOW_INSECURE_HTTP = %q, want 1", allow)
	}
	t.Setenv("FORGE_ALLOW_INSECURE_HTTP", allow)
	if err := server.ValidatePlaintextHTTPBind(":8787"); err != nil {
		t.Fatalf("default Compose listener rejected: %v", err)
	}

	ipv6 := composeForgeService(t, []string{"FORGE_BIND=::1"})
	if len(ipv6.Ports) == 0 || ipv6.Ports[0].HostIP != "::1" || ipv6.Ports[0].Target != 8787 {
		t.Fatalf("IPv6 Compose publication = %#v, want ::1 port 8787", ipv6.Ports)
	}
	allow = composeEntrypointEnv(t, ipv6)["FORGE_ALLOW_INSECURE_HTTP"]
	if allow != "1" {
		t.Fatalf("IPv6 Compose entrypoint FORGE_ALLOW_INSECURE_HTTP = %q, want 1", allow)
	}
	t.Setenv("FORGE_ALLOW_INSECURE_HTTP", allow)
	if err := server.ValidatePlaintextHTTPBind(":8787"); err != nil {
		t.Fatalf("IPv6 Compose listener rejected: %v", err)
	}

	remote := composeForgeService(t, []string{"FORGE_BIND=0.0.0.0"})
	if len(remote.Ports) == 0 || remote.Ports[0].HostIP != "0.0.0.0" || remote.Ports[0].Target != 8787 {
		t.Fatalf("remote Compose publication = %#v, want 0.0.0.0 port 8787", remote.Ports)
	}
	allow = composeEntrypointEnv(t, remote)["FORGE_ALLOW_INSECURE_HTTP"]
	if allow != "" {
		t.Fatalf("remote Compose entrypoint FORGE_ALLOW_INSECURE_HTTP = %q, want empty", allow)
	}
	t.Setenv("FORGE_ALLOW_INSECURE_HTTP", allow)
	if err := server.ValidatePlaintextHTTPBind(":8787"); err == nil {
		t.Fatal("remote plaintext listener started without an explicit override")
	}
}

func TestComposeBrokerOnlyNoCredentialMounts(t *testing.T) {
	svc := composeForgeService(t, nil)
	forbidden := []string{"auth.json", ".claude.json", "hosts.yml", "data.sqlite3", "settings.json", "fnm", "/run/forge-cli"}
	for _, v := range svc.Volumes {
		joined := v.Source + "->" + v.Target
		for _, bad := range forbidden {
			if strings.Contains(joined, bad) {
				t.Fatalf("credential/runtime mount %q must not be present (broker-only)", joined)
			}
		}
	}
	foundBrokers := false
	for _, v := range svc.Volumes {
		if v.Target == "/run/forge-brokers" {
			foundBrokers = true
		}
	}
	if !foundBrokers {
		t.Fatal("expected /run/forge-brokers socket mount")
	}
	for _, key := range []string{
		"FORGE_AGY_BROKER_SOCKET", "FORGE_CODEX_BROKER_SOCKET", "FORGE_CLAUDE_BROKER_SOCKET",
		"FORGE_COPILOT_BROKER_SOCKET", "FORGE_OPENCODE_BROKER_SOCKET", "FORGE_KIRO_CLI_BROKER_SOCKET",
	} {
		if svc.Environment[key] == "" {
			t.Fatalf("environment %s not set", key)
		}
	}
}

func composeForgeService(t *testing.T, extraEnv []string) composeService {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("docker", "compose", "-f", "docker-compose.yml", "config", "--format", "json")
	cmd.Dir = root
	cmd.Env = append([]string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=/tmp/forge-compose-test",
		"XDG_RUNTIME_DIR=/tmp/forge-compose-test",
		"UID=1000",
		"GID=1000",
		"POSTGRES_PASSWORD=test-password",
		"NORDVPN_GID=999",
	}, extraEnv...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("resolve Compose: %v", err)
	}
	var config struct {
		Services map[string]composeService `json:"services"`
	}
	if err := json.Unmarshal(out, &config); err != nil {
		t.Fatalf("decode Compose config: %v", err)
	}
	service, ok := config.Services["forge"]
	if !ok {
		t.Fatal("Compose config has no forge service")
	}
	return service
}

func composeEntrypointEnv(t *testing.T, service composeService) map[string]string {
	t.Helper()
	if len(service.Entrypoint) != 4 || service.Entrypoint[0] != "/bin/sh" || service.Entrypoint[1] != "-ec" {
		t.Fatalf("Compose entrypoint = %#v, want shell policy", service.Entrypoint)
	}
	script := strings.ReplaceAll(service.Entrypoint[2], "$$", "$")
	script = strings.Replace(script, "exec /app/start.sh \"$@\"", "exec /usr/bin/env", 1)
	if script == service.Entrypoint[2] {
		t.Fatal("Compose entrypoint does not delegate to start.sh")
	}
	cmd := exec.Command("/bin/sh", "-ec", script)
	cmd.Env = make([]string, 0, len(service.Environment)+1)
	for key, value := range service.Environment {
		cmd.Env = append(cmd.Env, key+"="+value)
	}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("run Compose entrypoint policy: %v", err)
	}
	env := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			env[key] = value
		}
	}
	return env
}
