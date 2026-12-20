// Package vpn is the single source of the NordVPN connectivity probe shared by
// the task-creation gate (server) and the live-QA preflight (cmd/forge-work),
// so the two cannot drift.
package vpn

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
)

const (
	liveQATunnelContainerEnv = "FORGE_LIVE_QA_VPN_CONTAINER"
	tunnelInterfaceEnv       = "FORGE_VPN_TUNNEL_INTERFACE"
)

// Status runs `nordvpn status` and reports connectivity. On success it returns
// the connected server hostname when the output carries one, otherwise the
// literal "Connected". The error states (command failed, not connected) carry
// the trimmed tool output so callers can surface the real reason.
func Status() (string, error) {
	if container := strings.TrimSpace(os.Getenv(liveQATunnelContainerEnv)); container != "" {
		return containerStatus(container, commandOutput)
	}
	if iface := strings.TrimSpace(os.Getenv(tunnelInterfaceEnv)); iface != "" {
		return interfaceStatus(iface, net.Interfaces)
	}
	output, err := exec.Command("nordvpn", "status").CombinedOutput()
	return parseStatus(string(output), err)
}

type commandOutputFunc func(name string, args ...string) ([]byte, error)

func commandOutput(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

// containerStatus proves that the Gluetun sidecar is healthy, its WireGuard
// interface is up, DNS stays local to the namespace, and its public egress is
// distinct from the host. It intentionally never returns either public IP.
func containerStatus(container string, run commandOutputFunc) (string, error) {
	health, err := run("docker", "inspect", "--format", "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}", container)
	if err != nil {
		return "", fmt.Errorf("VPN tunnel inspect failed: %v", err)
	}
	if strings.TrimSpace(string(health)) != "running healthy" {
		return "", fmt.Errorf("VPN tunnel is not healthy")
	}
	link, err := run("docker", "exec", container, "/sbin/ip", "link", "show", "dev", "tun0")
	if err != nil || !strings.Contains(string(link), "UP") {
		return "", fmt.Errorf("VPN tunnel interface tun0 is not up")
	}
	dns, err := run("docker", "exec", container, "cat", "/etc/resolv.conf")
	if err != nil || !hasLocalNameserver(string(dns)) {
		return "", fmt.Errorf("VPN tunnel DNS is not namespace-local")
	}
	tunnelIP, err := publicIP(run, "docker", "exec", container, "/usr/bin/wget", "-q", "-T", "10", "-O", "-", "https://api.ipify.org")
	if err != nil {
		return "", fmt.Errorf("VPN tunnel public-IP probe failed: %v", err)
	}
	hostIP, err := publicIP(run, "/usr/bin/wget", "-q", "-T", "10", "-O", "-", "https://api.ipify.org")
	if err != nil {
		return "", fmt.Errorf("host public-IP probe failed: %v", err)
	}
	if tunnelIP == hostIP {
		return "", fmt.Errorf("VPN tunnel public IP matches the host")
	}
	return "Gluetun healthy; tun0 up; namespace-local DNS; distinct public egress", nil
}

func publicIP(run commandOutputFunc, name string, args ...string) (string, error) {
	output, err := run(name, args...)
	if err != nil {
		return "", err
	}
	ip := net.ParseIP(strings.TrimSpace(string(output)))
	if ip == nil {
		return "", fmt.Errorf("invalid public-IP response")
	}
	return ip.String(), nil
}

func hasLocalNameserver(resolvConf string) bool {
	for _, line := range strings.Split(resolvConf, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "nameserver" && (fields[1] == "127.0.0.1" || fields[1] == "::1") {
			return true
		}
	}
	return false
}

func interfaceStatus(name string, list func() ([]net.Interface, error)) (string, error) {
	interfaces, err := list()
	if err != nil {
		return "", fmt.Errorf("VPN interface list failed: %v", err)
	}
	for _, iface := range interfaces {
		if iface.Name == name {
			if iface.Flags&net.FlagUp == 0 {
				return "", fmt.Errorf("VPN interface %s is down", name)
			}
			return fmt.Sprintf("VPN interface %s is up", name), nil
		}
	}
	return "", fmt.Errorf("VPN interface %s is missing", name)
}

// parseStatus is the pure parsing core, split out so it is testable without a
// real nordvpn binary.
func parseStatus(text string, cmdErr error) (string, error) {
	if cmdErr != nil {
		return "", fmt.Errorf("nordvpn status failed: %v", cmdErr)
	}
	if !strings.Contains(text, "Status: Connected") {
		return "", fmt.Errorf("VPN is not connected (nordvpn status shows: %s)", strings.TrimSpace(text))
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "Hostname:") {
			return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "Hostname:")), nil
		}
	}
	return "Connected", nil
}
