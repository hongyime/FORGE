package server

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// ProxyCapability is the cached result of checking the explicit proxy flag a
// scanner needs to reach the recording proxy.
type ProxyCapability struct {
	Tool       string
	ProxyFlag  string
	Advertised bool
	Err        string
}

var proxyCapabilityCache sync.Map // executable path + flag -> ProxyCapability

// CheckProxyCapability checks help once per executable path. A missing optional
// tool is reported but left to the normal command error path; an installed tool
// whose flag disappeared is a routing failure and must block dispatch.
func CheckProxyCapability(ctx context.Context, tool string) ProxyCapability {
	flag := proxyFlagForTool(tool)
	capability := ProxyCapability{Tool: tool, ProxyFlag: flag}
	if flag == "" {
		return capability
	}
	path, err := exec.LookPath(tool)
	if err != nil {
		capability.Err = "not installed"
		return capability
	}
	key := path + "\x00" + flag
	if cached, ok := proxyCapabilityCache.Load(key); ok {
		return cached.(ProxyCapability)
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	output, _ := exec.CommandContext(probeCtx, path, "-h").CombinedOutput()
	capability.Advertised = strings.Contains(string(output), flag)
	proxyCapabilityCache.Store(key, capability)
	return capability
}

// assertCommandProxyCapabilities runs immediately before a rewritten scanner
// command. It only considers actual command words, never flag-like arguments.
func assertCommandProxyCapabilities(ctx context.Context, command string) error {
	for _, tool := range []string{"nuclei", "ffuf"} {
		if len(commandToolOffsets(command, tool)) == 0 {
			continue
		}
		capability := CheckProxyCapability(ctx, tool)
		if capability.Err == "" && !capability.Advertised {
			return fmt.Errorf("%s proxy flag %q is not advertised; refusing proxy-routed command", tool, capability.ProxyFlag)
		}
	}
	return nil
}

// AssertProxyCapabilities reports the current scanner capabilities for status
// surfaces and startup diagnostics without dispatching a recipe command.
func AssertProxyCapabilities(ctx context.Context) ([]ProxyCapability, error) {
	caps := make([]ProxyCapability, 0, 3)
	var broken []string
	for _, tool := range []string{"curl", "nuclei", "ffuf"} {
		capability := CheckProxyCapability(ctx, tool)
		caps = append(caps, capability)
		if capability.Err == "" && !capability.Advertised {
			broken = append(broken, tool+" (expected "+capability.ProxyFlag+")")
		}
	}
	if len(broken) > 0 {
		return caps, fmt.Errorf("proxy flag no longer advertised by: %s", strings.Join(broken, ", "))
	}
	return caps, nil
}

func proxyDowngradeFact(tool string) string {
	return "fingerprint: header-only (tool " + tool + " has no proxy flag; TLS not impersonated)"
}
