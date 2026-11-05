package server

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// Proxy-capability assertion (plan L2-2). The old assumption that every scanner
// honors HTTP_PROXY is wrong, so routing is done with explicit flags. This check
// confirms a pinned tool still advertises its proxy flag: if a new major version
// dropped or renamed it, routing would silently fall back to header-only
// traffic (JA3 mismatch returns). Failing loudly here beats a silent downgrade.

// ProxyCapability is one tool's proxy-flag probe result.
type ProxyCapability struct {
	Tool       string `json:"tool"`
	ProxyFlag  string `json:"proxy_flag"` // the flag we route with
	Advertised bool   `json:"advertised"` // the flag appears in the tool's -h
	Version    string `json:"version,omitempty"`
	Err        string `json:"err,omitempty"`
}

// OK reports whether the tool advertises the proxy flag we rely on.
func (c ProxyCapability) OK() bool { return c.Advertised }

// CheckProxyCapability probes one installed tool's help text for the proxy flag
// proxyFlagForTool expects. A tool not on PATH is reported (Advertised=false,
// Err set) rather than treated as a hard failure, so an environment missing an
// optional scanner does not break the engagement.
func CheckProxyCapability(ctx context.Context, tool string) ProxyCapability {
	flag := proxyFlagForTool(tool)
	cap := ProxyCapability{Tool: tool, ProxyFlag: flag}
	if flag == "" {
		// No proxy flag known for this tool: header-only is the honest state.
		return cap
	}
	path, err := exec.LookPath(tool)
	if err != nil {
		cap.Err = "not installed"
		return cap
	}
	help := toolHelp(ctx, path, tool)
	cap.Advertised = strings.Contains(help, flag)
	return cap
}

// toolHelp runs a bounded help command and returns combined output. Different
// tools print help to stdout or stderr and use -h or --help, so both streams
// and both forms are tried.
func toolHelp(ctx context.Context, path, tool string) string {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var out strings.Builder
	for _, args := range [][]string{{"-h"}, {"--help"}} {
		cmd := exec.CommandContext(cctx, path, args...)
		b, _ := cmd.CombinedOutput()
		out.Write(b)
		if out.Len() > 0 {
			break
		}
	}
	return out.String()
}

// AssertProxyCapabilities probes every proxy-routed tool and returns the results
// plus a combined error naming any INSTALLED tool whose proxy flag is no longer
// advertised (a rename/removal that would silently downgrade to header-only).
// A tool that is simply not installed is not an error.
func AssertProxyCapabilities(ctx context.Context) ([]ProxyCapability, error) {
	tools := []string{"curl", "nuclei", "ffuf"}
	var caps []ProxyCapability
	var broken []string
	for _, tool := range tools {
		c := CheckProxyCapability(ctx, tool)
		caps = append(caps, c)
		// Installed (no "not installed" err) but flag missing → loud failure.
		if c.ProxyFlag != "" && c.Err == "" && !c.Advertised {
			broken = append(broken, tool+" (expected "+c.ProxyFlag+")")
		}
	}
	if len(broken) > 0 {
		return caps, &proxyCapError{tools: broken}
	}
	return caps, nil
}

type proxyCapError struct{ tools []string }

func (e *proxyCapError) Error() string {
	return "proxy flag no longer advertised by: " + strings.Join(e.tools, ", ") +
		" — routing would silently fall back to header-only (JA3 mismatch); update proxyFlagForTool"
}

// proxyDowngradeFact returns an honest, visible fact string for a tool with no
// proxy flag — recorded so an operator sees header-only realism was used rather
// than a silent pretend (plan L2-2).
func proxyDowngradeFact(tool string) string {
	return "fingerprint: header-only (tool " + tool + " has no proxy flag; TLS not impersonated)"
}
