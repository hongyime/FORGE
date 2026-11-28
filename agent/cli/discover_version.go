package cli

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// discoveryVersionRe accepts a first-line version-ish token (`v1.2` / `1.2.3`)
// for CLIs that have no adapter spec to parse against.
var discoveryVersionRe = regexp.MustCompile(`v?(\d+\.\d+(?:\.\d+)?)`)

// discoveryTimeout bounds each version child run (node-bundle CLIs such as
// gemini can be slow to cold-start under load); status children use the
// tighter statusTimeout.
const discoveryTimeout = 12 * time.Second

// discoveryVersion runs one bounded `--version` child. Output is consumed
// locally for parsing only and never echoed or persisted.
func discoveryVersion(ctx context.Context, exe string, lead []string, codexHome string) (string, error) {
	var b strings.Builder
	vctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()
	rr := runProcess(vctx, execCmd{
		exe:       exe,
		argv:      append(append([]string{}, lead...), "--version"),
		env:       buildChildEnv(Options{CodexHome: codexHome}),
		maxPrompt: 1 << 20,
		maxStdout: 1 << 16,
		maxStderr: 1 << 16,
		onLine: func(line string) error {
			b.WriteString(line)
			b.WriteByte('\n')
			return nil
		},
	})
	if rr.startErr != nil {
		return "", rr.startErr
	}
	return b.String() + "\n" + rr.stderrTail, nil
}

// classifyDiscoveryVersion records Version/Supported/Hint per candidate class:
// codex and the extended adapters use their existing parsers; unsupported CLIs
// keep their operator hint; anything else is presence-only and unadapted.
func classifyDiscoveryVersion(d *Discovery, name, out string, spec AdapterSpec, isSpec, isUnsupported bool, unsupportedHint string) {
	switch {
	case name == AdapterCodex:
		if m := versionRe.FindStringSubmatch(out); m != nil {
			d.Version = "codex-cli " + m[1]
			d.Supported = true
			return
		}
		d.Hint = "codex version output not parseable; adapter stays unavailable until codex-cli reports its version"
	case isSpec:
		if v := versionFromOutput(out, spec); v != "" {
			d.Version = spec.Name + " " + v
			d.Supported = true
			return
		}
		d.Hint = fmt.Sprintf("%s version output not parseable; adapter stays unavailable until it reports its version", name)
	case isUnsupported:
		if v := firstDiscoveryVersion(out); v != "" {
			d.Version = name + " " + v
		}
		d.Hint = unsupportedHint
	default:
		v := firstDiscoveryVersion(out)
		if v == "" {
			d.Hint = fmt.Sprintf("%s is present but its version output was not parseable; it is not adapted by FORGE", name)
			return
		}
		d.Version = name + " " + v
		d.Hint = fmt.Sprintf("%s is installed but not adapted by FORGE; discovery only -- no model turns are routed to it", name)
	}
}

func firstDiscoveryVersion(out string) string {
	if m := discoveryVersionRe.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}
