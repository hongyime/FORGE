package cli

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// PromptMode says how an adapter's CLI receives the user prompt.
type PromptMode int

const (
	PromptStdin PromptMode = iota
	PromptPositional
	PromptFlag
)

// AdapterSpec is the verified argv contract of one extended CLI adapter
// (work package C extension). Flags mirror what each installed CLI documents; an adapter
// whose interface drifts fails as ErrAdapterIncompatible instead of being
// guessed at.
type AdapterSpec struct {
	Name       string
	Bin        string
	VersionRe  *regexp.Regexp
	TurnArgs   []string
	ModelFlag  string
	Prompt     PromptMode
	PromptFlag string
	// Strip drops adapter-specific banner lines (e.g. opencode's status header)
	// so they never contaminate model output.
	Strip *regexp.Regexp
	// ModelsArgs lists the model catalog when the CLI supports it cheaply.
	ModelsArgs []string
}

// adapterSpecs holds the six extended adapters. codex is intentionally absent:
// it keeps its own session-anchored adapter (provider.go) and never enters the
// stateless text path.
var adapterSpecs = map[string]AdapterSpec{
	"claude":   {Name: "claude", Bin: "claude", VersionRe: regexp.MustCompile(`(?i)claude\D{0,16}(\d+\.\d+\.\d+)`), TurnArgs: []string{"--print"}, ModelFlag: "--model", Prompt: PromptStdin},
	"gemini":   {Name: "gemini", Bin: "gemini", VersionRe: regexp.MustCompile(`(?i)gemini\D{0,16}(\d+\.\d+\.\d+)`), ModelFlag: "-m", Prompt: PromptFlag, PromptFlag: "-p"},
	"opencode": {Name: "opencode", Bin: "opencode", VersionRe: regexp.MustCompile(`(?i)opencode\D{0,16}(\d+\.\d+\.\d+)`), TurnArgs: []string{"run"}, ModelFlag: "-m", Prompt: PromptPositional, Strip: regexp.MustCompile(`^>\s.*.`), ModelsArgs: []string{"models"}},
	"pi":       {Name: "pi", Bin: "pi", VersionRe: regexp.MustCompile(`(?i)\bpi\D{0,16}(\d+\.\d+\.\d+)`), TurnArgs: []string{"--print", "--mode", "text", "-t", ""}, ModelFlag: "--model", Prompt: PromptStdin, ModelsArgs: []string{"--list-models"}},
	"agy":      {Name: "agy", Bin: "agy", VersionRe: regexp.MustCompile(`(?i)\bagy\D{0,16}(\d+\.\d+\.\d+)`), TurnArgs: []string{"--output-format", "text"}, ModelFlag: "--model", Prompt: PromptFlag, PromptFlag: "-p"},
	"copilot":  {Name: "copilot", Bin: "copilot", VersionRe: regexp.MustCompile(`(?i)copilot\D{0,16}(\d+\.\d+\.\d+)`), TurnArgs: []string{}, ModelFlag: "--model", Prompt: PromptFlag, PromptFlag: "-p"},
	"kiro-cli": {Name: "kiro-cli", Bin: "kiro-cli", VersionRe: regexp.MustCompile(`(?i)kiro-cli\D{0,16}(\d+\.\d+\.\d+)`), TurnArgs: []string{"chat", "--no-interactive", "--trust-tools="}, ModelFlag: "--model", Prompt: PromptPositional},
}

// AdapterNames lists the extended adapters in stable order (db allow-set and
// probe registry both derive from this list).
func AdapterNames() []string {
	names := make([]string, 0, len(adapterSpecs))
	for n := range adapterSpecs {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func LookupAdapter(name string) (AdapterSpec, bool) {
	s, ok := adapterSpecs[strings.ToLower(strings.TrimSpace(name))]
	return s, ok
}

// unsupportedProbes are CLIs discovered on a host that are deliberately not
// driven as adapters. They stay visible in the probe surface as present but
// unsupported, with an FORGE-authored next step.
var unsupportedProbes = map[string]string{
	"gh":     "gh is not a general LLM runner; use a CLI adapter or an HTTP profile",
	"ollama": "ollama is a local model server, not a CLI adapter; point an OpenAI-compatible HTTP profile at http://127.0.0.1:11434/v1",
	"arkcli": "arkcli is an Ark API/tooling CLI, not a coding-agent runner; it is installed but not adapted by FORGE -- configure the same account as an OpenAI-compatible HTTP profile instead",
}

var genericVersionRe = regexp.MustCompile(`(\d+\.\d+(?:\.\d+)?)`)

// versionFromOutput prefers the adapter-specific pattern and falls back to the
// first version-looking token so real-world version banners stay usable.
func versionFromOutput(out string, spec AdapterSpec) string {
	if spec.VersionRe != nil {
		if m := spec.VersionRe.FindStringSubmatch(out); m != nil {
			return m[1]
		}
	}
	if m := genericVersionRe.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}

// npm and PowerShell shims embed the real entry point. Both shapes are parsed
// (never executed as a shell) so shim-installed CLIs stay routable:
//
//	%dp0%\node_modules\pkg\bin\x.js   (cmd/bat, cmd.exe shim)
//	$basedir/node_modules/pkg/x.js    (ps1, pwsh shim)
var (
	cmdShimTargetRe = regexp.MustCompile(`(?i)%(?:~)?dp0%\\([^"%\r\n]+)`)
	ps1ShimTargetRe = regexp.MustCompile(`(?i)\$basedir[/\\]([^"\r\n]+)`)
)

// resolveAdapterLaunch resolves a profile's exe override or PATH lookup into
// (executable, leading argv). Windows npm shims are never executed: the shim's
// embedded target is resolved instead -- a .js entry runs as node.exe + script,
// a native .exe is spawned directly (C contract: argv-only, no shell).
func resolveAdapterLaunch(exePath, bin string) (string, []string, error) {
	if p := strings.TrimSpace(exePath); p != "" {
		st, err := os.Stat(p)
		if err != nil {
			return "", nil, fmt.Errorf("%w: cli_exe_path %q: %v", ErrProcessFailed, p, err)
		}
		if st.IsDir() {
			return "", nil, fmt.Errorf("%w: cli_exe_path %q is a directory", ErrProcessFailed, p)
		}
		if runtime.GOOS != "windows" && st.Mode()&0o111 == 0 {
			return "", nil, fmt.Errorf("%w: cli_exe_path %q is not executable", ErrProcessFailed, p)
		}
		return launchTarget(p)
	}
	found, err := exec.LookPath(bin)
	if err != nil {
		// PATH lookup failed -- try user-local install paths before giving up.
		if p := lookupUserLocalBin(bin); p != "" {
			return launchTarget(p)
		}
		return "", nil, fmt.Errorf("%w: %s not found in PATH (install the CLI or set cli_exe_path)", ErrProcessFailed, bin)
	}
	return launchTarget(found)
}

// lookupUserLocalBin searches common user-local installation paths for bin.
// This handles CLIs installed via cargo, go install, pip --user, npm -g, etc.
// that place binaries in ~/.local/bin, ~/go/bin, ~/.cargo/bin, etc. but those
// paths may not be in PATH when FORGE starts.
func lookupUserLocalBin(bin string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = os.Getenv("HOME")
	}
	if home == "" {
		home = "/home/bryan"
	}
	// Common user-local bin directories in priority order.
	candidates := []string{
		filepath.Join(home, ".local", "bin"),      // pip --user, manual installs
		filepath.Join(home, ".opencode", "bin"),   // opencode
		filepath.Join(home, "go", "bin"),          // go install
		filepath.Join(home, ".cargo", "bin"),      // cargo install
		filepath.Join(home, ".npm-global", "bin"), // npm -g (custom prefix)
		filepath.Join(home, ".fnm", "bin"),        // fnm node version manager
		filepath.Join(home, ".local", "share", "fnm", "node-versions", "v26.11.1", "installation", "bin"),
	}
	// Add platform-specific paths.
	switch runtime.GOOS {
	case "darwin":
		candidates = append(candidates,
			filepath.Join(home, "Library", "Application Support", "Coursier", "bin"), // cs install
		)
	case "windows":
		// On Windows, also check AppData paths.
		if appData := os.Getenv("LOCALAPPDATA"); appData != "" {
			candidates = append(candidates,
				filepath.Join(appData, "Programs"),                 // scoop, manual
				filepath.Join(appData, "Microsoft", "WindowsApps"), // winget
			)
		}
	}
	for _, dir := range candidates {
		p := filepath.Join(dir, bin)
		if runtime.GOOS == "windows" {
			// Try .exe suffix on Windows.
			for _, suffix := range []string{"", ".exe", ".cmd", ".bat"} {
				cand := p + suffix
				if executableFile(cand) {
					return cand
				}
			}
		} else if executableFile(p) {
			return p
		}
	}
	return ""
}

func launchTarget(p string) (string, []string, error) {
	switch ext := strings.ToLower(filepath.Ext(p)); ext {
	case ".js", ".mjs", ".cjs":
		return nodeLaunch(p)
	case ".cmd", ".bat", ".btm", ".ps1":
		if sib := strings.TrimSuffix(p, filepath.Ext(p)) + ".exe"; executableFile(sib) {
			return sib, nil, nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return "", nil, fmt.Errorf("%w: reading shim %q: %v", ErrProcessFailed, p, err)
		}
		target := shimTarget(p, raw, ext)
		if target != "" {
			return launchTarget(target)
		}
		if ext == ".ps1" {
			if shell, ok := powerShellPath(); ok {
				return shell, []string{"-NoProfile", "-NonInteractive", "-File", p}, nil
			}
		}
		return "", nil, fmt.Errorf("%w: %s is a shell shim with no resolvable target; install the native binary or set cli_exe_path", ErrAdapterIncompatible, p)
	}
	return p, nil, nil
}

func nodeLaunch(p string) (string, []string, error) {
	node, err := exec.LookPath("node")
	if err != nil {
		if n := lookupUserLocalBin("node"); n != "" {
			node = n
		} else {
			return "", nil, fmt.Errorf("%w: %s is a node script but node is not in PATH", ErrProcessFailed, p)
		}
	}
	return node, []string{p}, nil
}

func powerShellPath() (string, bool) {
	for _, name := range []string{"pwsh", "powershell"} {
		if p, err := exec.LookPath(name); err == nil {
			return p, true
		}
	}
	return "", false
}

// shimTarget picks the best existing target embedded in a shim. A node entry
// (.js/.mjs/.cjs) wins over a bundled executable so a `%dp0%\node.exe` line
// never shadows the real CLI script.
func shimTarget(shim string, raw []byte, ext string) string {
	re := cmdShimTargetRe
	if ext == ".ps1" {
		re = ps1ShimTargetRe
	}
	var nodeTarget, nativeTarget string
	for _, m := range re.FindAllSubmatch(raw, -1) {
		rel := strings.TrimSpace(string(m[1]))
		if rel == "" || strings.ContainsAny(rel, "$%") {
			continue
		}
		cand := filepath.Clean(filepath.Join(filepath.Dir(shim), filepath.FromSlash(rel)))
		if !regularFile(cand) {
			continue
		}
		switch strings.ToLower(filepath.Ext(cand)) {
		case ".js", ".mjs", ".cjs":
			if nodeTarget == "" {
				nodeTarget = cand
			}
		case ".exe", ".cmd", ".bat", ".btm", ".ps1":
			if nativeTarget == "" {
				nativeTarget = cand
			}
		}
	}
	if nodeTarget != "" {
		return nodeTarget
	}
	return nativeTarget
}

func regularFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// executableFile reports whether p is a launchable binary. On Unix it requires
// a regular file with any execute bit set, so lookupUserLocalBin does not return
// a non-executable match that exec.LookPath would have rejected. Windows has no
// execute bit (runnability is governed by extension), so it falls back to
// regularFile there.
func executableFile(p string) bool {
	st, err := os.Stat(p)
	if err != nil || st.IsDir() {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	return st.Mode()&0o111 != 0
}

// turnArgv assembles the child argv for one text turn. A missing model flag
// value falls back to the CLI's own configured default model. "default" is the
// placeholder used for auto-enrolled CLIs and must be omitted so the CLI falls
// back to its account/system default instead of passing the literal name.
func turnArgv(spec AdapterSpec, lead []string, model, prompt string) []string {
	argv := append([]string{}, lead...)
	argv = append(argv, spec.TurnArgs...)
	if spec.ModelFlag != "" && strings.TrimSpace(model) != "" && !strings.EqualFold(strings.TrimSpace(model), "default") {
		argv = append(argv, spec.ModelFlag, model)
	}
	switch spec.Prompt {
	case PromptPositional:
		argv = append(argv, prompt)
	case PromptFlag:
		argv = append(argv, spec.PromptFlag, prompt)
	}
	return argv
}
