package cli

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"sync"
)

// Discovery is one row of the host-wide installed-CLI report. Presence,
// adapter support, configured state and verified readiness are independent
// facts: "installed + --version" is never treated as "logged in".
//
//	Configured  auth material exists (config/credential file) or the CLI's own
//	            status command said logged in
//	Verified    a cheap definitive signal says logged in (or an explicit
//	            probe=1 model turn proved it); Ready mirrors Verified
//	NeedsProbe  configured but no cheap definitive signal yet
type Discovery struct {
	Name                string `json:"name"`
	Path                string `json:"path"`
	ResolvedFrom        string `json:"resolved_from,omitempty"`
	KnownAdapter        bool   `json:"known_adapter"`
	Present             bool   `json:"present"`
	Supported           bool   `json:"supported"`
	Configured          bool   `json:"configured"`
	Verified            bool   `json:"verified"`
	NeedsProbe          bool   `json:"needs_probe"`
	Ready               bool   `json:"ready"`
	SignedOut           bool   `json:"signed_out"`
	Version             string `json:"version"`
	Remediation         string `json:"remediation,omitempty"`
	ProbeNote           string `json:"probe_note,omitempty"`
	QuotaStatus         string `json:"quota_status,omitempty"`
	Hint                string `json:"hint"`
	CredentialSourceRef string `json:"credential_source_ref,omitempty"`
	AccountHint         string `json:"account_hint,omitempty"`
	// BrokerReady says the host broker socket exists. It is never an identity:
	// the broker holds the account host-side, so Auth stays unknown for it.
	BrokerReady bool `json:"broker_ready"`
	// Auth is the provider identity view, separate from dispatch readiness.
	Auth AuthState `json:"auth"`
	// Models is the provider's model catalog when the CLI lists it cheaply.
	Models []string `json:"models,omitempty"`
}

// AuthState is the non-secret identity view of one provider instance. Label and
// Email are always masked before they leave the probe.
type AuthState struct {
	Status string `json:"status"`         // authenticated | unauthenticated | unknown
	Type   string `json:"type,omitempty"` // oauth | api_key | broker
	Label  string `json:"label,omitempty"`
	Email  string `json:"email,omitempty"`
}

// Usable is the dispatch gate: an unverified CLI is never routed to.
func (d Discovery) Usable() bool { return d.Configured && d.Verified }

// DiscoverOptions is the readiness ladder depth. Deep 0 is presence/version
// plus config-file presence only; Deep 1 adds the cheap status commands
// (3s bound, no model turn); Deep 2 (or Probe) additionally allows one model
// turn, and only for a CLI already configured.
type DiscoverOptions struct {
	Deep  int
	Probe bool
}

func (o DiscoverOptions) level() int {
	switch {
	case o.Probe || o.Deep >= 2:
		return 2
	case o.Deep >= 1:
		return 1
	}
	return 0
}

// extendedCandidates lists common agent CLIs that FORGE does not drive yet.
// They are reported so an operator can see what is installed, never routed to:
// every entry here stays KnownAdapter=false with an unadapted hint.
var extendedCandidates = []string{
	"claude", "gemini", "opencode", "pi", "agy", "copilot",
	"cursor-agent", "aider", "goose", "qwen", "arkcli",
}

// discoverySeam carries test-only injection points: exePaths replaces PATH
// resolution through the package's normal launch rules, codexHome makes the
// fake child's allowlisted environment carry a marker/log directory, homeDir
// overrides the config-presence root, and ghPath overrides copilot's gh lookup.
// A non-nil exePaths also seals the candidate universe.
type discoverySeam struct {
	exePaths  map[string]string
	codexHome string
	homeDir   string
	ghPath    string
	noCache   bool
	// profileID scopes the readiness cache to one provider instance;
	// leaving it zero keeps the host-wide report.
	profileID int64
	// credSourceID selects the profile's own credential source instead of the
	// first source registered for the adapter.
	credSourceID string
}

// manifestSource prefers the requested source id (when it belongs to the
// adapter) and falls back to the adapter's first registered source.
func manifestSource(name, sourceID string) (CredentialSource, bool) {
	m, err := LoadCredentialManifest("")
	if err != nil {
		return CredentialSource{}, false
	}
	if sourceID != "" {
		if src, ok := m.SourceByID(sourceID); ok && strings.EqualFold(src.Adapter, name) {
			return src, true
		}
	}
	return m.SourceForAdapter(name)
}

// Discover keeps the original bool API: deep=true now means the cheap status
// ladder (level 1) and never spends a model turn. Use DiscoverWithOptions for
// probe=1.
func Discover(ctx context.Context, deep bool) []Discovery {
	opts := DiscoverOptions{}
	if deep {
		opts.Deep = 1
	}
	return DiscoverWithOptions(ctx, opts)
}

func DiscoverWithOptions(ctx context.Context, opts DiscoverOptions) []Discovery {
	return discoverWith(ctx, opts, discoverySeam{})
}

func discoverWith(ctx context.Context, opts DiscoverOptions, seam discoverySeam) []Discovery {
	names := discoveryCandidates()
	out := make([]Discovery, len(names))
	// Probe adapters concurrently: a deep status probe can take up to
	// statusTimeout each, so a sequential loop would make the LLM page wait
	// len(names)*timeout. Each discoverOne is independent (own child process,
	// no shared mutable state), so fan out and fill by index to keep order.
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Add(1)
		go func(i int, name string) {
			defer wg.Done()
			out[i] = discoverOne(ctx, name, opts, seam)
		}(i, name)
	}
	wg.Wait()
	return out
}

// discoveryCandidates is the deterministic, duplicate-free candidate set: every
// extended adapter, codex, every discovered-but-unsupported CLI, plus the
// documented extended list of common agent CLIs.
func discoveryCandidates() []string {
	seen := make(map[string]bool, 16)
	names := make([]string, 0, 16)
	add := func(n string) {
		if n = strings.ToLower(strings.TrimSpace(n)); n != "" && !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	for _, n := range AdapterNames() {
		add(n)
	}
	add(AdapterCodex)
	for n := range unsupportedProbes {
		add(n)
	}
	for _, n := range extendedCandidates {
		add(n)
	}
	sort.Strings(names)
	return names
}

func discoverOne(ctx context.Context, name string, opts DiscoverOptions, seam discoverySeam) (d Discovery) {
	spec, isSpec := LookupAdapter(name)
	unsupportedHint, isUnsupported := unsupportedProbes[name]
	d = Discovery{
		Name:         name,
		KnownAdapter: isSpec || name == AdapterCodex || isUnsupported,
		Auth:         AuthState{Status: "unknown"},
	}
	home, withAppData := discoveryHome(seam)
	var credPath string
	configure := func() {
		if configPresent(name, home, withAppData) {
			d.Configured = true
		}
		if src, ok := manifestSource(name, seam.credSourceID); ok {
			if pathExists(src.Path) || !nativeHostMode() {
				d.CredentialSourceRef = src.ID
				credPath = src.Path
			} else if d.Configured {
				d.CredentialSourceRef = NativeCredentialSourceRef
			}
		}
		d.Remediation = remediationFor(name)
	}

	if sock := brokerSocketFor(name); sock != "" {
		configure()
		d.Present = true
		d.Configured = true
		if socketExists(sock) {
			hint := name + " (broker)"
			if name == "agy" {
				hint = "Google / Antigravity (broker)"
			}
			d.AccountHint = hint
			d.BrokerReady = true
			d.Auth = AuthState{Status: "unknown", Type: "broker"}
			d.Verified = true
			d.NeedsProbe = false
			d.Remediation = ""
			d.Hint = ""
			d.ProbeNote = "broker socket verified; quota unproven"
			d.QuotaStatus = "unproven"
			d.Ready = true
			return d
		}
		d.NeedsProbe = false
		d.Remediation = fmt.Sprintf("start the host broker: forge cli-broker --cli %s --exe <path> (socket %s)", name, sock)
		d.Hint = "broker configured but socket not found"
		return d
	}

	exePath, sealedOut := seam.exePaths[name]
	if seam.exePaths != nil && !sealedOut {
		configure()
		d.Remediation = ""
		d.Hint = fmt.Sprintf("%s not found in PATH; install it or set cli_exe_path", name)
		return d
	}
	exe, lead, from, err := resolveDiscoveryExe(name, exePath)
	if err != nil {
		configure()
		d.Remediation = ""
		if errors.Is(err, ErrAdapterIncompatible) {
			d.Present = true
			d.Hint = fmt.Sprintf("%s resolves to a shell shim with no resolvable target; install the native binary (or set cli_exe_path)", name)
			return d
		}
		d.Hint = fmt.Sprintf("%s not found in PATH; install it or set cli_exe_path", name)
		return d
	}
	d.Present = true
	d.Path = exe
	if from != "" && from != exe {
		d.ResolvedFrom = from
	}
	if !regularFile(exe) {
		configure()
		d.Remediation = ""
		d.Hint = fmt.Sprintf("%s resolves to a missing executable; the PATH entry is likely a shim whose runtime is unavailable -- install the native binary or set cli_exe_path", name)
		return d
	}

	cacheOn := seam.exePaths == nil && !seam.noCache
	configure()
	sourceID := seam.credSourceID
	if sourceID == "" {
		sourceID = d.CredentialSourceRef
	}
	key := discoveryCacheKey{
		name:      name,
		exe:       exe,
		from:      from,
		mtime:     fileMtime(exe),
		fromMtime: fileMtime(from),
		level:     opts.level(),
		home:      home,
		profileID: seam.profileID,
		sourceID:  sourceID,
		credStamp: fileStamp(credPath),
	}
	if cacheOn {
		if row, ok := discoveryCacheGet(key); ok {
			return row
		}
		defer func() { discoveryCachePut(key, d) }()
	}

	out, runErr := discoveryVersion(ctx, exe, lead, seam.codexHome)
	if runErr != nil {
		configure()
		d.Hint = "version check failed (server log has details)"
		return d
	}
	classifyDiscoveryVersion(&d, name, out, spec, isSpec, isUnsupported, unsupportedHint)
	configure()

	if opts.level() == 0 {
		d.NeedsProbe = d.Configured
		if d.Supported && d.Hint == "" {
			d.Hint = "run discover with deep=1 for a cheap login check (no model turn)"
		}
		return d
	}

	st := checkStatus(ctx, name, exe, lead, seam)
	d.ProbeNote = st.note
	d.QuotaStatus = st.quotaStatus
	if st.accountHint != "" {
		d.AccountHint = st.accountHint
	}
	switch {
	case st.definitive && st.loggedIn:
		d.Verified = true
		d.Configured = true
		d.NeedsProbe = false
		d.Remediation = ""
		d.Hint = ""
	case st.definitive:
		d.SignedOut = true
		d.NeedsProbe = false
		d.Remediation = remediationFor(name)
	default:
		d.NeedsProbe = d.Configured
		d.Remediation = remediationFor(name)
	}
	d.Auth = authStateFromOutcome(st)
	if isSpec && len(spec.ModelsArgs) > 0 {
		d.Models = listModels(ctx, exe, append(append([]string{}, lead...), spec.ModelsArgs...), seam.codexHome)
	}

	if !d.Verified && d.Configured && d.KnownAdapter && opts.level() >= 2 && name != AdapterCodex {
		probe := Probe(ctx, Options{Adapter: name, ExePath: exePath, CodexHome: seam.codexHome})
		if probe.Ready {
			d.Verified = true
			d.NeedsProbe = false
			d.Remediation = ""
			d.Hint = ""
			d.ProbeNote = "verified by explicit model-turn probe (1 turn spent)"
			// A successful explicit probe is stronger evidence than a status
			// command; expose it to the level-1 dispatch guard for the same TTL.
			if cacheOn {
				guardKey := key
				guardKey.level = 1
				discoveryCachePut(guardKey, d)
			}
		} else {
			d.ProbeNote = "explicit model-turn probe spent 1 turn; still not verified"
		}
	}
	d.Ready = d.Verified
	return d
}

// resolveDiscoveryExe reuses the package's launch rules and additionally
// reports the original shim path for the report.
func resolveDiscoveryExe(name, exePath string) (exe string, lead []string, from string, err error) {
	if name == AdapterCodex {
		from = strings.TrimSpace(exePath)
		if from == "" {
			from, _ = exec.LookPath("codex")
			if from == "" {
				// PATH lookup failed -- try user-local install paths.
				from = lookupUserLocalBin("codex")
			}
		}
		exe, lead, err = Options{ExePath: exePath}.resolveLaunch()
		return exe, lead, from, err
	}
	bin := name
	if spec, ok := LookupAdapter(name); ok {
		bin = spec.Bin
	}
	from = strings.TrimSpace(exePath)
	if from == "" {
		from, _ = exec.LookPath(bin)
		if from == "" {
			// PATH lookup failed -- try user-local install paths.
			from = lookupUserLocalBin(bin)
		}
	}
	exe, lead, err = resolveAdapterLaunch(exePath, bin)
	return exe, lead, from, err
}
