// Package creds implements gated, local-only credential discovery. It reads
// the operator's own CLI configs, env/token dotfiles and (with explicit
// consent) browser password stores, and reports masked hints only: the raw
// value never appears in a Finding, a Report, an error string, a log line or
// JSON output. Every source is opened read-only; browser databases are copied
// to a temp dir first, and anything encrypted is decrypted in memory only.
package creds

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Options selects which discovery stages may run. Every stage is off by
// default; a caller must opt in explicitly. BrowserConsent is independent of
// EnableBrowserStores: both must be true before any browser file is opened.
type Options struct {
	EnableCLIFiles      bool
	EnableEnvFiles      bool
	EnableBrowserStores bool
	BrowserConsent      bool
	HomeDir             string
	BrowserDataDirs     []string
}

// Finding is one masked credential hit. Hint is the only rendering of the
// secret that leaves this package; ValueHash is sha256(value) truncated to 16
// hex characters and exists solely so duplicates can be detected without
// retaining the value.
type Finding struct {
	Source    string `json:"source"`
	Kind      string `json:"kind"`
	Provider  string `json:"provider"`
	Hint      string `json:"hint"`
	ValueHash string `json:"value_hash"`
}

// Report is the full discovery result. Scanned counts structurally recognised
// credential candidates (including placeholders and duplicates), Found counts
// unique masked findings, Deduped counts repeats suppressed by ValueHash, and
// Errors carries source-level notes that never contain a secret or an absolute
// home path.
type Report struct {
	Scanned  int       `json:"scanned"`
	Found    int       `json:"found"`
	Deduped  int       `json:"deduped"`
	Findings []Finding `json:"findings"`
	Errors   []string  `json:"errors"`
}

const (
	kindCLIConfig = "cli-config"
	kindEnvFile   = "env-file"
)

type candidate struct {
	source   string
	kind     string
	provider string
	value    string
}

type collector struct {
	home    string
	cands   []candidate
	errs    []string
	scanned int
}

func (c *collector) addValue(source, kind, provider, value string) {
	if value == "" {
		return
	}
	c.scanned++
	c.cands = append(c.cands, candidate{source: source, kind: kind, provider: provider, value: value})
}

// Discover runs the requested stages against the operator's home directory and
// returns a masked report. It never writes to a source, never logs a value, and
// never returns an error that embeds a secret or a home path.
func Discover(ctx context.Context, opts Options) (Report, error) {
	return discover(ctx, opts, nil)
}

// DiscoverWithVault behaves exactly like Discover but, when vault is non-nil,
// hands each accepted unique value to the vault under its FULL sha256 digest.
// The returned Report still carries only the truncated ValueHash handle; the raw
// value exists solely inside the bounded, memory-only vault until Take consumes
// it. A nil vault makes this identical to Discover.
func DiscoverWithVault(ctx context.Context, opts Options, vault *Vault) (Report, error) {
	if vault == nil {
		return Discover(ctx, opts)
	}
	return discover(ctx, opts, vault.Put)
}

// discover is the shared engine. keep is the optional sink for accepted unique
// values; it is never called for placeholders, whitespace-bearing values, or
// duplicates, so the vault sees exactly the set the report counts as Found.
func discover(ctx context.Context, opts Options, keep func(hash, value string)) (Report, error) {
	home, err := resolveHome(opts.HomeDir)
	if err != nil {
		return Report{}, err
	}
	c := &collector{home: home}
	if opts.EnableCLIFiles {
		c.collectCLI(ctx)
	}
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	if opts.EnableEnvFiles {
		c.collectEnv(ctx)
	}
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	if opts.EnableBrowserStores {
		c.collectBrowser(ctx, opts)
	}
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	return c.reportKeeping(keep), nil
}

func (c *collector) report() Report { return c.reportKeeping(nil) }

func (c *collector) reportKeeping(keep func(hash, value string)) Report {
	rep := Report{
		Scanned:  c.scanned,
		Findings: make([]Finding, 0, len(c.cands)),
		Errors:   append([]string{}, c.errs...),
	}
	seen := make(map[string]bool, len(c.cands))
	for _, cand := range c.cands {
		if isPlaceholder(cand.value) {
			continue
		}
		if cand.kind != kindBrowserLogin && strings.ContainsAny(cand.value, " \t\r\n") {
			continue
		}
		sum := valueHash(cand.value)
		if seen[sum] {
			rep.Deduped++
			continue
		}
		seen[sum] = true
		rep.Found++
		if keep != nil {
			keep(sum, cand.value)
		}
		rep.Findings = append(rep.Findings, Finding{
			Source:    cand.source,
			Kind:      cand.kind,
			Provider:  cand.provider,
			Hint:      maskValue(cand.value),
			ValueHash: sum[:hashChars],
		})
	}
	return rep
}

func resolveHome(explicit string) (string, error) {
	home := strings.TrimSpace(explicit)
	if home == "" {
		detected, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(detected) == "" {
			return "", errors.New("creds: home directory unavailable")
		}
		home = detected
	}
	home = filepath.Clean(home)
	info, err := os.Stat(home)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("creds: home directory unavailable")
	}
	return home, nil
}
