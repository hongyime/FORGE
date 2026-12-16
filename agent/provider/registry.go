package provider

import (
	"fmt"
	"sort"
	"strings"

	"forge/agent/cli"
	"forge/agent/oauth"
	"forge/internal/norma/llm"
)

var registry = map[string]Descriptor{}

func register(d Descriptor) {
	name := normalize(d.Name)
	if _, exists := registry[name]; exists {
		panic(fmt.Sprintf("duplicate provider descriptor %q", name))
	}
	d.Name = name
	registry[name] = d
}

func normalize(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

func cliSpec(name string) *cli.AdapterSpec {
	s, ok := cli.LookupAdapter(name)
	if !ok {
		panic(fmt.Sprintf("provider %q has no CLI adapter spec", name))
	}
	return &s
}

func init() {
	register(Descriptor{
		Name: "claude", CLI: cliSpec("claude"), Broker: true, Manifest: true,
		Format: "anthropic", ValidateBundle: oauth.ValidateClaudeBundle,
		NewOAuth: func(c OAuthConfig) (llm.Provider, error) {
			return oauth.NewClaude(oauth.ClaudeConfig{
				Model: c.Model, ThinkingType: c.ThinkingType, ReasoningEffort: c.ReasoningEffort,
				APIBase: c.BaseURL, TokenURL: c.TokenURL, HTTPClient: c.HTTPClient, Store: c.Store,
			})
		},
	})
	register(Descriptor{
		Name: "codex", Broker: true, Manifest: true,
		Format: "openai-responses", ValidateBundle: oauth.ValidateCodexAuthJSON,
		NewOAuth: func(c OAuthConfig) (llm.Provider, error) {
			return oauth.NewCodex(oauth.CodexConfig{
				Model: c.Model, ReasoningEffort: c.ReasoningEffort,
				APIBase: c.BaseURL, TokenURL: c.TokenURL, HTTPClient: c.HTTPClient, Store: c.Store,
			})
		},
	})
	register(Descriptor{
		Name: "gemini", CLI: cliSpec("gemini"), Manifest: true,
		Format: "openai-responses", ValidateBundle: oauth.ValidateGeminiBundle,
		NewOAuth: func(c OAuthConfig) (llm.Provider, error) {
			return oauth.NewGemini(oauth.GeminiConfig{
				Model: c.Model, APIBase: c.BaseURL, TokenURL: c.TokenURL,
				HTTPClient: c.HTTPClient, Store: c.Store,
			})
		},
	})
	register(Descriptor{
		Name: "copilot", CLI: cliSpec("copilot"), Broker: true, Manifest: true,
		Format: "openai-responses", ValidateBundle: oauth.ValidateCopilotBundle,
		NewOAuth: func(c OAuthConfig) (llm.Provider, error) {
			return oauth.NewCopilot(oauth.CopilotConfig{
				Model: c.Model, APIBase: c.BaseURL, HTTPClient: c.HTTPClient, Store: c.Store,
			})
		},
	})
	register(Descriptor{Name: "agy", CLI: cliSpec("agy"), Broker: true, Manifest: true})
	register(Descriptor{Name: "kiro-cli", CLI: cliSpec("kiro-cli"), Broker: true, Manifest: true})
	register(Descriptor{Name: "opencode", CLI: cliSpec("opencode"), Broker: true, Manifest: true})
	register(Descriptor{Name: "pi", CLI: cliSpec("pi"), Manifest: true})
}

// Lookup returns the descriptor for name, case-insensitively.
func Lookup(name string) (Descriptor, bool) {
	d, ok := registry[normalize(name)]
	return d, ok
}

// Names lists every registered provider in stable order.
func Names() []string {
	names := make([]string, 0, len(registry))
	for name := range registry {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Status is the non-secret capability view of one provider.
type Status struct {
	Name        string `json:"name"`
	TextCLI     bool   `json:"text_cli"`
	Broker      bool   `json:"broker"`
	Manifest    bool   `json:"manifest"`
	DirectOAuth bool   `json:"direct_oauth"`
}

// Snapshot returns every provider's capability view in stable order. It never
// contains endpoints, keys, token material or paths.
func Snapshot() []Status {
	out := make([]Status, 0, len(registry))
	for _, name := range Names() {
		d := registry[name]
		out = append(out, Status{
			Name: d.Name, TextCLI: d.CLI != nil, Broker: d.Broker,
			Manifest: d.Manifest, DirectOAuth: d.NewOAuth != nil,
		})
	}
	return out
}
