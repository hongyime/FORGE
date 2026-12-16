// Package provider is the single registry of LLM provider capabilities: how
// each provider is reached (direct OAuth, host CLI broker, mounted credential
// source) and which CLI argv contract it uses.
package provider

import (
	"net/http"

	"forge/agent/cli"
	"forge/agent/oauth"
	"forge/internal/norma/llm"
)

// OAuthConfig carries the non-secret routing data for a direct OAuth adapter.
// Token material stays in Store.
type OAuthConfig struct {
	Model           string
	ThinkingType    string
	ReasoningEffort string
	BaseURL         string
	TokenURL        string
	Store           oauth.BundleStore
	HTTPClient      *http.Client
}

// Descriptor declares one provider. Capabilities are not exclusive: claude is
// both a host CLI broker and a direct OAuth adapter.
type Descriptor struct {
	Name string
	// CLI is the verified text-turn argv contract; nil when the provider has no
	// stateless text adapter (codex keeps its bespoke session adapter).
	CLI *cli.AdapterSpec
	// Broker means a host-side CLI broker socket can serve it.
	Broker bool
	// Manifest means a read-only credential-source mount is supported.
	Manifest bool
	// Format is the llm wire format used for direct OAuth profiles.
	Format string
	// ValidateBundle checks a completed OAuth bundle without returning tokens.
	ValidateBundle func([]byte) error
	// NewOAuth builds the direct OAuth provider; nil when unsupported.
	NewOAuth func(OAuthConfig) (llm.Provider, error)
}
