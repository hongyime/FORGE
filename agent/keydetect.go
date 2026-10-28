package agent

import (
	"regexp"
	"strings"
)

// KeyVendor describes what an API key looks like and where it should be sent.
type KeyVendor struct {
	Vendor  string
	BaseURL string
	Model   string
}

var hex32Key = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

// DetectKeyVendor infers the provider from a raw API key. It never calls the
// network and never logs the key.
func DetectKeyVendor(key string) KeyVendor {
	k := strings.TrimSpace(key)
	switch {
	case strings.HasPrefix(k, "sk-ant-"):
		return KeyVendor{Vendor: "anthropic"}
	case strings.HasPrefix(k, "sk-proj-"):
		return KeyVendor{Vendor: "openai"}
	case strings.HasPrefix(k, "sk-or-"):
		return KeyVendor{Vendor: "openrouter", BaseURL: "https://openrouter.ai/api/v1"}
	case strings.HasPrefix(k, "gsk_"):
		return KeyVendor{Vendor: "groq", BaseURL: "https://api.groq.com/openai/v1"}
	case strings.HasPrefix(k, "xai-"):
		return KeyVendor{Vendor: "xai", BaseURL: "https://api.x.ai/v1"}
	case strings.HasPrefix(k, "AIza"):
		return KeyVendor{Vendor: "google"}
	case strings.HasPrefix(k, "sk-") && len(k) == 3+32 && hex32Key.MatchString(k[3:]):
		return KeyVendor{Vendor: "deepseek", BaseURL: "https://api.deepseek.com", Model: "deepseek-chat"}
	case strings.HasPrefix(k, "sk-"):
		return KeyVendor{Vendor: "openai"}
	}
	return KeyVendor{}
}
