package agent

import (
	"strings"
	"testing"

	"forge/internal/norma/llm"
)

func TestFromEnvDetectsDeepSeekKey(t *testing.T) {
	t.Setenv("FORGE_LLM_PROVIDER", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("FORGE_LLM_BASE_URL", "")
	t.Setenv("FORGE_LLM_MODEL", "")
	t.Setenv("OPENAI_API_KEY", "sk-"+strings.Repeat("a", 32))

	c, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv did not accept the DeepSeek key")
	}
	if c.BaseURL != "https://api.deepseek.com" {
		t.Fatalf("base = %q, want deepseek", c.BaseURL)
	}
	if c.Model != "deepseek-chat" {
		t.Fatalf("model = %q, want deepseek-chat", c.Model)
	}
	if c.Format != llm.FormatOpenAI {
		t.Fatalf("format = %v, want OpenAI-compatible", c.Format)
	}
}

func TestFromEnvKeepsExplicitBaseAndModel(t *testing.T) {
	t.Setenv("FORGE_LLM_PROVIDER", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("FORGE_LLM_BASE_URL", "https://example.invalid/v1")
	t.Setenv("FORGE_LLM_MODEL", "my-model")
	t.Setenv("OPENAI_API_KEY", "sk-"+strings.Repeat("b", 32))

	c, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv did not accept the key")
	}
	if c.BaseURL != "https://example.invalid/v1" || c.Model != "my-model" {
		t.Fatalf("explicit base/model overwritten: %+v", c)
	}
}
