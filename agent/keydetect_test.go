package agent

import "testing"

func TestDetectKeyVendor(t *testing.T) {
	cases := []struct {
		key    string
		vendor string
		base   string
		model  string
	}{
		{"sk-ant-api03-abcdefghijklmnop", "anthropic", "", ""},
		{"sk-proj-abcdefghijklmnop", "openai", "", ""},
		{"sk-or-v1-abcdef", "openrouter", "https://openrouter.ai/api/v1", ""},
		{"gsk_abcdef", "groq", "https://api.groq.com/openai/v1", ""},
		{"xai-abcdef", "xai", "https://api.x.ai/v1", ""},
		{"AIzaSyAbcdef", "google", "", ""},
		{"sk-e656fb6871b14e958ffee7340efead6f", "deepseek", "https://api.deepseek.com", "deepseek-chat"},
		{"sk-abcdefghijklmnopqrstuvwxyz0123456789ABCD", "openai", "", ""},
		{"", "", "", ""},
	}
	for _, c := range cases {
		got := DetectKeyVendor(c.key)
		if got.Vendor != c.vendor || got.BaseURL != c.base || got.Model != c.model {
			t.Errorf("%q -> %+v, want vendor=%q base=%q model=%q", c.key, got, c.vendor, c.base, c.model)
		}
	}
}
