package cli

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

func TestParseModelList(t *testing.T) {
	out := strings.Join([]string{
		"Fetching available models...",
		"\x1b[32mopencode/big-pickle\x1b[0m",
		"opencode/big-pickle",
		"opencode/deepseek-v4.1-flash-free",
		"anthropic/claude-sonnet-4-5\tClaude Sonnet",
		"not a model line",
		"sk-ant-oat01-secret-looking-token",
		"provider/" + strings.Repeat("x", 200),
		"github:owner/repo@v1",
	}, "\n")
	want := []string{"opencode/big-pickle", "opencode/deepseek-v4.1-flash-free", "anthropic/claude-sonnet-4-5", "github:owner/repo@v1"}
	if got := parseModelList(out); !reflect.DeepEqual(got, want) {
		t.Fatalf("parseModelList = %v, want %v", got, want)
	}
	if got := parseModelList(""); got != nil {
		t.Fatalf("empty output = %v", got)
	}
}

func TestDiscoverDeepExposesModels(t *testing.T) {
	seam, _ := discoverSeamFor(t, "opencode")
	r := discoveryRow(t, discoverWith(context.Background(), DiscoverOptions{Deep: 1}, seam), "opencode")
	if !reflect.DeepEqual(r.Models, []string{"opencode/big-pickle"}) {
		t.Fatalf("opencode models = %v", r.Models)
	}
	shallow := discoveryRow(t, discoverWith(context.Background(), DiscoverOptions{}, seam), "opencode")
	if len(shallow.Models) != 0 {
		t.Fatalf("shallow discovery must not run the catalog command: %v", shallow.Models)
	}
}
