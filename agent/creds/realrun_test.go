package creds

import (
	"context"
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"
)

func TestCredsRealRunDiscovery(t *testing.T) {
	if os.Getenv("FORGE_CREDS_REAL_RUN") != "1" {
		t.Skip("owner-authorized real run; set FORGE_CREDS_REAL_RUN=1")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("home: %v", err)
	}
	opts := Options{
		EnableCLIFiles:      true,
		EnableEnvFiles:      true,
		EnableBrowserStores: true,
		BrowserConsent:      true,
		HomeDir:             home,
	}
	rep, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}

	audit := &collector{home: home}
	audit.collectCLI(context.Background())
	audit.collectEnv(context.Background())
	audit.collectBrowser(context.Background(), opts)

	blob, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	joined := strings.Join(rep.Errors, "\n")
	for _, cand := range audit.cands {
		if len(cand.value) < 4 {
			continue
		}
		if strings.Contains(string(blob), cand.value) {
			t.Fatalf("plaintext value leaked into report JSON (len=%d)", len(cand.value))
		}
		if strings.Contains(joined, cand.value) {
			t.Fatalf("plaintext value leaked into report errors (len=%d)", len(cand.value))
		}
	}
	if strings.Contains(joined, home) {
		t.Fatal("error note leaked the absolute home path")
	}

	t.Logf("real-run scanned=%d found=%d deduped=%d errors=%d", rep.Scanned, rep.Found, rep.Deduped, len(rep.Errors))
	bySource := map[string]int{}
	for _, f := range rep.Findings {
		bySource[f.Source]++
	}
	sources := make([]string, 0, len(bySource))
	for source := range bySource {
		sources = append(sources, source)
	}
	sort.Strings(sources)
	for _, source := range sources {
		t.Logf("by_source %s=%d", source, bySource[source])
	}
	for _, f := range rep.Findings {
		t.Logf("finding source=%s kind=%s provider=%s hint=%s", f.Source, f.Kind, f.Provider, f.Hint)
	}
	for _, note := range rep.Errors {
		t.Logf("note %s", note)
	}
	browserFindings := 0
	for _, f := range rep.Findings {
		if f.Kind == kindBrowserLogin {
			browserFindings++
		}
	}
	t.Logf("browser_findings=%d", browserFindings)
	t.Logf("plaintext_leak=false (checked %d raw candidates)", len(audit.cands))
}
