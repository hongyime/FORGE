package server

// Task 11 (foothold-flows): the feed loop needs no operator HTTP call. The
// existing test TestFeedNamesTaskByTargetAndGoal in feed_test.go writes one
// target line into a temp feed file, calls processFeedOnce (never POST
// /api/tasks or createTask), and asserts the matching tasks row — so a feed
// file line alone drives a task into the ladder. No second test is added.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"forge/db"
)

func intPtr(v int) *int { return &v }

func findingNode(payload map[string]any) *db.Node {
	raw, _ := json.Marshal(payload)
	return &db.Node{Kind: db.KindFinding, Payload: json.RawMessage(raw)}
}

func TestSelectFootholdFlows(t *testing.T) {
	cases := []struct {
		name     string
		assets   []*db.Asset
		findings []*db.Node
		want     []string
	}{
		{
			name:   "ssh port selects credential",
			assets: []*db.Asset{{Type: "ip", OpenPorts: []map[string]any{{"port": 22, "protocol": "tcp"}}}},
			want:   []string{"credential"},
		},
		{
			name:   "snmp port selects config",
			assets: []*db.Asset{{Type: "ip", OpenPorts: []map[string]any{{"port": 161, "protocol": "udp"}}}},
			want:   []string{"config"},
		},
		{
			name: "exploit template with rce tag selects code",
			findings: []*db.Node{findingNode(map[string]any{
				"vulnclass":   "rce",
				"template_id": "CVE-2021-41773",
				"tags":        "exploit,rce,apache",
			})},
			want: []string{"code"},
		},
		{
			name: "banner-cve finding with no tag selects nothing",
			findings: []*db.Node{findingNode(map[string]any{
				"vulnclass": "banner-cve",
				"evidence":  map[string]any{"by": "recipe", "poc": `{"template_id":"banner-x","severity":"low"}`},
			})},
			want: []string{},
		},
		{
			name: "ssh and snmp ports select both",
			assets: []*db.Asset{
				{Type: "service", Port: intPtr(22)},
				{Type: "ip", OpenPorts: []map[string]any{{"port": 161, "protocol": "udp"}}},
			},
			want: []string{"config", "credential"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := selectFootholdFlows(tc.assets, tc.findings)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("selectFootholdFlows = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestFootholdFactNotBanner(t *testing.T) {
	payload := footholdFactPayload("credential", "ssh", "root")

	if !typedPostProducesFoothold(payload["produces"]) {
		t.Fatalf("foothold fact payload must produce a foothold: %v", payload)
	}
	for k := range payload {
		if strings.Contains(strings.ToLower(k), "password") {
			t.Fatalf("foothold payload must not carry a password field: %v", payload)
		}
	}
	if !typedPostPayloadFoothold(findingNode(payload)) {
		t.Fatalf("foothold fact node must pass the post gate")
	}

	banner := map[string]any{"vulnclass": "banner-cve"}
	if typedPostProducesFoothold(banner["produces"]) {
		t.Fatalf("banner-cve payload must not produce a foothold")
	}
	if typedPostPayloadFoothold(findingNode(banner)) {
		t.Fatalf("banner-cve node must not pass the post gate")
	}
}

func TestParseLeakedCredentials(t *testing.T) {
	pairs := parseLeakedCredentials("username=admin password=s3cret")
	if len(pairs) != 1 {
		t.Fatalf("pairs = %v, want exactly 1", pairs)
	}
	if pairs[0] != [2]string{"admin", "s3cret"} {
		t.Fatalf("pair = %v, want {admin s3cret}", pairs[0])
	}
	// A community string alone is a secret with no username.
	only := parseLeakedCredentials("public community=s3cr3t-comm")
	if len(only) != 1 || only[0][1] != "s3cr3t-comm" {
		t.Fatalf("community parse = %v, want one pair with the community secret", only)
	}
}

func TestCodeFlowAttemptCap(t *testing.T) {
	ids := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "cve-2024-" + strconv.Itoa(1000+i)
		}
		return out
	}
	if got := exploitAttemptCap(true, ids(5)); got != 5 {
		t.Fatalf("5 template ids -> cap %d, want 5", got)
	}
	if got := exploitAttemptCap(true, ids(40)); got != 32 {
		t.Fatalf("40 template ids -> cap %d, want 32", got)
	}
	if got := exploitAttemptCap(false, ids(40)); got != typedExploitMaxAttempts {
		t.Fatalf("code not selected -> cap %d, want %d", got, typedExploitMaxAttempts)
	}
	if got := exploitAttemptCap(true, nil); got != typedExploitMaxAttempts {
		t.Fatalf("code selected but no template ids -> cap %d, want %d", got, typedExploitMaxAttempts)
	}
}

func TestFlowExecuted(t *testing.T) {
	meta := func(flow, status string) json.RawMessage {
		raw, _ := json.Marshal(map[string]string{"flow": flow, "status": status})
		return raw
	}
	rows := []db.Activity{
		{Kind: footholdFlowKind, Summary: "foothold flow credential executed", Metadata: meta("credential", "executed")},
		{Kind: footholdFlowKind, Summary: "foothold flow config foothold", Metadata: meta("config", "foothold")},
		{Kind: "tool", Summary: "ran nmap"},
	}
	if !flowExecuted(rows, "credential") {
		t.Fatalf("credential flow with an executed row must count")
	}
	if !flowExecuted(rows, "config") {
		t.Fatalf("config flow with a foothold row must count")
	}
	if flowExecuted(rows, "code") {
		t.Fatalf("code flow with no row must not count")
	}
	// A foothold_flow row whose summary names a model_error does not count,
	// even with status executed.
	bad := []db.Activity{
		{Kind: footholdFlowKind, Summary: "foothold flow code model_error", Metadata: meta("code", "executed")},
	}
	if flowExecuted(bad, "code") {
		t.Fatalf("a model_error row must not count as executed")
	}
	// A finished tool row plus a later model_error row still counts: the
	// executed flow row stands, and the model_error row is simply ignored.
	mixed := []db.Activity{
		{Kind: footholdFlowKind, Summary: "foothold flow code executed", Metadata: meta("code", "executed")},
		{Kind: "result", Summary: "model_error: provider timeout"},
	}
	if !flowExecuted(mixed, "code") {
		t.Fatalf("an executed flow row followed by a later model_error row still counts")
	}
}

func TestFootholdModelBoundary(t *testing.T) {
	src, err := os.ReadFile("foothold_flows.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, imp := range []string{"forge/agent/cli", "forge/agent/oauth"} {
		if strings.Contains(string(src), imp) {
			t.Errorf("foothold_flows.go must not import %s: flow selection stays model-free", imp)
		}
	}

	spec, err := os.ReadFile(filepath.Join("..", "agent", "cli", "spec.go"))
	if err != nil {
		t.Fatal(err)
	}
	block := string(spec)
	start := strings.Index(block, "adapterSpecs = map[string]AdapterSpec{")
	if start < 0 {
		t.Fatal("adapterSpecs map literal not found in agent/cli/spec.go")
	}
	rest := block[start:]
	end := strings.Index(rest, "\n}")
	if end < 0 {
		t.Fatal("adapterSpecs map close not found in agent/cli/spec.go")
	}
	if strings.Contains(rest[:end], `"arkcli"`) {
		t.Errorf("adapterSpecs must not contain the key arkcli")
	}
}

func TestFootholdReportGate(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()

	evidence, err := s.runTypedReport(context.Background(), task, "domain")
	if err != nil {
		t.Fatalf("run typed report: %v", err)
	}
	if !strings.Contains(strings.Join(evidence, "\n"), "foothold=absent") {
		t.Fatalf("evidence = %v, want foothold=absent without a foothold fact", evidence)
	}
	if strings.Contains(strings.Join(evidence, "\n"), SkipEvidencePrefix) {
		t.Fatalf("evidence = %v, want no tactical skip row in the report", evidence)
	}

	seedTypedPostFootholdFact(t, task)
	evidence, err = s.runTypedReport(context.Background(), task, "domain")
	if err != nil {
		t.Fatalf("run typed report with foothold: %v", err)
	}
	if !strings.Contains(strings.Join(evidence, "\n"), "foothold=present") {
		t.Fatalf("evidence = %v, want foothold=present after a foothold fact", evidence)
	}
	_ = taskID
}

func TestFfufRecipeTimeout(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "skills", "web-discovery-recipes", "recipes", "ffuf-content-discovery.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	// The recipe loader caps a step's timeout_seconds at 600 (recipes.go
	// MaxTimeoutSeconds, pinned by recipes_test.go), so the widened ffuf runs
	// at the ceiling: maxtime 540 under a 600s step deadline. This is longer
	// discovery than the old maxtime 40 / timeout 180 while still loading.
	if !strings.Contains(body, "maxtime 540") {
		t.Errorf("ffuf recipe missing maxtime 540")
	}
	if !strings.Contains(body, "timeout_seconds: 600") {
		t.Errorf("ffuf recipe missing timeout_seconds: 600")
	}
	if !strings.Contains(body, "-rate 50") {
		t.Errorf("ffuf recipe must keep -rate 50")
	}
	if strings.Contains(body, "target-authorization-confirmed") {
		t.Errorf("ffuf recipe must not require target-authorization-confirmed")
	}
}
