package server

import (
	"encoding/json"
	"reflect"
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
