package server

import (
	"encoding/json"
	"testing"

	"forge/db"
)

func factWith(payload string) *db.Node {
	return &db.Node{Kind: db.KindFact, Payload: json.RawMessage(payload)}
}

func TestPrivescOSPriorStateDerivesPlatformToken(t *testing.T) {
	cases := []struct {
		name     string
		facts    []*db.Node
		assets   []*db.Asset
		want     string
		unwanted string
	}{
		{name: "explicit windows fact", facts: []*db.Node{factWith(`{"os":"Windows Server 2019"}`)}, want: priorOSWindows},
		{name: "explicit linux fact", facts: []*db.Node{factWith(`{"os_family":"linux"}`)}, want: priorOSLinux},
		{name: "kernel fact", facts: []*db.Node{factWith(`{"kernel":"Linux 5.15.0-91-generic"}`)}, want: priorOSLinux},
		{name: "asset platform", assets: []*db.Asset{{Type: "host", Extra: map[string]any{"platform": "Ubuntu"}}}, want: priorOSLinux},
		{name: "asset technology", assets: []*db.Asset{{Type: "service", Technologies: []string{"Windows Server 2022", "IIS"}}}, want: priorOSWindows},
		{name: "windows rdp port", assets: []*db.Asset{{Type: "ip", OpenPorts: []map[string]any{{"port": float64(3389)}}}}, want: priorOSWindows},
		{name: "windows smb service", assets: []*db.Asset{{Type: "ip", OpenPorts: []map[string]any{{"port": float64(445), "service": "smb"}}}}, want: priorOSWindows},
		{name: "ssh alone is not linux", assets: []*db.Asset{{Type: "ip", OpenPorts: []map[string]any{{"port": float64(22), "service": "ssh"}}}}, unwanted: priorOSLinux},
		{name: "conflict resolves to windows", facts: []*db.Node{factWith(`{"os":"linux","platform":"windows"}`)}, assets: []*db.Asset{{Type: "host", Extra: map[string]any{"os": "linux"}}}, want: priorOSWindows},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prior := map[string]bool{}
			osPriorState(tc.facts, tc.assets, prior)
			if tc.want != "" && !prior[tc.want] {
				t.Fatalf("prior = %v, want %s", prior, tc.want)
			}
			if tc.unwanted != "" && prior[tc.unwanted] {
				t.Fatalf("prior = %v, must not contain %s", prior, tc.unwanted)
			}
			if tc.want == "" && tc.unwanted == "" && (prior[priorOSWindows] || prior[priorOSLinux]) {
				t.Fatalf("prior = %v, want no OS token", prior)
			}
		})
	}
}

func TestPrivescDispatchStateIncludesOSToken(t *testing.T) {
	st := ruleStateWithFacts("post exploit privilege escalation", []*db.Asset{{
		Type: "host", Extra: map[string]any{"os": "Windows 11"},
	}}, true, false, nil)
	found := false
	for _, token := range st.PriorState {
		if token == priorOSWindows {
			found = true
		}
	}
	if !found {
		t.Fatalf("prior_state = %v, want %s", st.PriorState, priorOSWindows)
	}
	if st.GoalType != "exploit" {
		t.Fatalf("goal_type = %q, want exploit", st.GoalType)
	}
}
