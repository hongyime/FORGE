package recipes

import (
	"context"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
)

func monitoringPack(t *testing.T) *Set {
	t.Helper()
	set, err := LoadSkill(filepath.Join(repoRoot(t), "skills"), "evasion-edr-recipes")
	if err != nil {
		t.Fatalf("LoadSkill: %v", err)
	}
	return set
}

func TestDisableMonitoringRecipesSelectOSAndProvider(t *testing.T) {
	set := monitoringPack(t)
	cases := []struct {
		name  string
		state State
		want  string
	}{
		{
			name: "linux foothold",
			state: State{GoalType: "post", AssetTypes: []string{"ip"},
				PriorState: []string{"target-authorization-confirmed", "has_findings"}},
			want: "disable-monitoring-linux",
		},
		{
			name: "windows foothold",
			state: State{GoalType: "post", AssetTypes: []string{"ip"},
				PriorState: []string{"target-authorization-confirmed", "has_findings", "os-windows"}},
			want: "disable-monitoring-windows",
		},
		{
			name: "cloud service",
			state: State{GoalType: "post", AssetTypes: []string{"service"},
				PriorState: []string{"target-authorization-confirmed", "has_findings", "cloud-provider"}},
			want: "disable-monitoring-cloud",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := mustRecipe(t, set, tc.want)
			if _, matched := rec.Score(tc.state); !matched {
				t.Fatalf("recipe %s does not match %+v", tc.want, tc.state)
			}
		})
	}
}

func TestDisableMonitoringDestructiveStepsRecordInverse(t *testing.T) {
	set := monitoringPack(t)
	linux := mustRecipe(t, set, "disable-monitoring-linux")
	for i, step := range linux.Steps {
		cmd, _ := step.Params["command"].(string)
		if !isDestructiveMonitoringCommand(cmd) {
			continue
		}
		if !strings.Contains(cmd, "inverse_json=") {
			t.Errorf("linux step %d is destructive but prints no inverse_json", i+1)
		}
	}

	windows := mustRecipe(t, set, "disable-monitoring-windows")
	payload := windowsPayload(t, windows)
	for _, want := range []string{"inverse_json=", "Remove-MpPreference", "Start-Service WinDefend", "per-process"} {
		if !strings.Contains(payload, want) {
			t.Errorf("windows payload missing %q", want)
		}
	}

	restore := mustRecipe(t, set, "disable-monitoring-restore")
	var restoreAll strings.Builder
	for _, step := range restore.Steps {
		cmd, _ := step.Params["command"].(string)
		restoreAll.WriteString(cmd)
	}
	for _, want := range []string{"systemctl unmask", "iptables -D", "Remove-MpPreference", "Start-Service WinDefend", "start-logging"} {
		if !strings.Contains(restoreAll.String(), want) {
			t.Errorf("restore recipe missing %q", want)
		}
	}
}

func isDestructiveMonitoringCommand(cmd string) bool {
	for _, marker := range []string{"systemctl stop ", "systemctl mask ", "iptables -I OUTPUT"} {
		if strings.Contains(cmd, marker) {
			return true
		}
	}
	return false
}

// windowsPayload decodes the base64 payload the windows recipe writes. Keeping
// the payload text-only and out of the YAML keeps the recipe readable.
func windowsPayload(t *testing.T, rec Recipe) string {
	t.Helper()
	for _, step := range rec.Steps {
		cmd, _ := step.Params["command"].(string)
		const marker = `FromBase64String("`
		i := strings.Index(cmd, marker)
		if i < 0 {
			continue
		}
		rest := cmd[i+len(marker):]
		j := strings.IndexByte(rest, '"')
		if j < 0 {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(rest[:j])
		if err != nil {
			t.Fatalf("decode windows payload: %v", err)
		}
		return string(raw)
	}
	t.Fatal("windows recipe has no base64 payload step")
	return ""
}

func TestCloudTamperGateOffEmitsNoCommand(t *testing.T) {
	set := monitoringPack(t)
	rec := mustRecipe(t, set, "disable-monitoring-cloud")
	vars := map[string]any{
		"host": "cloud.example.test", "allow_log_tampering": false, "cloud_tamper_command": "",
	}
	inv := realBashInvoker{}
	res, err := RunWithTransport(context.Background(), inv, passthroughTransport{inv}, rec, vars)
	if err != nil {
		t.Fatalf("RunWithTransport: %v", err)
	}
	if res.Handoff || res.LLMCalls != 0 {
		t.Fatalf("handoff=%v llm_calls=%d, want false/0", res.Handoff, res.LLMCalls)
	}
	if len(res.Steps) != len(rec.Steps) {
		t.Fatalf("steps=%d, want %d", len(res.Steps), len(rec.Steps))
	}
	for i, step := range res.Steps {
		if !strings.Contains(step.Output, "log_tampering=gated") {
			t.Errorf("step %d output=%q, want the gate notice", i+1, step.Output)
		}
		for _, banned := range []string{"cloud_tamper_provider=", "cloud_tamper_applied="} {
			if strings.Contains(step.Output, banned) {
				t.Errorf("step %d emitted %q with the gate off: %q", i+1, banned, step.Output)
			}
		}
	}
}
