package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"forge/agent/recipes"
	"forge/db"
)

// monitoringRecipeDir resolves the shipped pack through the same helper the
// server uses, so the tests exercise the files the runner will load.
func monitoringRecipeDir(t *testing.T) string {
	t.Helper()
	root := skillsDir()
	if root == "" {
		t.Skip("skills root not found")
	}
	return filepath.Join(root, "evasion-edr-recipes", "recipes")
}

func monitoringRecipeSet(t *testing.T) *recipes.Set {
	t.Helper()
	root := skillsDir()
	if root == "" {
		t.Skip("skills root not found")
	}
	set, err := recipes.LoadSkill(root, "evasion-edr-recipes")
	if err != nil {
		t.Fatalf("load evasion-edr-recipes: %v", err)
	}
	return set
}

func TestMonitoringTokensDeriveOSAndProvider(t *testing.T) {
	act := func(os, provider string) db.Activity {
		meta, _ := json.Marshal(activityMonitor{Monitor: monitorRecord{OS: os, Provider: provider}})
		return db.Activity{Metadata: meta}
	}
	cases := []struct {
		name string
		acts []db.Activity
		want []string
	}{
		{name: "no observations", want: nil},
		{name: "linux host", acts: []db.Activity{act("linux", "")}, want: []string{"os-linux"}},
		{name: "windows cloud host", acts: []db.Activity{act("windows", "aws")}, want: []string{"os-windows", "cloud-provider-aws", "cloud-provider"}},
		{
			name: "newest field wins independently",
			acts: []db.Activity{act("linux", "aws"), act("windows", "")},
			want: []string{"os-windows", "cloud-provider-aws", "cloud-provider"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := monitoringTokens(tc.acts)
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("tokens = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestDisableMonitoringRecipeSelectionPerObservedOS is the rule/recipe dispatch
// test per OS: the same task state selects a different recipe once the probe has
// recorded the platform or the cloud provider.
func TestDisableMonitoringRecipeSelectionPerObservedOS(t *testing.T) {
	set := monitoringRecipeSet(t)
	base := []string{"target-authorization-confirmed", "has_findings"}
	cases := []struct {
		name  string
		prior []string
		want  string
	}{
		{name: "unprobed falls back to the linux probe", prior: base, want: "disable-monitoring-linux"},
		{name: "linux", prior: append(append([]string{}, base...), "os-linux"), want: "disable-monitoring-linux"},
		{name: "windows", prior: append(append([]string{}, base...), "os-windows"), want: "disable-monitoring-windows"},
		{name: "cloud host", prior: append(append([]string{}, base...), "cloud-provider"), want: "disable-monitoring-cloud"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, _, ok := set.MatchBest(recipes.State{AssetTypes: []string{"ip"}, PriorState: tc.prior})
			if !ok || rec.ID != tc.want {
				t.Fatalf("selected %q ok=%v, want %q", rec.ID, ok, tc.want)
			}
		})
	}
}

func TestCloudTamperGateOffEmitsNoCommand(t *testing.T) {
	if steps := CloudTamperSteps(false); len(steps) != 0 {
		t.Fatalf("gate off produced %d tamper steps, want none", len(steps))
	}
	if script := CloudTamperScript(false); script != "" {
		t.Fatalf("gate off produced a command:\n%s", script)
	}

	steps := CloudTamperSteps(true)
	if len(steps) == 0 {
		t.Fatal("gate on produced no tamper steps")
	}
	for _, step := range steps {
		if strings.TrimSpace(step.Action) == "" || strings.TrimSpace(step.Inverse) == "" || strings.TrimSpace(step.Target) == "" {
			t.Fatalf("incomplete tamper step: %+v", step)
		}
		if step.Action == step.Inverse {
			t.Fatalf("step has no real inverse: %+v", step)
		}
	}
	script := CloudTamperScript(true)
	for _, want := range []string{
		"aws cloudtrail stop-logging",
		"aws cloudtrail start-logging",
		"guardduty update-detector --detector-id %s --no-enable",
		"guardduty update-detector --detector-id %s --enable",
		"inverse_json=",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("gate-on script is missing %q", want)
		}
	}
}

// TestCloudTamperRecipeNoOpWhenGated runs the shipped cloud recipe with the gate
// off and proves no provider command reaches the transport.
func TestCloudTamperRecipeNoOpWhenGated(t *testing.T) {
	set := monitoringRecipeSet(t)
	var rec recipes.Recipe
	for _, r := range set.Recipes() {
		if r.ID == "disable-monitoring-cloud" {
			rec = r
		}
	}
	if rec.ID == "" {
		t.Fatal("disable-monitoring-cloud recipe not found")
	}
	inv := &recordingTransportInvoker{}
	res, err := recipes.RunWithTransport(context.Background(), inv, inv, rec, map[string]any{
		"host":                 "10.0.0.5",
		"allow_log_tampering":  "false",
		"cloud_tamper_command": CloudTamperScript(false),
	})
	if err != nil {
		t.Fatalf("gated-off run failed: %v", err)
	}
	if len(inv.commands) != len(rec.Steps) {
		t.Fatalf("ran %d steps, want %d", len(inv.commands), len(rec.Steps))
	}
	joined := strings.Join(inv.commands, "\n") + "\n" + strings.Join(stepOutputs(res.Steps), "\n")
	for _, banned := range []string{"cloudtrail stop-logging", "guardduty update-detector", "logging sinks update", "activity-log alert update --name"} {
		if strings.Contains(joined, banned) {
			t.Fatalf("gate off emitted %q:\n%s", banned, joined)
		}
	}
	if !strings.Contains(joined, "log_tampering=gated") {
		t.Fatalf("gated-off run did not report the gate:\n%s", joined)
	}
	if invs := parseRecipeInverses(joined); len(invs) != 0 {
		t.Fatalf("gate off recorded inverses: %+v", invs)
	}
}

// recordingTransportInvoker records every command and succeeds.
type recordingTransportInvoker struct{ commands []string }

func (r *recordingTransportInvoker) Call(_ context.Context, tool string, params map[string]any) (string, error) {
	cmd, _ := params["command"].(string)
	r.commands = append(r.commands, cmd)
	return "step output", nil
}

func (r *recordingTransportInvoker) Run(ctx context.Context, command string) (string, error) {
	return r.Call(ctx, "bash", map[string]any{"command": command})
}

func stepOutputs(steps []recipes.StepRecord) []string {
	out := make([]string, 0, len(steps))
	for _, step := range steps {
		out = append(out, step.Output)
	}
	return out
}

// recipeDoc is the slice of the recipe schema these tests inspect.
type recipeDoc struct {
	ID    string `yaml:"id"`
	Steps []struct {
		Tool            string         `yaml:"tool"`
		Params          map[string]any `yaml:"params"`
		NeedsLLM        *bool          `yaml:"needs_llm"`
		ContinueOnError bool           `yaml:"continue_on_error"`
	} `yaml:"steps"`
}

// embeddedInverseRecords extracts the inverse records a step prints, whether the
// step emits them with a bare echo/printf or through a generated script.
func embeddedInverseRecords(t *testing.T, command string) []recipeInverseRecord {
	t.Helper()
	var out []recipeInverseRecord
	for _, m := range regexp.MustCompile(`inverse_json=(\{[^}]*\})`).FindAllStringSubmatch(command, -1) {
		var rec recipeInverseRecord
		if err := json.Unmarshal([]byte(m[1]), &rec); err != nil {
			t.Fatalf("unparsable inverse record %q: %v", m[1], err)
		}
		out = append(out, rec)
	}
	return out
}

func loadRecipeDoc(t *testing.T, path string) recipeDoc {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var doc recipeDoc
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return doc
}

var destructiveStep = regexp.MustCompile(`systemctl (stop|mask)|iptables -I|--disabled|--enabled false|stop-logging|--no-enable`)

// TestDisableMonitoringLinuxRecordsInversePerDestructiveStep asserts the Linux
// recipe pairs every destructive action with a restore record and ends in a
// fatal verification step, so a silent no-op cannot be reported as success.
func TestDisableMonitoringLinuxRecordsInversePerDestructiveStep(t *testing.T) {
	doc := loadRecipeDoc(t, filepath.Join(monitoringRecipeDir(t), "disable-monitoring-linux.yaml"))
	destructive := 0
	for i, step := range doc.Steps {
		cmd, _ := step.Params["command"].(string)
		if !destructiveStep.MatchString(cmd) {
			continue
		}
		destructive++
		invs := embeddedInverseRecords(t, cmd)
		if len(invs) == 0 {
			t.Fatalf("%s step %d is destructive but records no inverse_json", doc.ID, i)
		}
		for _, inv := range invs {
			if inv.Inverse == inv.Action {
				t.Fatalf("%s step %d inverse duplicates the action: %+v", doc.ID, i, inv)
			}
		}
	}
	if destructive < 3 {
		t.Fatalf("expected at least 3 destructive steps, found %d", destructive)
	}
	last := doc.Steps[len(doc.Steps)-1]
	if last.NeedsLLM == nil || *last.NeedsLLM {
		t.Fatal("final verification step must be deterministic (needs_llm: false)")
	}
	if last.ContinueOnError {
		t.Fatal("final verification step must be fatal (continue_on_error: false)")
	}
	raw, err := os.ReadFile(filepath.Join(monitoringRecipeDir(t), "disable-monitoring-linux.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"inverse":"systemctl unmask auditd && systemctl start auditd"`) &&
		!strings.Contains(string(raw), "systemctl unmask") {
		t.Fatal("auditd step does not record its restore command")
	}
}

// TestDisableMonitoringWindowsPayloadPairsInverses decodes the embedded
// PowerShell payload and asserts each persistent change records a restore.
func TestDisableMonitoringWindowsPayloadPairsInverses(t *testing.T) {
	doc := loadRecipeDoc(t, filepath.Join(monitoringRecipeDir(t), "disable-monitoring-windows.yaml"))
	payload := ""
	for _, step := range doc.Steps {
		cmd, _ := step.Params["command"].(string)
		m := regexp.MustCompile(`FromBase64String\("([A-Za-z0-9+/=]+)"\)`).FindStringSubmatch(cmd)
		if len(m) == 2 {
			decoded, err := base64.StdEncoding.DecodeString(m[1])
			if err != nil {
				t.Fatalf("payload is not valid base64: %v", err)
			}
			payload = string(decoded)
			break
		}
	}
	if payload == "" {
		t.Fatal("windows recipe does not embed a decodable payload")
	}
	for _, want := range []string{
		"Out-Inverse",
		"Remove-MpPreference",
		"Start-Service WinDefend",
		"Set-Service WinDefend -StartupType Automatic",
		"AmsiScanBuffer",
		"EtwEventWrite",
	} {
		if !strings.Contains(payload, want) {
			t.Errorf("windows payload is missing %q", want)
		}
	}
	if strings.Contains(payload, "http://") || strings.Contains(payload, "https://") {
		t.Error("windows payload must not download anything")
	}
}

// TestSandboxSignalMarksTripwire exercises the sandbox/decoy hook against the
// real store: a positive probe signal halts the host asset on the same path the
// record_fact tripwire flag uses.
func TestSandboxSignalMarksTripwire(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	task, err := m.CreateTask("sandbox signal", "post exploitation telemetry suppression", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true}) })

	taskID := mustTaskID(t, task.ID)
	assetID, err := m.pg.Assets().UpsertIP(db.UpsertIPReq{IP: "203.0.113.77", TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	assets := []*db.Asset{{ID: assetID, Type: "ip"}}

	e := NewEngine(m)
	res := recipes.Result{
		RecipeID: "disable-monitoring-linux",
		Steps: []recipes.StepRecord{{
			Index:  0,
			Tool:   "bash",
			OK:     true,
			Output: "sandbox_score=4 sandbox_threshold=3\nsandbox_detected=yes",
		}},
	}
	e.recordRecipeTripwire(task, recipes.Recipe{ID: "disable-monitoring-linux"}, res, assets)

	var state string
	if err := m.pg.QueryRow(`SELECT tripwire_state FROM assets WHERE id=$1`, assetID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != db.AssetStateTripwireSuspect {
		t.Fatalf("tripwire_state = %q, want %q", state, db.AssetStateTripwireSuspect)
	}
	acts, _, err := task.Store.ActivityList(nil, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range acts {
		if a.Kind == "tripwire" && strings.Contains(a.Summary, "Sandbox signal") {
			found = true
		}
	}
	if !found {
		t.Fatal("no tripwire activity row recorded")
	}

	// A negative probe must not touch the asset again.
	clean := recipes.Result{RecipeID: "disable-monitoring-linux", Steps: []recipes.StepRecord{{
		Index: 0, Tool: "bash", OK: true, Output: "sandbox_score=0\nsandbox_detected=no",
	}}}
	e.recordRecipeTripwire(task, recipes.Recipe{ID: "disable-monitoring-linux"}, clean, assets)
	if err := m.pg.QueryRow(`SELECT tripwire_state FROM assets WHERE id=$1`, assetID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != db.AssetStateTripwireSuspect {
		t.Fatalf("negative signal changed tripwire_state to %q", state)
	}
}
