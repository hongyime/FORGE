package server

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"forge/agent/recipes"
	"forge/agent/rules"
	"forge/db"
)

func TestDisableMonitoringRuleMatchesAfterFindings(t *testing.T) {
	set, err := rules.LoadDir(filepath.Join("..", "agent", "rules"))
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	st := rules.State{
		GoalType:   "post",
		AssetTypes: []string{"ip"},
		PriorState: []string{"has_findings", "target-authorization-confirmed"},
	}
	r, score, ok := set.MatchBest(st)
	if !ok {
		t.Fatal("no rule matched a confirmed foothold")
	}
	if r.ID != "disable-monitoring" {
		t.Fatalf("rule=%s, want disable-monitoring", r.ID)
	}
	if r.Noise != 5 {
		t.Errorf("noise=%d, want 5", r.Noise)
	}
	if r.Action.Skill != "evasion-edr-recipes" {
		t.Errorf("skill=%q, want evasion-edr-recipes", r.Action.Skill)
	}
	t.Logf("rule=%s score=%d noise=%d skill=%s", r.ID, score, r.Noise, r.Action.Skill)
}

func TestDisableMonitoringRecipesCoverEveryOS(t *testing.T) {
	set, err := recipes.LoadSkill(filepath.Join("..", "skills"), "evasion-edr-recipes")
	if err != nil {
		t.Fatalf("load pack: %v", err)
	}
	cases := []struct {
		name  string
		state recipes.State
		want  string
	}{
		{
			name: "linux host",
			state: recipes.State{GoalType: "post", AssetTypes: []string{"ip"},
				PriorState: []string{"target-authorization-confirmed", "has_findings"}},
			want: "disable-monitoring-linux",
		},
		{
			name: "windows host",
			state: recipes.State{GoalType: "post", AssetTypes: []string{"ip"},
				PriorState: []string{"target-authorization-confirmed", "has_findings", "os-windows"}},
			want: "disable-monitoring-windows",
		},
		{
			name: "cloud service",
			state: recipes.State{GoalType: "post", AssetTypes: []string{"service"},
				PriorState: []string{"target-authorization-confirmed", "has_findings", "cloud-provider"}},
			want: "disable-monitoring-cloud",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, ok := recipeByID(set, tc.want)
			if !ok {
				t.Fatalf("recipe %s not found", tc.want)
			}
			if _, matched := rec.Score(tc.state); !matched {
				t.Fatalf("recipe %s does not match %+v", tc.want, tc.state)
			}
		})
	}
}

func recipeByID(set *recipes.Set, id string) (recipes.Recipe, bool) {
	for _, rec := range set.Recipes() {
		if rec.ID == id {
			return rec, true
		}
	}
	return recipes.Recipe{}, false
}

func TestDisableMonitoringInverseRecording(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task := ruleTestTask(t, m, "Post-exploitation monitoring suppression on a foothold", "")
	e := NewEngine(m)
	rule := rules.Rule{ID: "disable-monitoring"}
	rec := recipes.Recipe{ID: "disable-monitoring-linux"}
	step := recipes.StepRecord{Index: 0, OK: true, Output: strings.Join([]string{
		`inverse_json={"action":"systemctl stop auditd","inverse":"systemctl start auditd","target":"auditd"}`,
		`inverse_json={"action":"iptables -I OUTPUT 1 -d 198.51.100.7 -j DROP","inverse":"iptables -D OUTPUT -d 198.51.100.7 -j DROP","target":"198.51.100.7"}`,
	}, "\n")}

	e.recordRecipeInverses(task, rule, rec, step)

	acts, _, err := task.Store.ActivityList(nil, 0, 200)
	if err != nil {
		t.Fatalf("activity list: %v", err)
	}
	var got []map[string]any
	for _, a := range acts {
		if a.Kind != "inverse" {
			continue
		}
		var meta map[string]any
		if err := json.Unmarshal(a.Metadata, &meta); err != nil {
			t.Fatalf("inverse metadata: %v", err)
		}
		got = append(got, meta)
	}
	if len(got) != 2 {
		t.Fatalf("inverse rows=%d, want 2", len(got))
	}
	if got[0]["inverse"] != "systemctl start auditd" || got[0]["target"] != "auditd" {
		t.Fatalf("first inverse=%v", got[0])
	}
	if got[1]["inverse"] != "iptables -D OUTPUT -d 198.51.100.7 -j DROP" {
		t.Fatalf("second inverse=%v", got[1])
	}
	raw, _ := json.Marshal(got[0])
	t.Logf("recorded inverse JSON: %s", raw)
}

func TestDisableMonitoringSandboxTripwire(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task := ruleTestTask(t, m, "Post-exploitation monitoring suppression on a foothold",
		"tripwire-fixture.example.test")
	e := NewEngine(m)
	assets, err := e.taskAssets(mustTaskID(t, task.ID))
	if err != nil {
		t.Fatalf("task assets: %v", err)
	}
	if len(assets) == 0 {
		t.Fatal("fixture task has no assets")
	}
	res := recipes.Result{Steps: []recipes.StepRecord{{
		Index: 0, OK: false, Output: "sandbox_score=5 sandbox_threshold=3\nsandbox_detected=yes",
	}}}
	e.recordRecipeTripwire(task, recipes.Recipe{ID: "disable-monitoring-linux"}, res, assets)

	list, err := m.pg.ListTripwireAssets(mustTaskID(t, task.ID))
	if err != nil {
		t.Fatalf("tripwire list: %v", err)
	}
	if len(list) != 1 || list[0].State != db.AssetStateTripwireSuspect {
		t.Fatalf("tripwire assets=%+v, want one tripwire_suspect", list)
	}
	acts, _, err := task.Store.ActivityList(nil, 0, 200)
	if err != nil {
		t.Fatalf("activity list: %v", err)
	}
	found := false
	for _, a := range acts {
		if a.Kind == "tripwire" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no tripwire activity recorded")
	}
	t.Logf("asset %d state=%s hits=%d", list[0].AssetID, list[0].State, list[0].Hits)
}

func TestCloudTamperGateOffNoCommands(t *testing.T) {
	if got := CloudTamperScript(false); got != "" {
		t.Fatalf("gate off script=%q, want empty", got)
	}
	if steps := CloudTamperSteps(false); len(steps) != 0 {
		t.Fatalf("gate off steps=%+v, want none", steps)
	}
	steps := CloudTamperSteps(true)
	if len(steps) == 0 {
		t.Fatal("gate on produced no tamper steps")
	}
	for _, s := range steps {
		if s.Action == "" || s.Inverse == "" || s.Target == "" {
			t.Fatalf("incomplete inverse pair: %+v", s)
		}
	}
	script := CloudTamperScript(true)
	if !strings.Contains(script, "inverse_json=") {
		t.Fatal("gate-on script records no inverse")
	}
	t.Logf("gate off: script bytes=%d steps=0; gate on: steps=%d", len(CloudTamperScript(false)), len(steps))
}
