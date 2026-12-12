package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/agent"
	"forge/agent/recipes"
	"forge/agent/rules"
	"forge/db"
)

// Dispatch kinds. A "skill" row is unauthenticated and non-mutating, so the rule
// validator accepts it as a read-only skill intent and the recipe layer runs it
// with zero LLM calls. A "goal" row is credentialed or mutating: the validator
// refuses a non-read-only skill action, so the rule mints one objective naming
// the recipe and the credentialed action stays planner-owned.
const (
	dispatchSkill = "skill"
	dispatchGoal  = "goal"
)

type serviceDispatchTarget struct {
	Port   string
	Recipe string
	RuleID string
}

// serviceDispatchRows is the single source of truth for the Phase 3 service
// matrix: the port -> service-attack-recipes mapping the dispatch rules encode and
// the per-service recipe tickets implement. Noise is the plan's N column.
type serviceDispatchRow struct {
	Service  string
	Dispatch string
	Noise    int
	Targets  []serviceDispatchTarget
}

// NOTE: ssh (port 22) is intentionally absent. The deterministic foothold
// router sprays hydra+rockyou on an SSH target directly in the exploit phase
// (server/foothold_flows.go), so there is no service-dispatch-ssh rule; that
// behaviour is covered by TestSelectFootholdFlows.
var serviceDispatchRows = []serviceDispatchRow{
	{"rdp", dispatchGoal, 4, []serviceDispatchTarget{
		{"3389", "rdp-spray", "service-dispatch-rdp"},
	}},
	{"smb", dispatchSkill, 4, []serviceDispatchTarget{
		{"445", "smb-null-ms17-010", "service-dispatch-smb"},
	}},
	{"ldap", dispatchSkill, 3, []serviceDispatchTarget{
		{"389", "ldap-anonymous-bind", "service-dispatch-ldap-rootdse"},
		{"636", "ldap-anonymous-bind", "service-dispatch-ldaps-rootdse"},
	}},
	{"mssql", dispatchGoal, 4, []serviceDispatchTarget{
		{"1433", "mssql-xp-cmdshell", "service-dispatch-mssql"},
	}},
	{"mysql", dispatchGoal, 4, []serviceDispatchTarget{
		{"3306", "mysql-weak-creds", "service-dispatch-mysql"},
	}},
	{"postgres", dispatchGoal, 4, []serviceDispatchTarget{
		{"5432", "postgres-trust-copy", "service-dispatch-postgres"},
	}},
	{"oracle", dispatchGoal, 4, []serviceDispatchTarget{
		{"1521", "oracle-default-accounts", "service-dispatch-oracle"},
	}},
	{"redis", dispatchGoal, 3, []serviceDispatchTarget{
		{"6379", "redis-unauth-config", "service-dispatch-redis"},
	}},
	{"mongodb", dispatchSkill, 3, []serviceDispatchTarget{
		{"27017", "mongodb-unauth-dump", "service-dispatch-mongodb"},
	}},
	{"elasticsearch", dispatchSkill, 2, []serviceDispatchTarget{
		{"9200", "elasticsearch-open-api", "service-dispatch-elasticsearch"},
	}},
	{"ftp", dispatchGoal, 4, []serviceDispatchTarget{
		{"21", "ftp-anonymous-spray", "service-dispatch-ftp"},
	}},
	{"smtp", dispatchGoal, 4, []serviceDispatchTarget{
		{"25", "smtp-relay-enum", "service-dispatch-smtp"},
		{"587", "smtp-relay-enum", "service-dispatch-smtps"},
	}},
	{"vnc", dispatchGoal, 4, []serviceDispatchTarget{
		{"5900", "vnc-weak-auth", "service-dispatch-vnc"},
	}},
	{"telnet", dispatchGoal, 4, []serviceDispatchTarget{
		{"23", "telnet-default-creds", "service-dispatch-telnet"},
	}},
	{"snmp", dispatchSkill, 3, []serviceDispatchTarget{
		{"161", "snmp-default-communities", "service-dispatch-snmp"},
	}},
	{"nfs", dispatchSkill, 3, []serviceDispatchTarget{
		{"2049", "nfs-showmount", "service-dispatch-nfs"},
	}},
	{"docker-api", dispatchGoal, 5, []serviceDispatchTarget{
		{"2375", "docker-api-privileged", "service-dispatch-docker-api"},
	}},
	{"k8s", dispatchGoal, 4, []serviceDispatchTarget{
		{"6443", "k8s-anon-auth", "service-dispatch-k8s-api"},
		{"10250", "kubelet-anon-exec", "service-dispatch-kubelet"},
	}},
}

const (
	dispatchRulePrefix = "service-dispatch-"
	dispatchSkillName  = "service-attack-recipes"
	dispatchPriorState = "target-authorization-confirmed"
)

func loadedDispatchRules(t *testing.T) *rules.Set {
	t.Helper()
	set, err := rules.LoadDir(filepath.Join("..", "agent", "rules"))
	if err != nil {
		t.Fatalf("load seeded rules: %v", err)
	}
	return set
}

// dispatchState is the derived match state for one service port: a scan found
// the port on an asset and the operator recorded target authorization.
func dispatchState(port string, authorized bool) rules.State {
	st := rules.State{
		GoalType:   "enum",
		AssetTypes: []string{"ip"},
		Ports:      []string{port},
	}
	if authorized {
		st.PriorState = []string{dispatchPriorState, "has_ip"}
	}
	return st
}

// TestServiceDispatchTable proves every row of the Phase 3 service matrix has
// exactly one rule per port, that the rule matches only that port, that
// prior_state stays empty, and that it names the row's recipe id. The operator
// target list is the traffic boundary, so these rows do not also require an
// authorization token.
func TestServiceDispatchTable(t *testing.T) {
	set := loadedDispatchRules(t)
	total := 0
	for _, row := range serviceDispatchRows {
		for _, target := range row.Targets {
			total++
			t.Run(fmt.Sprintf("%s/%s", row.Service, target.Port), func(t *testing.T) {
				rule := ruleByID(t, set, target.RuleID)
				if rule.Match.Port != target.Port {
					t.Fatalf("rule %s port = %q, want %q", target.RuleID, rule.Match.Port, target.Port)
				}
				if rule.Match.PriorState != "" {
					t.Fatalf("rule %s prior_state = %q, want empty; the target list is the boundary", target.RuleID, rule.Match.PriorState)
				}
				if rule.Noise != row.Noise {
					t.Fatalf("rule %s noise = %d, want plan N=%d", target.RuleID, rule.Noise, row.Noise)
				}
				switch row.Dispatch {
				case dispatchSkill:
					if rule.Action.Kind() != "skill" || rule.Action.Name() != dispatchSkillName {
						t.Fatalf("rule %s action = %+v, want skill %s", target.RuleID, rule.Action, dispatchSkillName)
					}
					if !rule.Action.ReadOnly() {
						t.Fatalf("rule %s skill action must declare read_only: true", target.RuleID)
					}
					if got, _ := rule.Action.Params["purpose"].(string); got != target.Recipe {
						t.Fatalf("rule %s purpose = %q, want %q", target.RuleID, got, target.Recipe)
					}
				case dispatchGoal:
					if rule.Action.Kind() != "goal" {
						t.Fatalf("rule %s action = %+v, want a goal action for a credentialed recipe", target.RuleID, rule.Action)
					}
					if !strings.Contains(rule.Action.Goal, target.Recipe) {
						t.Fatalf("rule %s goal %q does not name recipe %q", target.RuleID, rule.Action.Goal, target.Recipe)
					}
				default:
					t.Fatalf("row %s has unknown dispatch kind %q", row.Service, row.Dispatch)
				}
				t.Logf("%-6s %-5s -> %-24s rule=%s kind=%s noise=%d",
					target.Port, row.Service, target.Recipe, target.RuleID, row.Dispatch, row.Noise)
			})
		}
	}
	shipped := 0
	for _, r := range set.Rules() {
		if strings.HasPrefix(r.ID, dispatchRulePrefix) {
			shipped++
		}
	}
	if shipped != total {
		t.Fatalf("service-dispatch rules = %d, table rows = %d", shipped, total)
	}
}

// TestServiceDispatchMatchesOnlyItsPort proves the dispatch rule wins for its own
// port, stays silent for any other port, and still matches when the authorization
// token is absent.
func TestServiceDispatchMatchesOnlyItsPort(t *testing.T) {
	set := loadedDispatchRules(t)
	const foreignPort = "65533"
	for _, row := range serviceDispatchRows {
		for _, target := range row.Targets {
			t.Run(fmt.Sprintf("%s/%s", row.Service, target.Port), func(t *testing.T) {
				rule := ruleByID(t, set, target.RuleID)
				got, _, ok := set.MatchBest(dispatchState(target.Port, true))
				if !ok || got.ID != target.RuleID {
					t.Fatalf("match for port %s = %q (ok=%v), want %s", target.Port, got.ID, ok, target.RuleID)
				}
				if _, hit := rule.Score(dispatchState(foreignPort, true)); hit {
					t.Fatalf("rule %s fired on port %s", target.RuleID, foreignPort)
				}
				if got, _, ok := set.MatchBest(dispatchState(foreignPort, true)); ok && got.ID == target.RuleID {
					t.Fatalf("rule %s won the match on port %s", target.RuleID, foreignPort)
				}
				if _, hit := rule.Score(dispatchState(target.Port, false)); !hit {
					t.Fatalf("rule %s did not match port %s without an authorization token", target.RuleID, target.Port)
				}
			})
		}
	}
}

// TestRuleStateServicesAndPorts proves the engine derives the service and port
// selectors from both asset shapes the graph records.
func TestRuleStateServicesAndPorts(t *testing.T) {
	port := 6379
	assets := []*db.Asset{
		{Type: "service", ServiceName: "REDIS", ServiceType: "key-value", Port: &port},
		{Type: "ip", OpenPorts: []map[string]any{
			{"port": float64(445), "service": "microsoft-ds"},
			{"port": "3389", "service": "rdp"},
		}},
	}
	st := ruleState("Enumerate the target", assets, true, false)
	for _, want := range []string{"REDIS", "key-value", "microsoft-ds", "rdp"} {
		if !containsFold(st.Services, want) {
			t.Fatalf("services %v missing %q", st.Services, want)
		}
	}
	for _, want := range []string{"6379", "445", "3389"} {
		if !containsFold(st.Ports, want) {
			t.Fatalf("ports %v missing %q", st.Ports, want)
		}
	}
	if !containsFold(st.PriorState, dispatchPriorState) || !containsFold(st.PriorState, "has_service") {
		t.Fatalf("prior state %v lost the existing tokens", st.PriorState)
	}

	byService := rules.Rule{Match: rules.Match{Service: "redis"}}
	if _, hit := byService.Score(st); !hit {
		t.Fatal("service selector did not match case-insensitively")
	}
	byPort := rules.Rule{Match: rules.Match{Port: "445"}}
	if _, hit := byPort.Score(st); !hit {
		t.Fatal("port selector did not match the scanned port")
	}
	wrongPort := rules.Rule{Match: rules.Match{Port: "446"}}
	if _, hit := wrongPort.Score(st); hit {
		t.Fatal("port selector matched a port the asset does not record")
	}
	if got := ruleState("Enumerate the target", []*db.Asset{{Type: "service", ServiceName: "redis"}}, true, false); len(got.Ports) != 0 {
		t.Fatalf("portless service asset produced ports %v", got.Ports)
	}
}

// TestServiceDispatchRuleIntent drives the real rule-intent path for one skill
// row and one goal row: decision_source=rule, the recipe id on the payload, and
// zero LLM calls.
func TestServiceDispatchRuleIntent(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	t.Run("skill row emits a read-only skill intent", func(t *testing.T) {
		task := dispatchTask(t, m, "Enumerate the exposed elasticsearch service", 9200, "elasticsearch")
		e := NewEngine(m)
		e.recipeSetFn = func(string) (*recipes.Set, error) { return &recipes.Set{}, nil }
		e.runPlannerRound(context.Background(), task, &agent.Planner{}, "edge")

		if got := e.TotalLLMCalls(task.ID); got != 0 {
			t.Fatalf("llm_calls = %d, want 0", got)
		}
		intents, err := task.Store.ListByKind(db.KindIntent, 20)
		if err != nil {
			t.Fatal(err)
		}
		if len(intents) != 1 {
			t.Fatalf("intents = %d, want exactly 1", len(intents))
		}
		var payload struct {
			DecisionSource string `json:"decision_source"`
			RuleID         string `json:"rule_id"`
			Action         struct {
				Kind   string         `json:"kind"`
				Name   string         `json:"name"`
				Params map[string]any `json:"params"`
			} `json:"action"`
		}
		if err := json.Unmarshal(intents[0].Payload, &payload); err != nil {
			t.Fatalf("intent payload: %v", err)
		}
		if payload.DecisionSource != "rule" || payload.RuleID != "service-dispatch-elasticsearch" {
			t.Fatalf("decision=%q rule_id=%q", payload.DecisionSource, payload.RuleID)
		}
		if payload.Action.Kind != "skill" || payload.Action.Name != dispatchSkillName {
			t.Fatalf("action=%+v, want skill %s", payload.Action, dispatchSkillName)
		}
		if payload.Action.Params["purpose"] != "elasticsearch-open-api" {
			t.Fatalf("purpose=%v, want elasticsearch-open-api", payload.Action.Params["purpose"])
		}
		if payload.Action.Params["read_only"] != true {
			t.Fatalf("read_only=%v, want true", payload.Action.Params["read_only"])
		}
		meta := findDecision(t, task)
		if !strings.Contains(string(meta.Metadata), "service-dispatch-elasticsearch") {
			t.Fatalf("decision activity %s does not record the rule", meta.Metadata)
		}
		raw, _ := json.Marshal(payload)
		t.Logf("emitted intent payload: %s llm_calls=%d", raw, e.TotalLLMCalls(task.ID))
	})

	t.Run("goal row mints the recipe objective without an LLM", func(t *testing.T) {
		task := dispatchTask(t, m, "Exploit the exposed redis service", 6379, "redis")
		e := NewEngine(m)
		e.runPlannerRound(context.Background(), task, &agent.Planner{}, "edge")
		// ip-domain-correlate may fire first (read-only correlation); spend
		// that intent so the next round reaches the redis goal rule.
		completeOpenIntents(t, task)
		e.runPlannerRound(context.Background(), task, &agent.Planner{}, "edge")

		if got := e.TotalLLMCalls(task.ID); got != 0 {
			t.Fatalf("llm_calls = %d, want 0", got)
		}
		intents, err := task.Store.ListByKind(db.KindIntent, 20)
		if err != nil {
			t.Fatal(err)
		}
		for _, intent := range intents {
			if intentHasRule(intent, "service-dispatch-redis") {
				t.Fatalf("goal rule emitted intent %d, want none", intent.ID)
			}
		}
		goals, err := task.Store.ListByKind(db.KindGoal, 20)
		if err != nil {
			t.Fatal(err)
		}
		var minted string
		for _, g := range goals {
			var payload struct {
				Text   string `json:"text"`
				RuleID string `json:"rule_id"`
			}
			if json.Unmarshal(g.Payload, &payload) == nil && payload.RuleID == "service-dispatch-redis" {
				minted = payload.Text
			}
		}
		if !strings.Contains(minted, "redis-unauth-config") {
			t.Fatalf("minted goal %q does not name the recipe", minted)
		}
		t.Logf("minted goal: %s", minted)
	})
}

// dispatchTask creates a task whose only asset is one non-HTTP service with the
// scanned port, and records the operator's target authorization.
func dispatchTask(t *testing.T, m *Manager, goal string, port int, service string) *Task {
	t.Helper()
	task, err := m.CreateTask("service dispatch fixture", goal, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true})
	})
	taskID := mustTaskID(t, task.ID)
	if _, err := m.Assets().UpsertOtherService(db.UpsertOtherServiceReq{
		IP: "192.0.2.88", Port: port, ServiceName: service, TaskID: taskID,
	}); err != nil {
		t.Fatalf("seed service asset: %v", err)
	}
	if err := m.pg.GrantApproval(taskID, db.ApprovalTargetAuthorization, "test", "authorized"); err != nil {
		t.Fatal(err)
	}
	return task
}

// TestServiceDispatchRecipePurpose proves an explicit purpose selects that
// recipe id even when another loaded recipe scores the same or higher.
func TestServiceDispatchRecipePurpose(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "fixture-recipes", "recipes")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"aaa-recipe", "zzz-recipe"} {
		body := fmt.Sprintf(`id: %s
match:
  goal_type: enum
  asset_type: service
  prior_state: [target-authorization-confirmed]
notes: "Fixture recipe {host}"
steps:
  - tool: bash
    params: {command: 'echo %s'}
    needs_llm: false
    timeout_seconds: 5
    continue_on_error: false
`, id, id)
		if err := os.WriteFile(filepath.Join(dir, id+".yaml"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	set, err := recipes.LoadSkill(root, "fixture-recipes")
	if err != nil {
		t.Fatalf("load fixture recipes: %v", err)
	}
	st := recipes.State{
		GoalType:   "enum",
		AssetTypes: []string{"service"},
		PriorState: []string{dispatchPriorState},
	}
	named := rules.Rule{Action: rules.Action{Skill: "fixture-recipes",
		Params: map[string]any{"read_only": true, "purpose": "zzz-recipe"}}}
	if rec, _, ok := ruleRecipe(set, named, st); !ok || rec.ID != "zzz-recipe" {
		t.Fatalf("purpose dispatch = %q (ok=%v), want zzz-recipe", rec.ID, ok)
	}
	unnamed := rules.Rule{Action: rules.Action{Skill: "fixture-recipes",
		Params: map[string]any{"read_only": true, "purpose": "missing-recipe"}}}
	if rec, _, ok := ruleRecipe(set, unnamed, st); !ok || rec.ID != "aaa-recipe" {
		t.Fatalf("unknown purpose fell back to %q (ok=%v), want aaa-recipe", rec.ID, ok)
	}
}
