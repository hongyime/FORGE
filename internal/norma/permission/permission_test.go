package permission

import (
	"context"
	"encoding/json"
	"testing"
)

func TestDecisionBuilders(t *testing.T) {
	a := Allowed()
	if a.Behavior != Allow {
		t.Fatalf("Allowed() behavior = %v, want %v", a.Behavior, Allow)
	}

	d := Denied("bad tool")
	if d.Behavior != Deny || d.Message != "bad tool" {
		t.Fatalf("Denied() = %+v", d)
	}

	ask := AskUser("confirm execution")
	if ask.Behavior != Ask || ask.Message != "confirm execution" {
		t.Fatalf("AskUser() = %+v", ask)
	}
}

func TestMatchRule(t *testing.T) {
	cases := []struct {
		rules    []string
		toolName string
		want     bool
	}{
		{rules: []string{"*"}, toolName: "Bash", want: true},
		{rules: []string{"Bash"}, toolName: "Bash", want: true},
		{rules: []string{"Bash(git:*)"}, toolName: "Bash", want: true},
		{rules: []string{" Write "}, toolName: "Write", want: true},
		{rules: []string{"Read"}, toolName: "Write", want: false},
		{rules: []string{"Write(*) "}, toolName: "Read", want: false},
		{rules: nil, toolName: "Bash", want: false},
	}

	for _, tc := range cases {
		if got := matchRule(tc.rules, tc.toolName); got != tc.want {
			t.Errorf("matchRule(%v, %q) = %v, want %v", tc.rules, tc.toolName, got, tc.want)
		}
	}
}

func TestEvaluateStages(t *testing.T) {
	ctx := context.Background()

	// Stage 1: Deny rule priority over everything (even ModeBypass)
	req := Request{
		ToolName: "Bash",
		Ctx: Context{
			Mode:       ModeBypass,
			Disallowed: []string{"Bash"},
		},
	}
	dec := Evaluate(ctx, req)
	if dec.Behavior != Deny {
		t.Fatalf("Stage 1 deny rule failed, got %v", dec.Behavior)
	}

	// Stage 1: Tool's own check hard-denies
	req = Request{
		ToolName:     "Write",
		ToolDecision: Denied("path outside workspace"),
		Ctx:          Context{Mode: ModeBypass},
	}
	dec = Evaluate(ctx, req)
	if dec.Behavior != Deny || dec.Message != "path outside workspace" {
		t.Fatalf("Stage 1 tool hard-deny failed, got %+v", dec)
	}

	// Stage 2: ModeBypass allows everything not denied
	req = Request{
		ToolName: "Bash",
		Ctx:      Context{Mode: ModeBypass},
	}
	if dec = Evaluate(ctx, req); dec.Behavior != Allow {
		t.Fatalf("Stage 2 bypass mode failed, got %v", dec.Behavior)
	}

	// Stage 2: ModePlan
	req = Request{
		ToolName:   "Read",
		IsReadOnly: true,
		Ctx:        Context{Mode: ModePlan},
	}
	if dec = Evaluate(ctx, req); dec.Behavior != Allow {
		t.Fatalf("Stage 2 plan mode with read-only failed, got %v", dec.Behavior)
	}

	req = Request{
		ToolName:   "Bash",
		IsReadOnly: false,
		Ctx:        Context{Mode: ModePlan},
	}
	if dec = Evaluate(ctx, req); dec.Behavior != Deny {
		t.Fatalf("Stage 2 plan mode with mutating tool failed, got %v", dec.Behavior)
	}

	// Stage 3: Allowed rule list
	req = Request{
		ToolName: "Bash",
		Ctx: Context{
			Mode:    ModeDefault,
			Allowed: []string{"Bash"},
		},
	}
	if dec = Evaluate(ctx, req); dec.Behavior != Allow {
		t.Fatalf("Stage 3 allowed rule list failed, got %v", dec.Behavior)
	}

	// Stage 3: ModeAcceptEdits auto-allows edit tools
	for _, editTool := range []string{"Write", "Edit", "NotebookEdit"} {
		req = Request{
			ToolName: editTool,
			Ctx:      Context{Mode: ModeAcceptEdits},
		}
		if dec = Evaluate(ctx, req); dec.Behavior != Allow {
			t.Fatalf("Stage 3 acceptEdits auto-allow %s failed, got %v", editTool, dec.Behavior)
		}
	}

	// Stage 3: Read-only auto-allows
	req = Request{
		ToolName:   "Read",
		IsReadOnly: true,
		Ctx:        Context{Mode: ModeDefault},
	}
	if dec = Evaluate(ctx, req); dec.Behavior != Allow {
		t.Fatalf("Stage 3 read-only auto-allow failed, got %v", dec.Behavior)
	}

	// Stage 3: Tool's own Allow verdict
	req = Request{
		ToolName:     "CustomTool",
		ToolDecision: Allowed(),
		Ctx:          Context{Mode: ModeDefault},
	}
	if dec = Evaluate(ctx, req); dec.Behavior != Allow {
		t.Fatalf("Stage 3 tool allow verdict failed, got %v", dec.Behavior)
	}

	// Stage 4: ModeDontAsk
	req = Request{
		ToolName: "Bash",
		Ctx:      Context{Mode: ModeDontAsk},
	}
	if dec = Evaluate(ctx, req); dec.Behavior != Deny {
		t.Fatalf("Stage 4 dontAsk mode should deny, got %v", dec.Behavior)
	}

	// Stage 4: ModeAuto
	req = Request{
		ToolName: "Bash",
		Ctx:      Context{Mode: ModeAuto},
	}
	if dec = Evaluate(ctx, req); dec.Behavior != Deny {
		t.Fatalf("Stage 4 auto mode should deny, got %v", dec.Behavior)
	}

	// Stage 4: Interactive approval callback
	var asked bool
	askCallback := func(c context.Context, toolName string, input json.RawMessage, pc Context) Decision {
		asked = true
		return AskUser("approve?")
	}
	req = Request{
		ToolName: "Bash",
		Ctx:      Context{Mode: ModeDefault},
		Ask:      askCallback,
	}
	dec = Evaluate(ctx, req)
	if !asked || dec.Behavior != Ask {
		t.Fatalf("Stage 4 callback failed, asked=%v, dec=%+v", asked, dec)
	}

	// Stage 4: Callback returning empty behavior gets denied
	req.Ask = func(c context.Context, toolName string, input json.RawMessage, pc Context) Decision {
		return Decision{}
	}
	if dec = Evaluate(ctx, req); dec.Behavior != Deny {
		t.Fatalf("Stage 4 empty callback behavior should deny, got %v", dec.Behavior)
	}

	// Stage 4: No approval handler configured
	req.Ask = nil
	if dec = Evaluate(ctx, req); dec.Behavior != Deny {
		t.Fatalf("Stage 4 nil Ask handler should deny, got %v", dec.Behavior)
	}
}
