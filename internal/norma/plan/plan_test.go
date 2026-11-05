package plan

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"forge/internal/norma/permission"
)

func TestControllerDefaultsAndTransition(t *testing.T) {
	c := NewController("", "")
	if c.Mode() != permission.ModeDefault {
		t.Errorf("NewController mode = %v, want ModeDefault", c.Mode())
	}
	if c.InPlan() {
		t.Error("expected InPlan to be false initially")
	}

	c.Enter()
	if !c.InPlan() || c.Mode() != permission.ModePlan {
		t.Errorf("expected InPlan to be true after Enter(), got mode=%v", c.Mode())
	}

	// Repeated enter should keep original prePlan
	c.Enter()
	if c.prePlan != permission.ModeDefault {
		t.Errorf("prePlan overwritten on re-enter: %v", c.prePlan)
	}

	c.approve()
	if c.InPlan() || c.Mode() != permission.ModeAcceptEdits {
		t.Errorf("expected ModeAcceptEdits after approve, got %v", c.Mode())
	}
}

func TestPlanToolsApprovalFlow(t *testing.T) {
	ctx := context.Background()
	c := NewController(permission.ModeDefault, permission.ModeBypass)

	enterTool := EnterTool(c)
	if enterTool.Name() != "EnterPlanMode" {
		t.Fatalf("unexpected EnterTool name: %s", enterTool.Name())
	}
	if !enterTool.IsReadOnly(nil) {
		t.Error("EnterPlanMode should be marked read-only")
	}

	res, err := enterTool.Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("EnterTool.Call failed: %v", err)
	}
	if !c.InPlan() {
		t.Error("expected controller to be in plan mode after EnterTool.Call")
	}
	if !strings.Contains(res.Content[0].Text, "Entered plan mode") {
		t.Errorf("unexpected enter result: %+v", res)
	}

	// 1. Rejected plan
	approver := func(ctx context.Context, planText string) (bool, string) {
		return false, "missing security review"
	}
	exitTool := ExitTool(c, approver)
	if exitTool.Name() != "ExitPlanMode" {
		t.Fatalf("unexpected ExitTool name: %s", exitTool.Name())
	}

	input := json.RawMessage(`{"plan":"phase 1: refactor"}`)
	res, err = exitTool.Call(ctx, input, nil)
	if err != nil {
		t.Fatalf("ExitTool.Call failed: %v", err)
	}
	if !c.InPlan() {
		t.Error("controller should remain in plan mode after denial")
	}
	if !strings.Contains(res.Content[0].Text, "The user did NOT approve the plan. Feedback: missing security review") {
		t.Errorf("expected denial feedback in result, got: %+v", res)
	}

	// 2. Approved plan
	approver = func(ctx context.Context, planText string) (bool, string) {
		return true, ""
	}
	exitTool = ExitTool(c, approver)
	res, err = exitTool.Call(ctx, input, nil)
	if err != nil {
		t.Fatalf("ExitTool.Call approved failed: %v", err)
	}
	if c.InPlan() || c.Mode() != permission.ModeBypass {
		t.Errorf("expected ModeBypass after plan approval, got %v", c.Mode())
	}
	if !strings.Contains(res.Content[0].Text, "The user approved the plan") {
		t.Errorf("expected approval message, got: %+v", res)
	}
}
