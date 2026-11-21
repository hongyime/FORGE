package agent

import (
	"context"
	"sync"
	"testing"
	"time"

	"forge/agent/recipes"
)

type fakeInvoker struct {
	mu    sync.Mutex
	calls []string
}

func (f *fakeInvoker) Call(ctx context.Context, tool string, params map[string]any) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, tool)
	return "ok", nil
}

type fakeTransport struct {
	mu       sync.Mutex
	commands []string
}

func (f *fakeTransport) Run(ctx context.Context, command string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commands = append(f.commands, command)
	return "command output", nil
}

func TestTaskPhaseStringsAndJSON(t *testing.T) {
	phases := []TaskPhase{
		PhaseInitialRecon,
		PhaseEnum,
		PhaseExploit,
		PhasePost,
		PhaseReport,
		PhaseComplete,
	}
	expected := []string{"initial-recon", "enum", "exploit", "post", "report", "complete"}

	for i, p := range phases {
		if p.String() != expected[i] {
			t.Errorf("phase %d String() = %q, want %q", p, p.String(), expected[i])
		}
		data, err := p.MarshalJSON()
		if err != nil {
			t.Fatalf("MarshalJSON(%v) error: %v", p, err)
		}
		if string(data) != `"`+expected[i]+`"` {
			t.Errorf("MarshalJSON(%v) = %s, want %q", p, string(data), `"`+expected[i]+`"`)
		}
	}
}

func TestPhaseStateLoopAndProgression(t *testing.T) {
	reconRecipe := recipes.Recipe{
		ID: "recon-scan",
		Match: recipes.Match{
			GoalType:  []string{"recon"},
			AssetType: []string{"domain"},
		},
		Steps: []recipes.Step{
			{
				Tool: "mock-tool",
			},
		},
	}

	enumRecipe := recipes.Recipe{
		ID: "enum-ports",
		Match: recipes.Match{
			GoalType:   []string{"enum"},
			AssetType:  []string{"domain"},
			PriorState: []string{"target-authorization-confirmed"},
		},
		Steps: []recipes.Step{
			{
				Tool: "mock-tool",
			},
		},
	}

	exploitRecipe := recipes.Recipe{
		ID: "exploit-web",
		Match: recipes.Match{
			GoalType:  []string{"exploit"},
			AssetType: []string{"domain"},
		},
		Steps: []recipes.Step{
			{
				Tool: "mock-tool",
			},
		},
	}

	postRecipe := recipes.Recipe{
		ID: "post-privesc",
		Match: recipes.Match{
			GoalType:   []string{"post"},
			AssetType:  []string{"domain"},
			PriorState: []string{"foothold-established"},
		},
		Steps: []recipes.Step{
			{
				Tool: "mock-tool",
			},
		},
	}

	recipeSet := recipes.NewSet(reconRecipe, enumRecipe, exploitRecipe, postRecipe)
	invoker := &fakeInvoker{}
	transport := &fakeTransport{}

	cfg := DefaultPhaseConfig()
	pm := NewPhaseMachine(recipeSet, invoker, transport, cfg)
	pm.SetVars(map[string]any{
		"asset_types": []string{"domain"},
	})

	exploitVisited := false
	reportVisited := false

	pm.SetOnCheckpoint(func(ctx context.Context, state PhaseState, findings []Finding) (CheckpointDecision, error) {
		switch state.Phase {
		case PhaseExploit:
			if !exploitVisited {
				exploitVisited = true
				// Inject foothold finding to unlock post-exploitation recipes
				pm.mu.Lock()
				pm.findings = append(pm.findings, Finding{
					Type:        "foothold",
					Subject:     "root-shell",
					Evidence:    "uid=0(root)",
					Confidence:  "observed",
					Source:      "exploit-web",
					DiscoveredAt: time.Now(),
				})
				pm.mu.Unlock()
				return CheckpointDecision{
					Action:     "continue",
					NextRecipe: "exploit-web",
				}, nil
			}
			return CheckpointDecision{
				Action: "advance",
			}, nil
		case PhaseReport:
			reportVisited = true
			return CheckpointDecision{
				Action: "advance",
			}, nil
		default:
			return CheckpointDecision{Action: "advance"}, nil
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := pm.Run(ctx); err != nil {
		t.Fatalf("PhaseMachine.Run failed: %v", err)
	}

	finalState := pm.State()
	if finalState.Phase != PhaseComplete {
		t.Fatalf("final phase = %v, want PhaseComplete", finalState.Phase)
	}

	if !exploitVisited {
		t.Fatal("exploit checkpoint was never visited")
	}
	if !reportVisited {
		t.Fatal("report checkpoint was never visited")
	}

	findings := pm.Findings()
	hasFoothold := false
	for _, f := range findings {
		if f.Type == "foothold" {
			hasFoothold = true
			break
		}
	}
	if !hasFoothold {
		t.Fatal("expected foothold finding in final state")
	}
}

func TestPhaseMachineMaxLoops(t *testing.T) {
	// A recipe with no steps that matches repeatedly
	loopRecipe := recipes.Recipe{
		ID: "recon-loop",
		Match: recipes.Match{
			GoalType:  []string{"recon"},
			AssetType: []string{"*"},
		},
	}

	recipeSet := recipes.NewSet(loopRecipe)
	invoker := &fakeInvoker{}
	transport := &fakeTransport{}

	cfg := PhaseConfig{
		MaxLoops:   2,
		LLMEnabled: false,
	}

	pm := NewPhaseMachine(recipeSet, invoker, transport, cfg)
	pm.SetVars(map[string]any{
		"asset_types": []string{"domain"},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if err := pm.Run(ctx); err != nil {
		t.Fatalf("PhaseMachine.Run with MaxLoops failed: %v", err)
	}

	if pm.State().Phase != PhaseComplete {
		t.Fatalf("expected state PhaseComplete after loops exhausted, got %v", pm.State().Phase)
	}
}

func TestPhaseMachineSkipToPhase(t *testing.T) {
	recipeSet := recipes.NewSet()
	invoker := &fakeInvoker{}
	transport := &fakeTransport{}

	pm := NewPhaseMachine(recipeSet, invoker, transport, DefaultPhaseConfig())

	// Test direct advanceToPhase
	ctx := context.Background()
	done, err := pm.advanceToPhase(ctx, PhaseReport)
	if err != nil {
		t.Fatalf("advanceToPhase failed: %v", err)
	}
	if done {
		t.Fatal("advanceToPhase returned done = true prematurely")
	}
	if pm.State().Phase != PhaseReport {
		t.Fatalf("phase = %v, want PhaseReport", pm.State().Phase)
	}
}

func TestBuildPriorStateFromFindings(t *testing.T) {
	pm := NewPhaseMachine(nil, nil, nil, DefaultPhaseConfig())
	pm.mu.Lock()
	pm.findings = []Finding{
		{Type: "os", Subject: "Ubuntu Linux 22.04"},
		{Type: "foothold", Subject: "webshell"},
		{Type: "credential", Subject: "admin-hash"},
	}
	pm.mu.Unlock()

	pm.mu.RLock()
	prior := pm.buildPriorStateLocked()
	pm.mu.RUnlock()

	priorMap := make(map[string]bool)
	for _, p := range prior {
		priorMap[p] = true
	}

	for _, expected := range []string{
		"target-authorization-confirmed",
		"os-linux",
		"foothold-established",
		"credentials-obtained",
	} {
		if !priorMap[expected] {
			t.Errorf("expected prior state %q missing from %v", expected, prior)
		}
	}
}
