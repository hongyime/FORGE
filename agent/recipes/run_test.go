package recipes

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func boolPtr(v bool) *bool { return &v }

const twoStepYAML = `id: fixture-two-step
match:
  goal_type: recon
  asset_type: [web, service]
  prior_state: [has_url, has_service]
notes: "Two-step fixture for {host} with {unused}"
steps:
  - tool: bash
    params: {command: 'echo one {host}'}
    needs_llm: false
    timeout_seconds: 5
    continue_on_error: false
  - tool: http
    params: {url: 'https://{host}/', method: GET}
    needs_llm: false
    timeout_seconds: 5
    continue_on_error: true
`

func TestRunTwoStepsInOrderNoLLM(t *testing.T) {
	dir := t.TempDir()
	writeRecipeFile(t, dir, "r.yaml", twoStepYAML)
	set, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := set.Recipes()[0]
	fake := &fakeInvoker{}
	res, err := Run(context.Background(), fake, r, map[string]any{"host": "target.example", "unused": "x"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.LLMCalls != 0 || len(res.Steps) != 2 {
		t.Fatalf("llm_calls=%d steps=%d, want 0/2", res.LLMCalls, len(res.Steps))
	}
	if fake.order[0] != "bash" || fake.order[1] != "http" {
		t.Fatalf("call order = %v, want [bash http]", fake.order)
	}
	if res.Steps[0].Output != "out-bash" || res.Steps[1].Output != "out-http" {
		t.Fatalf("outputs = %q/%q", res.Steps[0].Output, res.Steps[1].Output)
	}
	if got := fake.params[0]["command"]; got != "echo one target.example" {
		t.Fatalf("substitution: command=%v", got)
	}
	if got := fake.params[1]["url"]; got != "https://target.example/" {
		t.Fatalf("substitution: url=%v", got)
	}
}

func TestRunAbortsOnFailureWithoutLaterSteps(t *testing.T) {
	dir := t.TempDir()
	writeRecipeFile(t, dir, "r.yaml", twoStepYAML)
	set, _ := LoadDir(dir)
	fake := &fakeInvoker{failAt: "bash"}
	res, err := Run(context.Background(), fake, set.Recipes()[0], map[string]any{"host": "h"})
	if err == nil {
		t.Fatal("Run returned nil error for a failing step")
	}
	if len(fake.order) != 1 || fake.order[0] != "bash" {
		t.Fatalf("calls=%v, want only bash (later steps must never run)", fake.order)
	}
	if len(res.Steps) != 1 || res.Steps[0].OK || res.Steps[0].Error == "" {
		t.Fatalf("steps=%+v, want one failed record", res.Steps)
	}
	if !errors.Is(res.Err, err) {
		t.Fatalf("res.Err=%v, want the abort error", res.Err)
	}
	t.Logf("calls=%v steps=%d err=%q", fake.order, len(res.Steps), err)
}

func TestRunNeedsLLMHandsOffBeforeExecuting(t *testing.T) {
	r := Recipe{ID: "handoff", Steps: []Step{
		{Tool: "bash", Params: map[string]any{"command": "echo a"}, NeedsLLM: boolPtr(false), TimeoutSeconds: 5},
		{Tool: "bash", Params: map[string]any{"objective": "decide {host}"}, NeedsLLM: boolPtr(true), TimeoutSeconds: 5},
		{Tool: "bash", Params: map[string]any{"command": "echo c"}, NeedsLLM: boolPtr(false), TimeoutSeconds: 5},
	}}
	fake := &fakeInvoker{}
	res, err := Run(context.Background(), fake, r, map[string]any{"host": "h"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Handoff || res.StepIndex != 1 {
		t.Fatalf("handoff=%v step=%d, want true/1", res.Handoff, res.StepIndex)
	}
	if res.HandoffReason != "decide h" {
		t.Fatalf("handoff reason=%q", res.HandoffReason)
	}
	if len(fake.order) != 1 || len(res.Steps) != 1 {
		t.Fatalf("executed=%v steps=%d, want only step 0", fake.order, len(res.Steps))
	}
}

func TestRunMissingVarFailsBeforeAnyCall(t *testing.T) {
	r := Recipe{ID: "missing", Steps: []Step{
		{Tool: "bash", Params: map[string]any{"command": "echo {host}"}, NeedsLLM: boolPtr(false), TimeoutSeconds: 5},
	}}
	fake := &fakeInvoker{}
	_, err := Run(context.Background(), fake, r, map[string]any{})
	if err == nil || !strings.Contains(err.Error(), `missing var "host"`) {
		t.Fatalf("err=%v, want missing var", err)
	}
	if len(fake.order) != 0 {
		t.Fatalf("calls=%v, want none", fake.order)
	}
	t.Logf("calls=%d err=%q", len(fake.order), err)
}

func TestRunShellQuotesURLSubstitution(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "injected")
	url := "https://target.example/; touch " + marker
	r := Recipe{ID: "quoted-url", Steps: []Step{
		{Tool: "bash", Params: map[string]any{"command": "printf '%s' {url}/FUZZ"}, NeedsLLM: boolPtr(false), TimeoutSeconds: 5},
	}}
	inv := &shellInvoker{}
	res, err := Run(context.Background(), inv, r, map[string]any{"url": url})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Steps) != 1 || res.Steps[0].Output != url+"/FUZZ" {
		t.Fatalf("steps=%+v, want URL preserved as one shell argument", res.Steps)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("shell injection created %q: %v", marker, err)
	}
}

func TestRecipeStepMissingBinaryIsError(t *testing.T) {
	r := Recipe{ID: "missing-binary", Steps: []Step{
		{Tool: "bash", Params: map[string]any{"command": "nuclei -silent"}, NeedsLLM: boolPtr(false), TimeoutSeconds: 5},
	}}
	fake := &fakeInvoker{out: "bash: line 1: nuclei: command not found"}
	res, err := Run(context.Background(), fake, r, nil)
	if err == nil {
		t.Fatal("missing binary reported success")
	}
	if len(res.Steps) != 1 || res.Steps[0].OK {
		t.Fatalf("steps=%+v, want one failed record", res.Steps)
	}
	name, ok := BinaryMissingName(res.Steps[0])
	if !ok || name != "nuclei" {
		t.Fatalf("binary=%q ok=%v, want nuclei: %+v", name, ok, res.Steps[0])
	}
	if len(fake.order) != 1 {
		t.Fatalf("calls=%v, want one step", fake.order)
	}
	t.Logf("step=%+v err=%q", res.Steps[0], err)
}

func TestRunCancellationAbortsPromptly(t *testing.T) {
	r := Recipe{ID: "cancel", Steps: []Step{
		{Tool: "sleepy", Params: map[string]any{"n": 1}, NeedsLLM: boolPtr(false), TimeoutSeconds: 600},
	}}
	started := make(chan struct{})
	fake := &fakeInvoker{started: started, block: true}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-started
		cancel()
	}()
	begin := time.Now()
	res, err := Run(ctx, fake, r, nil)
	elapsed := time.Since(begin)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v, want context.Canceled", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("cancellation took %s, want <2s", elapsed)
	}
	if !fake.sawCancelled {
		t.Fatal("invoker did not observe a cancelled context")
	}
	if len(res.Steps) != 1 || !strings.Contains(res.Steps[0].Error, "canceled") {
		t.Fatalf("steps=%+v, want a recorded cancellation", res.Steps)
	}
	t.Logf("elapsed=%s saw_cancelled=%v err=%q", elapsed, fake.sawCancelled, err)
}

func TestRunBoundsOutput(t *testing.T) {
	r := Recipe{ID: "big", Steps: []Step{
		{Tool: "big", Params: map[string]any{"n": 1}, NeedsLLM: boolPtr(false), TimeoutSeconds: 5},
	}}
	fake := &fakeInvoker{bigOutput: strings.Repeat("x", MaxOutputBytes*2)}
	res, err := Run(context.Background(), fake, r, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Steps[0].Output) > MaxOutputBytes+100 {
		t.Fatalf("output %d bytes exceeds bound", len(res.Steps[0].Output))
	}
	if !strings.Contains(res.Steps[0].Output, "bytes truncated") {
		t.Fatal("bounded output is missing the truncation marker")
	}
}

func TestRunTargetStepWithoutTransportFailsClosed(t *testing.T) {
	r := Recipe{ID: "target-needs-transport", Steps: []Step{
		{Tool: "bash", Params: map[string]any{"command": "echo local"}, NeedsLLM: boolPtr(false), TimeoutSeconds: 5},
		{Tool: "bash", Params: map[string]any{"command": "id"}, NeedsLLM: boolPtr(false), TimeoutSeconds: 5, Transport: TransportTarget},
	}}
	fake := &fakeInvoker{}
	res, err := Run(context.Background(), fake, r, nil)
	if err == nil || !strings.Contains(err.Error(), "recipe step 2 requires a target transport") {
		t.Fatalf("err=%v, want a fail-closed target transport error", err)
	}
	if len(fake.order) != 0 {
		t.Fatalf("calls=%v, want none: the run must fail before any step", fake.order)
	}
	if len(res.Steps) != 0 || res.Handoff {
		t.Fatalf("res=%+v, want no executed steps and no handoff", res)
	}
	t.Logf("err=%q calls=%d", err, len(fake.order))
}

func TestRunLocalAndProxyStepsStillRunWithoutTransport(t *testing.T) {
	r := Recipe{ID: "local-only", Steps: []Step{
		{Tool: "bash", Params: map[string]any{"command": "echo one"}, NeedsLLM: boolPtr(false), TimeoutSeconds: 5, Transport: TransportLocal},
		{Tool: "bash", Params: map[string]any{"command": "echo two"}, NeedsLLM: boolPtr(false), TimeoutSeconds: 5, Transport: TransportProxy},
	}}
	fake := &fakeInvoker{}
	res, err := Run(context.Background(), fake, r, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(fake.order) != 2 || len(res.Steps) != 2 {
		t.Fatalf("calls=%v steps=%d, want both steps", fake.order, len(res.Steps))
	}
}

func TestRunTargetStepUsesTransportNotInvoker(t *testing.T) {
	r := Recipe{ID: "target", Steps: []Step{
		{Tool: "bash", Params: map[string]any{"command": "id"}, NeedsLLM: boolPtr(false), TimeoutSeconds: 5, Transport: TransportTarget},
	}}
	fake := &fakeInvoker{}
	transport := &fakeTransport{out: "target-out"}
	res, err := RunWithTransport(context.Background(), fake, transport, r, nil)
	if err != nil {
		t.Fatalf("RunWithTransport: %v", err)
	}
	if len(fake.order) != 0 {
		t.Fatalf("invoker calls=%v, want none: target steps must not run locally", fake.order)
	}
	if len(transport.commands) != 1 || transport.commands[0] != "id" {
		t.Fatalf("transport commands=%v, want [id]", transport.commands)
	}
	if len(res.Steps) != 1 || res.Steps[0].Output != "target-out" || !res.Steps[0].OK {
		t.Fatalf("steps=%+v, want the target transport output", res.Steps)
	}
}

type fakeTransport struct {
	out      string
	commands []string
}

type shellInvoker struct{}

func (*shellInvoker) Call(_ context.Context, _ string, params map[string]any) (string, error) {
	command, _ := params["command"].(string)
	out, err := exec.Command("bash", "-c", command).CombinedOutput()
	return string(out), err
}

func (f *fakeTransport) Run(_ context.Context, command string) (string, error) {
	f.commands = append(f.commands, command)
	return f.out, nil
}

type fakeInvoker struct {
	order        []string
	params       []map[string]any
	failAt       string
	out          string
	bigOutput    string
	started      chan struct{}
	block        bool
	sawCancelled bool
}

func (f *fakeInvoker) Call(ctx context.Context, tool string, params map[string]any) (string, error) {
	f.order = append(f.order, tool)
	f.params = append(f.params, params)
	if f.block {
		if f.started != nil {
			close(f.started)
		}
		<-ctx.Done()
		f.sawCancelled = true
		return "", ctx.Err()
	}
	if f.failAt == tool {
		return "", errors.New("boom")
	}
	if f.out != "" {
		return f.out, nil
	}
	if f.bigOutput != "" {
		return f.bigOutput, nil
	}
	return "out-" + tool, nil
}

func TestRunContinueOnErrorProceeds(t *testing.T) {
	r := Recipe{ID: "continue", Steps: []Step{
		{Tool: "fail", Params: map[string]any{"n": 1}, NeedsLLM: boolPtr(false), TimeoutSeconds: 5, ContinueOnError: true},
		{Tool: "ok", Params: map[string]any{"n": 2}, NeedsLLM: boolPtr(false), TimeoutSeconds: 5},
	}}
	fake := &fakeInvoker{failAt: "fail"}
	res, err := Run(context.Background(), fake, r, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(fake.order) != 2 || fake.order[1] != "ok" {
		t.Fatalf("calls=%v, want both steps with continue_on_error", fake.order)
	}
	if len(res.Steps) != 2 || res.Steps[0].OK || !res.Steps[1].OK {
		t.Fatalf("steps=%+v, want failed+ok", res.Steps)
	}
	t.Logf("calls=%v step1_ok=%v step2_ok=%v", fake.order, res.Steps[0].OK, res.Steps[1].OK)
}
