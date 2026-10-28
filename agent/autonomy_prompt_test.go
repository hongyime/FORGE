package agent

import (
	"strings"
	"testing"

	"forge/db"
)

func TestAutonomyFrameCarriesHypothesisProtocol(t *testing.T) {
	frame := autonomyFrame("enumerate the target HTTP service")
	for _, marker := range []string{"最小上下文", "假设", "反方", "验证步骤", "回退", "enumerate the target HTTP service"} {
		if !strings.Contains(frame, marker) {
			t.Errorf("frame missing %q", marker)
		}
	}
}

func TestPlannerSystemIncludesAutonomyFrame(t *testing.T) {
	sys := plannerSystem("recon example.com", t.TempDir(), t.TempDir())
	if !strings.Contains(sys, "最小上下文") || !strings.Contains(sys, "recon example.com") {
		t.Fatal("planner prompt missing autonomy frame")
	}
}

func TestIntentTaskIncludesAutonomyFrame(t *testing.T) {
	task := renderIntentTask(&db.Node{ID: 7, Payload: []byte(`{"objective":"probe /login"}`)})
	if !strings.Contains(task, "可证伪") || !strings.Contains(task, "probe /login") {
		t.Fatalf("intent task missing autonomy frame: %s", task[:min(200, len(task))])
	}
}
