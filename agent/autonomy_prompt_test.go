package agent

import (
	"strings"
	"testing"

	"forge/db"
)

func TestAutonomyFrameCarriesHypothesisProtocol(t *testing.T) {
	frame := autonomyFrame("enumerate the target HTTP service")
	for _, marker := range []string{"minimal context", "assumptions", "how each could fail", "verification step", "fallback", "enumerate the target HTTP service"} {
		if !strings.Contains(frame, marker) {
			t.Errorf("frame missing %q", marker)
		}
	}
}

func TestPlannerSystemIncludesAutonomyFrame(t *testing.T) {
	sys := plannerSystem("recon example.com", t.TempDir(), t.TempDir())
	if !strings.Contains(sys, "minimal context") || !strings.Contains(sys, "recon example.com") {
		t.Fatal("planner prompt missing autonomy frame")
	}
}

func TestIntentTaskIncludesAutonomyFrame(t *testing.T) {
	task := renderIntentTask(&db.Node{ID: 7, Payload: []byte(`{"objective":"probe /login"}`)})
	if !strings.Contains(task, "falsifiable assumptions") || !strings.Contains(task, "probe /login") {
		t.Fatalf("intent task missing autonomy frame: %s", task[:min(200, len(task))])
	}
}
