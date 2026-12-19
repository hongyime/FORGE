package agentcore

import (
	"testing"

	"forge/internal/norma/tool"
)

func TestTransformToolCoversSessionInjectedTools(t *testing.T) {
	seen := map[string]bool{}
	s := NewSession(Options{
		Tools:          []tool.CoreTool{tool.NewRead()},
		EnableWebFetch: true,
		TransformTool: func(t tool.CoreTool) tool.CoreTool {
			seen[t.Name()] = true
			return t
		},
	})
	defer s.Close()
	for _, name := range []string{"Read", "WebFetch", "TaskOutput"} {
		if !seen[name] {
			t.Fatalf("TransformTool did not receive session-injected %s", name)
		}
	}
}
