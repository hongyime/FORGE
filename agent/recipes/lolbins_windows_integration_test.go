package recipes

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

type windowsSSHTransport struct {
	target string
}

func (w windowsSSHTransport) Run(ctx context.Context, command string) (string, error) {
	// Invoke command inside Windows runner via Git Bash seam.
	// We prepend timeout 3 to prevent Windows GUI dialogs (cmstp, msiexec, regsvr32) from blocking indefinitely.
	escaped := strings.ReplaceAll(command, `"`, `\"`)
	wrapped := fmt.Sprintf("timeout 3 %s", escaped)
	cmd := exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=5",
		w.target, `"C:\Program Files\Git\bin\bash.exe" -c "`+wrapped+`"`)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return string(out), ctx.Err()
	}
	return string(out), err
}

// TestLOLBinsWindowsDiscoveryOverSSH runs read-only discovery steps for all
// 15 LOLBins recipes against an attached Windows runner over SSH.
func TestLOLBinsWindowsDiscoveryOverSSH(t *testing.T) {
	target := os.Getenv("FORGE_WINDOWS_SSH_TARGET")
	if target == "" {
		target = "bryan@100.87.34.38"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	probe := exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=2", target, "echo OK")
	if err := probe.Run(); err != nil {
		t.Skipf("Windows runner %s is not reachable over SSH: %v", target, err)
	}

	sets := packSets(t)
	set := sets["lolbins-recipes"]
	if set == nil {
		t.Fatal("lolbins-recipes pack missing")
	}

	for _, r := range set.Recipes() {
		t.Run(r.ID, func(t *testing.T) {
			// Allow SSH setup and the bounded remote command to complete under
			// normal runner load; the transport still caps the command at 3s.
			testCtx, testCancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer testCancel()
			res, err := RunWithTransport(testCtx, &recordingInvoker{}, windowsSSHTransport{target: target}, r, map[string]any{"host": "prawn-t14"})
			if err != nil {
				t.Fatalf("RunWithTransport: %v", err)
			}
			if !res.Handoff || res.LLMCalls != 0 {
				t.Fatalf("handoff=%v llm_calls=%d, want true/0", res.Handoff, res.LLMCalls)
			}
		})
	}
}
