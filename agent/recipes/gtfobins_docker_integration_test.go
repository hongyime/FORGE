package recipes

import (
	"context"
	"os/exec"
	"runtime"
	"testing"
	"time"
)

const dockerRecipeTestImage = "alpine:3.20"

type isolatedDockerTransport struct{}

func (isolatedDockerTransport) Run(ctx context.Context, command string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "--network=none", "--read-only",
		"--cap-drop=ALL", "--user", "65534:65534", "--tmpfs", "/tmp:mode=1777",
		dockerRecipeTestImage, "sh", "-c", command)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestGTFOBinsDockerDiscoveryInIsolatedContainer runs only read-only discovery
// steps in a disposable, unprivileged container; handoff steps never execute.
func TestGTFOBinsDockerDiscoveryInIsolatedContainer(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Docker fixture requires Linux")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("Docker is not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "docker", "image", "inspect", dockerRecipeTestImage).Run(); err != nil {
		t.Skipf("Docker image %s is unavailable: %v", dockerRecipeTestImage, err)
	}

	set := linuxPrivescSet(t)
	for _, id := range []string{"gtfobins-docker-sudo", "linux-capabilities"} {
		t.Run(id, func(t *testing.T) {
			subCtx, subCancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer subCancel()
			r := mustRecipe(t, set, id)
			res, err := RunWithTransport(subCtx, &recordingInvoker{}, isolatedDockerTransport{}, r, map[string]any{"host": "fixture"})
			if err != nil {
				t.Fatalf("RunWithTransport: %v", err)
			}
			if !res.Handoff || res.LLMCalls != 0 {
				t.Fatalf("handoff=%v llm_calls=%d, want true/0", res.Handoff, res.LLMCalls)
			}
		})
	}
}
