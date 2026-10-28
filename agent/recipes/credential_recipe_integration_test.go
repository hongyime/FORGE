package recipes

// Integration coverage for the seeded credential-discovery-baseline recipe.
//
// These tests run the recipe's real shell steps through a small bash-backed
// ToolInvoker against a stubbed $HOME, so the recipe's promise ("only names,
// sizes and SHA-256 leave the host") is proven on the real surface instead of
// being asserted from the YAML text. Stubs: the tool seam is a fake, the target
// filesystem is a temp HOME.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// bashInvoker is the fake half: it never touches a real tool assembly, it just
// runs the recipe's command with HOME pointed at the stub target's home.
type bashInvoker struct {
	home string
	bash string
}

func (b *bashInvoker) Call(ctx context.Context, tool string, params map[string]any) (string, error) {
	if tool != "bash" {
		return "", nil
	}
	cmd, _ := params["command"].(string)
	if handoff, _ := params["handoff"].(string); handoff != "" || cmd == "" {
		return "", nil
	}
	return b.exec(ctx, cmd)
}

// Run is the target transport for this test: the stub target is a temp HOME on
// the same filesystem, so a recipe marked transport: target still runs here.
func (b *bashInvoker) Run(ctx context.Context, command string) (string, error) {
	return b.exec(ctx, command)
}

func (b *bashInvoker) exec(ctx context.Context, cmd string) (string, error) {
	c := exec.CommandContext(ctx, b.bash, "-lc", cmd)
	c.Env = append(os.Environ(), "HOME="+b.home)
	out, err := c.CombinedOutput()
	return string(out), err
}

// gitBash finds a POSIX shell that maps Windows paths and honours HOME. On this
// host `bash` on PATH is WSL, whose filesystem view cannot see the stub HOME, so
// the Git Bash installation is preferred and the test skips when it is absent.
func gitBash(t *testing.T) string {
	t.Helper()
	for _, p := range []string{
		`C:\Program Files\Git\bin\bash.exe`,
		`C:\Program Files\Git\usr\bin\bash.exe`,
	} {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("bash"); err == nil {
		return p
	}
	t.Skip("no POSIX bash available for the recipe integration test")
	return ""
}

func loadSeededRecipe(t *testing.T, id string) Recipe {
	t.Helper()
	sets, err := Scan(filepath.Join("..", "..", "skills"))
	if err != nil {
		t.Fatalf("scan seeded skills: %v", err)
	}
	for _, set := range sets {
		for _, r := range set.Recipes() {
			if r.ID == id {
				return r
			}
		}
	}
	t.Fatalf("seeded recipe %q not found", id)
	return Recipe{}
}

// stubTargetHome writes a fake compromised host home full of credential-bearing
// files with unique secret values we can search for in the recipe output.
func stubTargetHome(t *testing.T) (home string, secrets []string) {
	t.Helper()
	home = t.TempDir()
	secrets = []string{
		"AKIAIOSFODNN7EXAMPLE-SECRETVALUE",
		"ghp_stubTOKENdoNotLeak1234567890",
		"npm_stubToken_do_not_leak_abcdef",
		"sk-live-stub-do-not-leak-000111",
	}
	write := func(rel, body string) {
		full := filepath.Join(home, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(".aws/credentials", "[default]\naws_access_key_id = "+secrets[0]+"\naws_secret_access_key = "+secrets[0]+"\n")
	write(".config/gh/hosts.yml", "github.com:\n  oauth_token: "+secrets[1]+"\n")
	write(".npmrc", "//registry.npmjs.org/:_authToken="+secrets[2]+"\n")
	write(".codex/auth.json", "{\"OPENAI_API_KEY\":\""+secrets[3]+"\"}\n")
	write(".claude.json", "{\"oauthAccount\":\""+secrets[3]+"\"}\n")
	// A browser store path that the operator layer also covers on Linux.
	if err := os.MkdirAll(filepath.Join(home, ".config", "google-chrome", "Default"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".config", "google-chrome", "Default", "Login Data"), []byte("sqlite-stub-"+secrets[0]), 0o600); err != nil {
		t.Fatal(err)
	}
	return home, secrets
}

var sha256Line = regexp.MustCompile(`^[^ ]+ [0-9a-f]{64} [0-9]+$`)

func TestCredentialDiscoveryRecipeDiscoversHostStores(t *testing.T) {
	bashPath := gitBash(t)
	recipe := loadSeededRecipe(t, "credential-discovery-baseline")
	home, secrets := stubTargetHome(t)

	inv := &bashInvoker{home: home, bash: bashPath}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	res, err := RunWithTransport(ctx, inv, inv, recipe, map[string]any{"host": "stub-target", "task_id": "42", "goal": "post"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.LLMCalls != 0 {
		t.Fatalf("LLM calls = %d, want 0 before the handoff", res.LLMCalls)
	}
	if !res.Handoff {
		t.Fatal("recipe must end in a planner handoff")
	}

	var combined strings.Builder
	for _, step := range res.Steps {
		combined.WriteString(step.Output)
		combined.WriteString("\n")
	}
	out := combined.String()

	if matched := sha256Line.MatchString(strings.TrimSpace(out)); !matched {
		t.Logf("output was:\n%s", out)
	}
	for _, want := range []string{"cli_configs=", "env_files=", "browser_stores=", "artifacts", "sha256"} {
		if !strings.Contains(out, want) {
			t.Errorf("recipe output missing %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "cli_configs=0") {
		t.Errorf("stub CLI configs were not discovered\n%s", out)
	}
	if strings.Contains(out, "env_files=0") {
		t.Errorf("stub env/token files were not discovered\n%s", out)
	}
	if strings.Contains(out, "browser_stores=0") {
		t.Errorf("stub browser store was not discovered\n%s", out)
	}

	for _, secret := range secrets {
		if strings.Contains(out, secret) {
			t.Fatalf("recipe output leaked a secret value (%q)\n%s", secret, out)
		}
	}

	hashed := 0
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "source ") || strings.Contains(line, "=") || strings.Contains(line, "artifacts") {
			continue
		}
		if sha256Line.MatchString(line) {
			hashed++
		}
	}
	if hashed == 0 {
		t.Fatalf("no name+sha256+size lines found\n%s", out)
	}
}

func TestCredentialDiscoveryRecipeCopesWithEmptyHome(t *testing.T) {
	bashPath := gitBash(t)
	recipe := loadSeededRecipe(t, "credential-discovery-baseline")
	empty := t.TempDir()
	inv := &bashInvoker{home: empty, bash: bashPath}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	res, err := RunWithTransport(ctx, inv, inv, recipe, map[string]any{"host": "empty-target", "task_id": "43", "goal": "post"})
	if err != nil {
		t.Fatalf("Run on empty home: %v", err)
	}
	for _, step := range res.Steps {
		if step.Tool != "bash" || step.Output == "" {
			continue
		}
		if strings.Contains(step.Output, "No such file") && !strings.Contains(step.Output, "cli_configs=") {
			continue
		}
	}
	if !res.Handoff {
		t.Fatal("recipe must still hand off when the host has no credential stores")
	}
}
