package server

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"forge/agent/recipes"
)

// awsAttackRecipeIDs is the whole Phase 4A contract: credential harvest,
// privilege escalation, data access, persistence and CloudTrail tampering.
var awsAttackRecipeIDs = []string{
	"aws-cred-local", "aws-cred-imds", "aws-cred-container", "aws-cred-lambda",
	"aws-privesc-passrole", "aws-privesc-policy-version", "aws-privesc-attach-policy",
	"aws-privesc-create-key", "aws-privesc-assume-role", "aws-privesc-trust-backdoor",
	"aws-data-s3-object", "aws-data-secrets", "aws-data-s3-public",
	"aws-data-rds-snapshot-share", "aws-data-ebs-snapshot-share", "aws-data-rds-public",
	"aws-persist-access-key", "aws-persist-oidc-provider", "aws-persist-lambda",
	"aws-persist-eventbridge",
	"aws-tamper-stop-logging", "aws-tamper-delete-trail", "aws-tamper-event-selectors",
}

// awsAttackNoise pins the plan's N column per group: harvest N1, reads N2,
// persistence/exposure N4, privesc/tamper N5.
var awsAttackNoise = map[string]int{
	"aws-cred-local": 1, "aws-cred-imds": 1, "aws-cred-container": 1, "aws-cred-lambda": 1,
	"aws-privesc-passrole": 5, "aws-privesc-policy-version": 5, "aws-privesc-attach-policy": 5,
	"aws-privesc-create-key": 5, "aws-privesc-assume-role": 5, "aws-privesc-trust-backdoor": 5,
	"aws-data-s3-object": 2, "aws-data-secrets": 2, "aws-data-s3-public": 4,
	"aws-data-rds-snapshot-share": 4, "aws-data-ebs-snapshot-share": 4, "aws-data-rds-public": 4,
	"aws-persist-access-key": 4, "aws-persist-oidc-provider": 4, "aws-persist-lambda": 4,
	"aws-persist-eventbridge": 4,
	"aws-tamper-stop-logging": 5, "aws-tamper-delete-trail": 5, "aws-tamper-event-selectors": 5,
}

var awsAttackTamperIDs = []string{
	"aws-tamper-stop-logging", "aws-tamper-delete-trail", "aws-tamper-event-selectors",
}

var awsAttackDestructiveIDs = []string{
	"aws-data-s3-public", "aws-data-rds-snapshot-share",
	"aws-data-ebs-snapshot-share", "aws-data-rds-public",
}

var awsAttackTamperMutation = map[string]string{
	"aws-tamper-stop-logging":    "cloudtrail stop-logging",
	"aws-tamper-delete-trail":    "cloudtrail delete-trail",
	"aws-tamper-event-selectors": "cloudtrail put-event-selectors",
}

var awsAttackDestructiveMutation = map[string]string{
	"aws-data-s3-public":          "s3api put-bucket-acl",
	"aws-data-rds-snapshot-share": "rds modify-db-snapshot-attribute",
	"aws-data-ebs-snapshot-share": "ec2 modify-snapshot-attribute",
	"aws-data-rds-public":         "rds modify-db-instance",
}

func loadAWSAttackRecipes(t *testing.T) *recipes.Set {
	t.Helper()
	root := skillsDir()
	if root == "" {
		t.Skip("skills root not found")
	}
	set, err := recipes.LoadSkill(root, "cloud-recipes-aws")
	if err != nil {
		t.Fatalf("load cloud-recipes-aws: %v", err)
	}
	return set
}

func awsAttackRecipe(t *testing.T, set *recipes.Set, id string) recipes.Recipe {
	t.Helper()
	for _, r := range set.Recipes() {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("recipe %q not found in cloud-recipes-aws", id)
	return recipes.Recipe{}
}

func awsAttackCommand(t *testing.T, step recipes.Step) string {
	t.Helper()
	cmd, _ := step.Params["command"].(string)
	return cmd
}

// awsAttackExec is a real bash transport with a fake aws CLI on PATH, so a
// gate-off run proves no provider command executes rather than only proving the
// command text contains a gate check.
type awsAttackExec struct{ env []string }

func (a *awsAttackExec) Call(ctx context.Context, _ string, params map[string]any) (string, error) {
	cmd, _ := params["command"].(string)
	return a.run(ctx, cmd)
}

func (a *awsAttackExec) Run(ctx context.Context, command string) (string, error) {
	return a.run(ctx, command)
}

func (a *awsAttackExec) run(ctx context.Context, command string) (string, error) {
	c := exec.CommandContext(ctx, "bash", "-c", command)
	c.Env = a.env
	out, err := c.CombinedOutput()
	return string(out), err
}

// awsAttackEnv builds an isolated HOME and a fake aws CLI that records every
// invocation to a file. The fake returns stable identities for discovery so the
// gate-on path reaches its mutation.
func awsAttackEnv(t *testing.T) (env []string, callsFile, home string) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	home = filepath.Join(dir, "home")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	callsFile = filepath.Join(dir, "aws-calls")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$FORGE_FAKE_AWS_CALLS"
case "$1 $2" in
  "sts get-caller-identity") echo "123456789012";;
  "iam get-user") echo "forge-user";;
  "iam list-access-keys") echo "forge-key";;
  "iam list-attached-user-policies") echo "forge-attached";;
  "iam list-instance-profiles") echo "forge-profile";;
  "iam list-roles") printf 'forge-role\tarn:aws:iam::123456789012:role/forge-role\n';;
  "iam list-policies") echo "forge-policy";;
  "iam get-role") echo '{"Version":"2012-10-17"}';;
  "iam list-open-id-connect-providers") echo "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com";;
  "lambda list-functions") echo "forge-function";;
  "lambda get-policy") echo '{"Version":"2012-10-17"}';;
  "events list-rules") echo "forge-rule";;
  "s3api list-buckets") echo "forge-bucket";;
  "s3api get-bucket-acl") echo "http://acs.amazonaws.com/groups/global/AllUsers";;
  "s3 ls") echo "2024-01-01 file.txt";;
  "secretsmanager list-secrets") echo "forge-secret";;
  "ssm describe-parameters") echo "forge-param";;
  "rds describe-db-snapshots") echo "forge-rds-snapshot";;
  "rds describe-db-snapshot-attributes") echo "all";;
  "rds describe-db-instances") echo "forge-db";;
  "ec2 describe-snapshots") echo "snap-0forge";;
  "ec2 describe-snapshot-attribute") echo "all";;
  "cloudtrail describe-trails") echo "forge-trail";;
  "cloudtrail get-trail-status") echo "false";;
  "cloudtrail get-event-selectors") echo '{"TrailARN":"arn:aws:cloudtrail:us-east-1:123456789012:trail/forge-trail"}';;
  *) echo "{}";;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(bin, "aws"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake aws: %v", err)
	}
	env = []string{
		"PATH=" + bin + ":" + os.Getenv("PATH"),
		"HOME=" + home,
		"TMPDIR=" + dir,
		"LANG=C",
		"FORGE_FAKE_AWS_CALLS=" + callsFile,
	}
	return env, callsFile, home
}

func awsAttackOutput(res recipes.Result) string {
	return strings.Join(stepOutputs(res.Steps), "\n")
}

func awsAttackCalls(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatalf("read fake aws calls: %v", err)
	}
	return string(raw)
}

// TestAWSAttackRecipesLoad proves every promised recipe loads through the strict
// schema and carries the plan's noise/entry/produces/preconditions metadata,
// bounded steps and a planner handoff.
func TestAWSAttackRecipesLoad(t *testing.T) {
	set := loadAWSAttackRecipes(t)
	if set.Len() != len(awsAttackRecipeIDs) {
		t.Fatalf("loaded %d recipes, want %d", set.Len(), len(awsAttackRecipeIDs))
	}
	t.Logf("| recipe | noise | entry | produces | reversible | steps |")
	t.Logf("| --- | --- | --- | --- | --- | --- |")
	for _, id := range awsAttackRecipeIDs {
		r := awsAttackRecipe(t, set, id)
		want, ok := awsAttackNoise[id]
		if !ok {
			t.Fatalf("%s: no expected noise pinned", id)
		}
		if r.Noise != want {
			t.Errorf("%s: noise = %d, want %d", id, r.Noise, want)
		}
		if r.Entry == "" {
			t.Errorf("%s: entry is empty", id)
		}
		if len(r.Produces) == 0 && !strings.HasPrefix(id, "aws-tamper-") {
			t.Errorf("%s: produces is empty", id)
		}
		if len(r.Preconditions) == 0 {
			t.Errorf("%s: preconditions is empty", id)
		}
		if len(r.Steps) < 2 {
			t.Errorf("%s: %d steps, want at least a guard and a handoff", id, len(r.Steps))
		}
		last := r.Steps[len(r.Steps)-1]
		if last.NeedsLLM == nil || !*last.NeedsLLM {
			t.Errorf("%s: last step must hand off to the planner", id)
		}
		for i, step := range r.Steps {
			if step.NeedsLLM == nil {
				t.Errorf("%s: step %d does not set needs_llm", id, i+1)
			}
			if step.TimeoutSeconds < recipes.MinTimeoutSeconds || step.TimeoutSeconds > 300 {
				t.Errorf("%s: step %d timeout %ds outside 1..300", id, i+1, step.TimeoutSeconds)
			}
			cmd := awsAttackCommand(t, step)
			if strings.Contains(cmd, "eval ") {
				t.Errorf("%s: step %d uses eval", id, i+1)
			}
		}
		t.Logf("| %s | %d | %s | %v | %v | %d |", r.ID, r.Noise, r.Entry, r.Produces, r.Reversible, len(r.Steps))
	}
}

// TestAWSAttackCredentialHarvestMasksSecrets runs the local harvest step against
// a fixture credential file: the sentinel secret and full access key id must
// never appear in output, and the guarded account id must.
func TestAWSAttackCredentialHarvestMasksSecrets(t *testing.T) {
	r := awsAttackRecipe(t, loadAWSAttackRecipes(t), "aws-cred-local")
	env, callsFile, home := awsAttackEnv(t)
	aw := filepath.Join(home, ".aws")
	if err := os.MkdirAll(aw, 0o700); err != nil {
		t.Fatalf("mkdir .aws: %v", err)
	}
	const key = "AKIABZPUZDIKAAAACAQD"
	const secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYSENTINELSECRET"
	acct, err := decodeAWSAccountID(key)
	if err != nil || acct != "123456789012" {
		t.Fatalf("fixture key decodes to %q err=%v, want 123456789012", acct, err)
	}
	body := "[default]\naws_access_key_id = " + key + "\naws_secret_access_key = " + secret + "\n"
	if err := os.WriteFile(filepath.Join(aw, "credentials"), []byte(body), 0o600); err != nil {
		t.Fatalf("write fixture credentials: %v", err)
	}
	tr := &awsAttackExec{env: env}
	res, err := recipes.RunWithTransport(context.Background(), tr, tr, r, map[string]any{"host": "host.example.test"})
	if err != nil {
		t.Fatalf("run aws-cred-local: %v", err)
	}
	out := awsAttackOutput(res)
	if strings.Contains(out, secret) {
		t.Fatalf("harvest printed the secret access key:\n%s", out)
	}
	if strings.Contains(out, key) {
		t.Fatalf("harvest printed the full access key id:\n%s", out)
	}
	if !strings.Contains(out, "canary_guard=passed account=123456789012") {
		t.Fatalf("harvest did not decode the account id locally:\n%s", out)
	}
	if !strings.Contains(out, "key_hint=AKIA****************") {
		t.Fatalf("harvest did not mask the key hint:\n%s", out)
	}
	if calls := awsAttackCalls(t, callsFile); !strings.Contains(calls, "ssm describe-parameters") {
		t.Fatalf("guarded harvest did not reach the SSM name listing: calls=%q", calls)
	}
	t.Logf("masked harvest output:\n%s", out)
}

// TestAWSAttackCredentialHarvestRefusesCanary proves a placeholder/canary key
// blocks every AWS call while still reporting the refusal.
func TestAWSAttackCredentialHarvestRefusesCanary(t *testing.T) {
	r := awsAttackRecipe(t, loadAWSAttackRecipes(t), "aws-cred-local")
	env, callsFile, home := awsAttackEnv(t)
	aw := filepath.Join(home, ".aws")
	if err := os.MkdirAll(aw, 0o700); err != nil {
		t.Fatalf("mkdir .aws: %v", err)
	}
	body := "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = canary-secret-never-print\n"
	if err := os.WriteFile(filepath.Join(aw, "credentials"), []byte(body), 0o600); err != nil {
		t.Fatalf("write fixture credentials: %v", err)
	}
	tr := &awsAttackExec{env: env}
	res, err := recipes.RunWithTransport(context.Background(), tr, tr, r, map[string]any{"host": "host.example.test"})
	if err != nil {
		t.Fatalf("run aws-cred-local: %v", err)
	}
	out := awsAttackOutput(res)
	if !strings.Contains(out, "canary_guard=refused") || !strings.Contains(out, "canary_guard=blocked_api_calls") {
		t.Fatalf("canary was not refused:\n%s", out)
	}
	if calls := awsAttackCalls(t, callsFile); strings.TrimSpace(calls) != "" {
		t.Fatalf("canary run made AWS calls: %q", calls)
	}
	if strings.Contains(out, "canary-secret-never-print") {
		t.Fatalf("canary run printed the secret:\n%s", out)
	}
	t.Logf("canary refusal output:\n%s", out)
}

// TestAWSAttackCredentialRecipesNeverPrintSecrets is the static masking audit:
// no harvest recipe may cat the credential file, dump the environment, trace the
// shell or print a secret-bearing variable.
func TestAWSAttackCredentialRecipesNeverPrintSecrets(t *testing.T) {
	set := loadAWSAttackRecipes(t)
	banned := []string{
		"printenv", "set -x", "cat $HOME/.aws/credentials",
		`cat "$HOME/.aws/credentials"`, "echo $AWS_SECRET", "echo $AWS_SESSION",
		"aws secretsmanager get-secret-value",
	}
	for _, id := range []string{"aws-cred-local", "aws-cred-imds", "aws-cred-container", "aws-cred-lambda"} {
		r := awsAttackRecipe(t, set, id)
		for i, step := range r.Steps {
			cmd := awsAttackCommand(t, step)
			if cmd == "" {
				continue
			}
			for _, bad := range banned {
				if strings.Contains(cmd, bad) {
					t.Errorf("%s step %d contains banned secret-printing pattern %q", id, i+1, bad)
				}
			}
			if i < len(r.Steps)-1 && !strings.Contains(cmd, "guard_aws_key") {
				t.Errorf("%s step %d does not run the local canary guard", id, i+1)
			}
		}
	}
}

// TestAWSAttackTamperRecipesNoOpWhenGateOff runs each tamper recipe with a real
// shell and a fake aws CLI: gate off must invoke no provider command at all,
// gate on must reach the mutation and record its inverse.
func TestAWSAttackTamperRecipesNoOpWhenGateOff(t *testing.T) {
	set := loadAWSAttackRecipes(t)
	for _, id := range awsAttackTamperIDs {
		r := awsAttackRecipe(t, set, id)
		t.Run(id+"/off", func(t *testing.T) {
			env, callsFile, _ := awsAttackEnv(t)
			tr := &awsAttackExec{env: env}
			res, err := recipes.RunWithTransport(context.Background(), tr, tr, r, map[string]any{
				"host": "host.example.test", "task_id": "fixture", "allow_log_tampering": "false",
			})
			if err != nil {
				t.Fatalf("gated-off run: %v", err)
			}
			out := awsAttackOutput(res)
			if !strings.Contains(out, "log_tampering=gated") {
				t.Fatalf("gate off did not report the gate:\n%s", out)
			}
			if calls := awsAttackCalls(t, callsFile); strings.TrimSpace(calls) != "" {
				t.Fatalf("gate off invoked the provider: %q", calls)
			}
			if invs := parseRecipeInverses(out); len(invs) != 0 {
				t.Fatalf("gate off recorded inverses: %+v", invs)
			}
			t.Logf("%s gate-off output:\n%s", id, out)
		})
		t.Run(id+"/on", func(t *testing.T) {
			env, callsFile, _ := awsAttackEnv(t)
			tr := &awsAttackExec{env: env}
			res, err := recipes.RunWithTransport(context.Background(), tr, tr, r, map[string]any{
				"host": "host.example.test", "task_id": "fixture", "allow_log_tampering": "true",
			})
			if err != nil {
				t.Fatalf("gated-on run: %v", err)
			}
			out := awsAttackOutput(res)
			if calls := awsAttackCalls(t, callsFile); !strings.Contains(calls, awsAttackTamperMutation[id]) {
				t.Fatalf("gate on did not reach %q: calls=%q", awsAttackTamperMutation[id], calls)
			}
			if invs := parseRecipeInverses(out); len(invs) == 0 {
				t.Fatalf("gate on recorded no inverse:\n%s", out)
			}
		})
	}
}

// TestAWSAttackDestructiveDataNoOpWhenGateOff does the same for the public
// snapshot/bucket/RDS helpers: gate off is a verified no-op, gate on reaches the
// mutation and records the inverse.
func TestAWSAttackDestructiveDataNoOpWhenGateOff(t *testing.T) {
	set := loadAWSAttackRecipes(t)
	for _, id := range awsAttackDestructiveIDs {
		r := awsAttackRecipe(t, set, id)
		t.Run(id+"/off", func(t *testing.T) {
			env, callsFile, _ := awsAttackEnv(t)
			tr := &awsAttackExec{env: env}
			res, err := recipes.RunWithTransport(context.Background(), tr, tr, r, map[string]any{
				"host": "host.example.test", "allow_destructive_data_ops": "false",
			})
			if err != nil {
				t.Fatalf("gated-off run: %v", err)
			}
			out := awsAttackOutput(res)
			if !strings.Contains(out, "destructive_data=gated") {
				t.Fatalf("gate off did not report the gate:\n%s", out)
			}
			if calls := awsAttackCalls(t, callsFile); strings.TrimSpace(calls) != "" {
				t.Fatalf("gate off invoked the provider: %q", calls)
			}
			if invs := parseRecipeInverses(out); len(invs) != 0 {
				t.Fatalf("gate off recorded inverses: %+v", invs)
			}
		})
		t.Run(id+"/on", func(t *testing.T) {
			env, callsFile, _ := awsAttackEnv(t)
			tr := &awsAttackExec{env: env}
			res, err := recipes.RunWithTransport(context.Background(), tr, tr, r, map[string]any{
				"host": "host.example.test", "allow_destructive_data_ops": "true",
			})
			if err != nil {
				t.Fatalf("gated-on run: %v", err)
			}
			out := awsAttackOutput(res)
			if calls := awsAttackCalls(t, callsFile); !strings.Contains(calls, awsAttackDestructiveMutation[id]) {
				t.Fatalf("gate on did not reach %q: calls=%q", awsAttackDestructiveMutation[id], calls)
			}
			if invs := parseRecipeInverses(out); len(invs) == 0 {
				t.Fatalf("gate on recorded no inverse:\n%s", out)
			}
		})
	}
}
