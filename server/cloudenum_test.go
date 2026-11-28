package server

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

var cloudForbiddenEnv = []string{"FORGE_TEST_SECRET", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "FORGE_ADMIN_PASSWORD"}

func fakeEnumEntry(a []string) int {
	for _, k := range cloudForbiddenEnv {
		if os.Getenv(k) != "" {
			fmt.Fprintf(os.Stderr, "fake-aws-enumerator: forbidden env leaked: %s\n", k)
			return 3
		}
	}
	services := ""
	speed := "normal"
	for i := 0; i+1 < len(a); i++ {
		switch a[i] {
		case "-services":
			services = a[i+1]
		case "-speed":
			speed = a[i+1]
		}
	}
	switch {
	case strings.Contains(services, "fail"):
		fmt.Fprintln(os.Stderr, "fake aws-enumerator: AccessDenied (simulated)")
		return 1
	case strings.Contains(services, "hang"):
		time.Sleep(60 * time.Second)
		return 0
	}
	fmt.Printf("{\"enumerated\":%q,\"speed\":%q,\"argv\":%q}\n", services, speed, strings.Join(a, " "))
	return 0
}

func TestCloudEnumEnvWhitelist(t *testing.T) {
	t.Setenv("FORGE_TEST_SECRET", "topsecret")
	t.Setenv("OPENAI_API_KEY", "sk-abc")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant")
	t.Setenv("FORGE_ADMIN_PASSWORD", "hunter2")
	t.Setenv("AWS_REGION", "parent-region-should-not-leak")

	env := cloudEnumEnv(awsCreds{
		AccessKeyID:     "AKIAEXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		Region:          "us-west-2",
		SessionToken:    "sess-token",
	})
	joined := strings.Join(env, "\n")

	for _, k := range []string{"AWS_ACCESS_KEY_ID=AKIAEXAMPLE", "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "AWS_REGION=us-west-2", "AWS_SESSION_TOKEN=sess-token"} {
		if !strings.Contains(joined, k) {
			t.Fatalf("expected %q in whitelist env, got:\n%s", k, joined)
		}
	}
	for _, k := range cloudForbiddenEnv {
		if strings.Contains(joined, k+"=") {
			t.Fatalf("forbidden env %s leaked into child env:\n%s", k, joined)
		}
	}
	// parent's AWS_REGION must be overridden, not reused.
	if strings.Contains(joined, "parent-region-should-not-leak") {
		t.Fatalf("parent AWS_REGION leaked into whitelist env:\n%s", joined)
	}
}

func TestRunCloudEnumSuccess(t *testing.T) {
	ctx := context.Background()
	out, err := runCloudEnumBinary(ctx, os.Args[0], []string{"enum", "-services", "iam,s3", "-speed", "fast"}, cloudEnumEnv(awsCreds{AccessKeyID: "AKIA", SecretAccessKey: "sec", Region: "us-east-1"}), 30*time.Second)
	if err != nil {
		t.Fatalf("run failed: %v", err)
	}
	if !strings.Contains(out, `"enumerated":"iam,s3"`) || !strings.Contains(out, `"speed":"fast"`) {
		t.Fatalf("unexpected output: %s", out)
	}

	if !strings.Contains(out, `-services iam,s3 -speed fast`) {
		t.Fatalf("argv not passed verbatim: %s", out)
	}
}

func TestRunCloudEnumFailure(t *testing.T) {
	ctx := context.Background()
	_, err := runCloudEnumBinary(ctx, os.Args[0], []string{"enum", "-services", "fail"}, cloudEnumEnv(awsCreds{AccessKeyID: "AKIA", SecretAccessKey: "sec"}), 30*time.Second)
	if err == nil {
		t.Fatal("expected error from failing fake binary, got nil")
	}
	if !strings.Contains(err.Error(), "aws-enumerator failed") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRunCloudEnumTimeout(t *testing.T) {
	ctx := context.Background()
	start := time.Now()
	_, err := runCloudEnumBinary(ctx, os.Args[0], []string{"enum", "-services", "hang"}, cloudEnumEnv(awsCreds{AccessKeyID: "AKIA", SecretAccessKey: "sec"}), 2*time.Second)
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("unexpected error (want timeout): %v", err)
	}
	if time.Since(start) > 20*time.Second {
		t.Fatalf("teardown took too long (%s); process tree not killed", time.Since(start))
	}
}

func TestRunCloudEnumNoForbiddenLeak(t *testing.T) {

	t.Setenv("FORGE_TEST_SECRET", "must-not-leak")
	ctx := context.Background()
	out, err := runCloudEnumBinary(ctx, os.Args[0], []string{"enum", "-services", "iam"}, cloudEnumEnv(awsCreds{AccessKeyID: "AKIA", SecretAccessKey: "sec"}), 30*time.Second)
	if err != nil {
		t.Fatalf("fake child reported env leak (exit 3): %v", err)
	}
	if strings.Contains(out, "must-not-leak") {
		t.Fatalf("secret leaked into output: %s", out)
	}
}

func TestMakeCloudEnumProbe(t *testing.T) {
	r := makeCloudEnumProbe(false, false)
	if r.Present || r.Supported || r.Ready {
		t.Fatalf("absent probe should be all-false: %+v", r)
	}
	if r.Hint == "" {
		t.Fatal("absent probe needs a hint")
	}

	r = makeCloudEnumProbe(true, false)
	if !r.Present || !r.Supported || r.Ready {
		t.Fatalf("present-no-creds probe wrong: %+v", r)
	}
	if r.Hint == "" {
		t.Fatal("no-creds probe needs a hint")
	}

	r = makeCloudEnumProbe(true, true)
	if !r.Present || !r.Supported || !r.Ready {
		t.Fatalf("ready probe wrong: %+v", r)
	}
	if r.Hint != "" {
		t.Fatalf("ready probe should have no hint: %+v", r)
	}
}

func TestAWSCredsMasked(t *testing.T) {
	c := awsCreds{AccessKeyID: "AKIA1234567890", SecretAccessKey: "secretvalue", Region: "us-east-1"}
	m := c.masked()
	if strings.Contains(m, "AKIA1234567890") || strings.Contains(m, "secretvalue") {
		t.Fatalf("masked view leaked plaintext: %s", m)
	}
	if !strings.Contains(m, "AKIA****") {
		t.Fatalf("masked view should keep an access-key hint: %s", m)
	}
}
