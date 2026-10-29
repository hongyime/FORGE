package agent

import (
	"errors"
	"strings"
	"testing"
)

func withDestructiveGate(t *testing.T, allow bool) {
	t.Helper()
	previous := destructiveDataOpsGate
	destructiveDataOpsGate = func() bool { return allow }
	t.Cleanup(func() { destructiveDataOpsGate = previous })
}

func TestDestructiveOpsDefaultOffIsVerifiedNoOp(t *testing.T) {
	withDestructiveGate(t, false)
	ops := []string{
		DestructivePublicSnapshotShare,
		DestructivePublicBucketACL,
		DestructiveRDSPublicEndpoint,
	}
	for _, op := range ops {
		t.Run(op, func(t *testing.T) {
			cmd, err := DestructiveDataOpCommand(op, "target-1")
			if cmd != "" {
				t.Fatalf("gate off: command = %q, want empty (verified no-op)", cmd)
			}
			var refused *DestructiveDataOpRefused
			if !errors.As(err, &refused) {
				t.Fatalf("gate off: err = %v, want *DestructiveDataOpRefused", err)
			}
			if refused.Operation != op {
				t.Fatalf("refused.Operation = %q, want %q", refused.Operation, op)
			}
			if !strings.Contains(err.Error(), "allow_destructive_data_ops=false") {
				t.Fatalf("refusal must name the gate: %v", err)
			}
		})
	}
}

func TestDestructiveOpsExplicitOnEmitsCommand(t *testing.T) {
	withDestructiveGate(t, true)
	cases := []struct {
		op      string
		target  string
		contain string
	}{
		{DestructivePublicSnapshotShare, "rds:snapshot-1", "modify-db-snapshot-attribute"},
		{DestructivePublicBucketACL, "example-bucket", "put-bucket-acl"},
		{DestructiveRDSPublicEndpoint, "db-prod", "publicly-accessible"},
	}
	for _, tc := range cases {
		t.Run(tc.op, func(t *testing.T) {
			cmd, err := DestructiveDataOpCommand(tc.op, tc.target)
			if err != nil {
				t.Fatalf("gate on: %v", err)
			}
			if !strings.Contains(cmd, tc.contain) || !strings.Contains(cmd, tc.target) {
				t.Fatalf("command = %q, want %q with target %q", cmd, tc.contain, tc.target)
			}
		})
	}
}

func TestDestructiveOpsRejectsUnknownAndUnsafeTargets(t *testing.T) {
	withDestructiveGate(t, true)
	if _, err := DestructiveDataOpCommand("not-an-op", "target-1"); err == nil {
		t.Fatal("unknown operation must fail")
	}
	if _, err := DestructiveDataOpCommand(DestructivePublicBucketACL, "bucket; rm -rf /"); err == nil {
		t.Fatal("unsafe target must fail instead of reaching the shell")
	}
	if _, err := DestructiveDataOpCommand(DestructivePublicBucketACL, "   "); err == nil {
		t.Fatal("empty target must fail")
	}
}
