package agent

import (
	"fmt"
	"regexp"
	"strings"

	"forge/config"
)

// Destructive data operations that publish target data. Each is gated by
// allow_destructive_data_ops and is a no-op while the gate is off.
const (
	DestructivePublicSnapshotShare = "public-snapshot-share"
	DestructivePublicBucketACL     = "public-bucket-acl"
	DestructiveRDSPublicEndpoint   = "rds-public-endpoint"
)

// destructiveDataOpsGate is the config seam tests pin without touching disk.
// Production reads allow_destructive_data_ops.
var destructiveDataOpsGate = config.AllowDestructiveDataOps

// DestructiveDataOpRefused reports that a publish operation was blocked by the
// default-off gate. Callers use errors.As to distinguish a gate refusal from a
// real failure.
type DestructiveDataOpRefused struct {
	Operation string
}

func (e *DestructiveDataOpRefused) Error() string {
	return fmt.Sprintf("destructive data operation %q is disabled (allow_destructive_data_ops=false)", e.Operation)
}

var destructiveDataOpCommands = map[string]string{
	DestructivePublicSnapshotShare: "aws rds modify-db-snapshot-attribute --db-snapshot-identifier %s --attribute-name restore --values-to-add all",
	DestructivePublicBucketACL:     "aws s3api put-bucket-acl --bucket %s --acl public-read",
	DestructiveRDSPublicEndpoint:   "aws rds modify-db-instance --db-instance-identifier %s --publicly-accessible --apply-immediately",
}

// safeDataOpTarget admits identifiers (bucket names, snapshot ids, ARNs) and
// nothing that could break out of a shell word.
var safeDataOpTarget = regexp.MustCompile(`^[A-Za-z0-9._:/+-]+$`)

// DestructiveDataOpCommand renders the provider command for op against target.
// While the gate is off it returns no command bytes and a *DestructiveDataOpRefused,
// so the default is a verified no-op rather than a config read with no effect.
func DestructiveDataOpCommand(op, target string) (string, error) {
	if !destructiveDataOpsGate() {
		return "", &DestructiveDataOpRefused{Operation: op}
	}
	tmpl, ok := destructiveDataOpCommands[op]
	if !ok {
		return "", fmt.Errorf("unknown destructive data operation %q", op)
	}
	target = strings.TrimSpace(target)
	if target == "" {
		return "", fmt.Errorf("destructive data operation %q requires a target", op)
	}
	if !safeDataOpTarget.MatchString(target) {
		return "", fmt.Errorf("destructive data operation %q target %q is not a safe identifier", op, target)
	}
	return fmt.Sprintf(tmpl, target), nil
}
