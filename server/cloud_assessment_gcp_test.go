package server

import (
	"context"
	"testing"

	"forge/db"
)

func TestGCPTestIamPermissionsNoCreds(t *testing.T) {
	recorder := &mockCapabilityRecorder{}
	res, capRow, err := ExecuteGCPTestIamPermissions(context.Background(), recorder, false, GCPTestIamPermissionsRequest{}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("status = %s, want unsupported", res.Status)
	}
	if capRow.ReadOnly != true {
		t.Fatal("expected ReadOnly=true")
	}
	if capRow.EvidenceRef == "" {
		t.Fatal("expected non-empty evidence ref")
	}
}

func TestGCPTestIamPermissionsMockRunner(t *testing.T) {
	recorder := &mockCapabilityRecorder{}
	runner := func(ctx context.Context, req GCPTestIamPermissionsRequest) (*GCPTestIamPermissionsResult, error) {
		return &GCPTestIamPermissionsResult{
			CheckID:     req.CheckID,
			Status:      db.CapabilityCheckTested,
			Permissions: req.Permissions,
			Duration:    100,
			EvidenceRef: "gcp:test:123",
		}, nil
	}
	res, capRow, err := ExecuteGCPTestIamPermissions(context.Background(), recorder, true, GCPTestIamPermissionsRequest{CheckID: "test-check", Permissions: []string{"compute.instances.list"}}, runner)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status != db.CapabilityCheckTested {
		t.Fatalf("status = %s, want tested", res.Status)
	}
	if capRow.ReadOnly != true {
		t.Fatal("expected ReadOnly=true")
	}
}
