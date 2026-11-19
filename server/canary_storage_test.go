package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"forge/db"
)

func TestCanaryStorage_CredentialPresence(t *testing.T) {
	// Base environment has no credentials configured
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("S3_BUCKET", "")
	t.Setenv("S3_CANARY_BUCKET", "")
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	t.Setenv("GCP_ACCESS_TOKEN", "")
	t.Setenv("GCS_BUCKET", "")
	t.Setenv("GCS_CANARY_BUCKET", "")

	if HasS3Credentials(nil, "") {
		t.Fatal("expected HasS3Credentials to be false when unconfigured")
	}
	if HasGCSCredentials(nil, "") {
		t.Fatal("expected HasGCSCredentials to be false when unconfigured")
	}

	// S3 presence requires both AWS credentials AND a target bucket
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret-key")
	if HasS3Credentials(nil, "") {
		t.Fatal("expected HasS3Credentials to be false when bucket is empty")
	}
	if !HasS3Credentials(nil, "my-target-bucket") {
		t.Fatal("expected HasS3Credentials to be true when bucket is supplied")
	}
	t.Setenv("S3_BUCKET", "env-bucket")
	if !HasS3Credentials(nil, "") {
		t.Fatal("expected HasS3Credentials to be true when S3_BUCKET is set")
	}

	// GCS presence requires both GCP credentials AND a target bucket
	t.Setenv("GCP_ACCESS_TOKEN", "mock-token")
	if HasGCSCredentials(nil, "") {
		t.Fatal("expected HasGCSCredentials to be false when bucket is empty")
	}
	if !HasGCSCredentials(nil, "my-gcs-bucket") {
		t.Fatal("expected HasGCSCredentials to be true when bucket is supplied")
	}
	t.Setenv("GCS_BUCKET", "env-gcs-bucket")
	if !HasGCSCredentials(nil, "") {
		t.Fatal("expected HasGCSCredentials to be true when GCS_BUCKET is set")
	}
}

func TestS3CanaryStorage_UnsupportedWhenNoCreds(t *testing.T) {
	rec := &mockCapabilityRecorder{}
	req := S3CanaryRequest{
		CheckID: "s3-canary-check-unsupported",
		Bucket:  "target-s3-bucket",
	}

	client := NewMemoryStorageClient()
	res, capRow, err := ExecuteS3CanaryValidation(context.Background(), rec, false, req, client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("status = %q, want unsupported", res.Status)
	}
	if res.Written {
		t.Fatal("written must be false when unsupported")
	}
	if !strings.Contains(res.Reason, "S3 credentials or target bucket not configured") {
		t.Fatalf("unexpected reason: %q", res.Reason)
	}
	if res.EvidenceRef != "storage:s3:canary:unsupported" {
		t.Fatalf("unexpected evidence ref: %q", res.EvidenceRef)
	}

	// Verify no objects were written to storage
	if len(client.objects) != 0 {
		t.Fatalf("storage client objects = %v, want empty", client.objects)
	}

	// Verify recorded CapabilityCheck row
	if capRow == nil {
		t.Fatal("capRow is nil")
	}
	if capRow.Technique != TechniqueStorageCanaryS3 {
		t.Fatalf("technique = %q, want %q", capRow.Technique, TechniqueStorageCanaryS3)
	}
	if capRow.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("row status = %q", capRow.Status)
	}
	if capRow.FailureReason != res.Reason {
		t.Fatalf("failure reason mismatch")
	}
}

func TestS3CanaryStorage_WriteVerifyDeleteCycle(t *testing.T) {
	rec := &mockCapabilityRecorder{}
	bucket := "acme-corp-s3-audit"
	req := S3CanaryRequest{
		CheckID: "s3-canary-cycle-1",
		Bucket:  bucket,
		Prefix:  "test-canaries",
	}

	client := NewMemoryStorageClient()
	res, capRow, err := ExecuteS3CanaryValidation(context.Background(), rec, true, req, client)
	if err != nil {
		t.Fatalf("canary validation failed: %v", err)
	}

	// Verify cycle outcomes
	if res.Status != db.CapabilityCheckTested {
		t.Fatalf("status = %q, want tested", res.Status)
	}
	if !res.Written {
		t.Fatal("expected canary object to be written")
	}
	if !res.Verified {
		t.Fatal("expected canary object to be verified readable")
	}
	if !res.Deleted {
		t.Fatal("expected canary object to be deleted")
	}
	if !res.NoObjectLeft {
		t.Fatal("expected NoObjectLeft to be true")
	}
	if !strings.Contains(res.EvidenceRef, "cycle_verified_and_deleted") {
		t.Fatalf("unexpected evidence ref: %q", res.EvidenceRef)
	}

	// ACCEPTANCE: No canary object is left behind in storage
	if client.ObjectExists(bucket, res.Key) {
		t.Fatalf("canary object %q was NOT deleted from bucket %q", res.Key, bucket)
	}
	if len(client.DeletedKeys) != 1 || client.DeletedKeys[0] != res.Key {
		t.Fatalf("deleted keys = %v, want [%s]", client.DeletedKeys, res.Key)
	}

	// Verify CapabilityCheck record
	if capRow == nil {
		t.Fatal("capRow is nil")
	}
	if capRow.Technique != TechniqueStorageCanaryS3 {
		t.Fatalf("technique = %q", capRow.Technique)
	}
	if capRow.Status != db.CapabilityCheckTested {
		t.Fatalf("row status = %q, want tested", capRow.Status)
	}
	if capRow.EvidenceRef != res.EvidenceRef {
		t.Fatalf("evidence ref mismatch")
	}
}

func TestS3CanaryStorage_DeleteRunsOnFailure(t *testing.T) {
	rec := &mockCapabilityRecorder{}
	bucket := "acme-corp-s3-failtest"
	req := S3CanaryRequest{
		CheckID: "s3-canary-fail-delete",
		Bucket:  bucket,
	}

	client := NewMemoryStorageClient()
	// Simulate verification failure on read
	client.FailGet = errors.New("simulated read failure during canary verification")

	res, capRow, err := ExecuteS3CanaryValidation(context.Background(), rec, true, req, client)
	if err == nil {
		t.Fatal("expected validation error when GetObject fails")
	}

	// CRITICAL ACCEPTANCE: Delete MUST run even when verification fails (defer-guaranteed delete)!
	if !res.Written {
		t.Fatal("expected canary object to have been written before verify failed")
	}
	if res.Verified {
		t.Fatal("expected Verified to be false on read error")
	}
	if !res.Deleted {
		t.Fatal("defer-guaranteed delete MUST have executed and deleted the canary object")
	}
	if !res.NoObjectLeft {
		t.Fatal("NoObjectLeft must be true")
	}

	// Ensure no object was left behind in the client
	if client.ObjectExists(bucket, res.Key) {
		t.Fatalf("canary object %q is still present in bucket %q after failure", res.Key, bucket)
	}
	if len(client.DeletedKeys) != 1 || client.DeletedKeys[0] != res.Key {
		t.Fatalf("expected DeletedKeys to contain %s, got %v", res.Key, client.DeletedKeys)
	}

	// Verify recorded failure capability check
	if capRow == nil {
		t.Fatal("capRow is nil")
	}
	if capRow.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("capRow status = %q, want unsupported on failure", capRow.Status)
	}
}

func TestGCSCanaryStorage_UnsupportedWhenNoCreds(t *testing.T) {
	rec := &mockCapabilityRecorder{}
	req := GCSCanaryRequest{
		CheckID: "gcs-canary-unsupported-1",
		Bucket:  "target-gcs-bucket",
	}

	client := NewMemoryStorageClient()
	res, capRow, err := ExecuteGCSCanaryValidation(context.Background(), rec, false, req, client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("status = %q, want unsupported", res.Status)
	}
	if res.Written {
		t.Fatal("written must be false when unsupported")
	}
	if !strings.Contains(res.Reason, "GCS credentials or target bucket not configured") {
		t.Fatalf("unexpected reason: %q", res.Reason)
	}

	// Verify recorded CapabilityCheck row
	if capRow == nil || capRow.Technique != TechniqueStorageCanaryGCS || capRow.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("capRow = %#v", capRow)
	}
}

func TestGCSCanaryStorage_WriteVerifyDeleteCycle(t *testing.T) {
	rec := &mockCapabilityRecorder{}
	bucket := "acme-gcs-audit"
	req := GCSCanaryRequest{
		CheckID: "gcs-canary-cycle-1",
		Bucket:  bucket,
		Prefix:  "canaries",
	}

	client := NewMemoryStorageClient()
	res, capRow, err := ExecuteGCSCanaryValidation(context.Background(), rec, true, req, client)
	if err != nil {
		t.Fatalf("canary validation failed: %v", err)
	}

	// Verify cycle outcomes
	if res.Status != db.CapabilityCheckTested {
		t.Fatalf("status = %q, want tested", res.Status)
	}
	if !res.Written || !res.Verified || !res.Deleted || !res.NoObjectLeft {
		t.Fatalf("cycle state invalid: Written=%v, Verified=%v, Deleted=%v, NoObjectLeft=%v",
			res.Written, res.Verified, res.Deleted, res.NoObjectLeft)
	}

	// ACCEPTANCE: No canary object is left behind in storage
	if client.ObjectExists(bucket, res.Key) {
		t.Fatalf("canary object %q was NOT deleted from bucket %q", res.Key, bucket)
	}
	if len(client.DeletedKeys) != 1 || client.DeletedKeys[0] != res.Key {
		t.Fatalf("deleted keys = %v, want [%s]", client.DeletedKeys, res.Key)
	}

	if capRow == nil || capRow.Technique != TechniqueStorageCanaryGCS || capRow.Status != db.CapabilityCheckTested {
		t.Fatalf("capRow = %#v", capRow)
	}
}

func TestGCSCanaryStorage_DeleteRunsOnFailure(t *testing.T) {
	rec := &mockCapabilityRecorder{}
	bucket := "acme-gcs-failtest"
	req := GCSCanaryRequest{
		CheckID: "gcs-canary-fail-delete",
		Bucket:  bucket,
	}

	client := NewMemoryStorageClient()
	// Simulate verification failure on read
	client.FailGet = errors.New("simulated network timeout during GCS read")

	res, capRow, err := ExecuteGCSCanaryValidation(context.Background(), rec, true, req, client)
	if err == nil {
		t.Fatal("expected error on failed verification")
	}

	// CRITICAL ACCEPTANCE: Delete MUST run even when verification fails (defer-guaranteed delete)!
	if !res.Written {
		t.Fatal("expected canary object to have been written before verify failed")
	}
	if res.Verified {
		t.Fatal("expected Verified to be false on read error")
	}
	if !res.Deleted {
		t.Fatal("defer-guaranteed delete MUST have executed and deleted the canary object")
	}
	if !res.NoObjectLeft {
		t.Fatal("NoObjectLeft must be true")
	}

	// Ensure no object left behind
	if client.ObjectExists(bucket, res.Key) {
		t.Fatalf("canary object %q is still present in bucket %q after failure", res.Key, bucket)
	}
	if len(client.DeletedKeys) != 1 || client.DeletedKeys[0] != res.Key {
		t.Fatalf("expected DeletedKeys to contain %s, got %v", res.Key, client.DeletedKeys)
	}

	if capRow == nil || capRow.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("capRow = %#v", capRow)
	}
}

func TestStorageCanaryTools_RegistrationAndExecution(t *testing.T) {
	s := &Server{}
	tools := s.storageCanaryTools()
	if len(tools) != 2 {
		t.Fatalf("tools count = %d, want 2", len(tools))
	}

	toolMap := map[string]bool{}
	for _, tool := range tools {
		toolMap[tool.Name()] = true
	}
	if !toolMap["s3_canary_validate"] || !toolMap["gcs_canary_validate"] {
		t.Fatalf("expected tools not found: %v", toolMap)
	}

	// Test tool run with unconfigured credentials
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	s3Tool := tools[0]
	if s3Tool.Name() != "s3_canary_validate" {
		s3Tool = tools[1]
	}
	inPayload, _ := json.Marshal(map[string]any{
		"check_id": "tool-s3-1",
		"bucket":   "audit-bucket",
	})
	res, err := s3Tool.Call(context.Background(), inPayload, nil)
	if err != nil {
		t.Fatalf("tool run error: %v", err)
	}
	var out StorageCanaryResult
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("unmarshal tool output: %v, text: %s", err, res.Flatten())
	}
	if out.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("tool output status = %q, want unsupported", out.Status)
	}
	if !out.NoObjectLeft {
		t.Fatal("expected NoObjectLeft=true")
	}
}

func TestStorageCanary_DBPersistenceWhenConfigured(t *testing.T) {
	_, pg, _ := newVaultTestServer(t)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM capability_checks WHERE technique IN ($1,$2)`,
			TechniqueStorageCanaryS3, TechniqueStorageCanaryGCS)
	})

	// S3 validation against real DB
	client := NewMemoryStorageClient()
	s3Req := S3CanaryRequest{
		CheckID: "db-test-s3-cycle",
		Bucket:  "db-test-bucket",
	}
	res, row, err := ExecuteS3CanaryValidation(context.Background(), pg, true, s3Req, client)
	if err != nil {
		t.Fatalf("ExecuteS3CanaryValidation: %v", err)
	}
	if res.Status != db.CapabilityCheckTested || row.ID == 0 {
		t.Fatalf("res = %#v, row = %#v", res, row)
	}

	latest, err := pg.LatestCapabilityCheck(TechniqueStorageCanaryS3, "db-test-s3-cycle")
	if err != nil {
		t.Fatalf("LatestCapabilityCheck: %v", err)
	}
	if latest.ID != row.ID || latest.Status != db.CapabilityCheckTested {
		t.Fatalf("latest = %#v", latest)
	}

	// GCS unsupported validation against real DB
	gcsReq := GCSCanaryRequest{
		CheckID: "db-test-gcs-unsupported",
		Bucket:  "db-test-gcs-bucket",
	}
	gcsRes, gcsRow, err := ExecuteGCSCanaryValidation(context.Background(), pg, false, gcsReq, client)
	if err != nil {
		t.Fatalf("ExecuteGCSCanaryValidation: %v", err)
	}
	if gcsRes.Status != db.CapabilityCheckUnsupported || gcsRow.ID == 0 {
		t.Fatalf("gcsRes = %#v, gcsRow = %#v", gcsRes, gcsRow)
	}

	latestGCS, err := pg.LatestCapabilityCheck(TechniqueStorageCanaryGCS, "db-test-gcs-unsupported")
	if err != nil {
		t.Fatalf("LatestCapabilityCheck: %v", err)
	}
	if latestGCS.ID != gcsRow.ID || latestGCS.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("latestGCS = %#v", latestGCS)
	}
}
