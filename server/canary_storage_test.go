package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"forge/db"
	actool "forge/internal/norma/tool"
	"forge/server/storage"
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
	req := storage.S3CanaryRequest{
		CheckID: "s3-canary-check-unsupported",
		Bucket:  "target-s3-bucket",
	}

	client := storage.NewMemoryStorageClient()
	res, capRow, err := storage.ExecuteS3CanaryValidation(context.Background(), rec, false, req, client)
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
	if client.ObjectCount() != 0 {
		t.Fatalf("storage client object count = %d, want empty", client.ObjectCount())
	}

	// Verify recorded CapabilityCheck row
	if capRow == nil {
		t.Fatal("capRow is nil")
	}
	if capRow.Technique != storage.TechniqueStorageCanaryS3 {
		t.Fatalf("technique = %q, want %q", capRow.Technique, storage.TechniqueStorageCanaryS3)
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
	req := storage.S3CanaryRequest{
		CheckID: "s3-canary-cycle-1",
		Bucket:  bucket,
		Prefix:  "test-canaries",
	}

	client := storage.NewMemoryStorageClient()
	res, capRow, err := storage.ExecuteS3CanaryValidation(context.Background(), rec, true, req, client)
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
	if capRow.Technique != storage.TechniqueStorageCanaryS3 {
		t.Fatalf("technique = %q", capRow.Technique)
	}
	if capRow.Status != db.CapabilityCheckTested {
		t.Fatalf("status = %q, want tested", capRow.Status)
	}
	if capRow.EvidenceRef != res.EvidenceRef {
		t.Fatalf("evidence ref mismatch: %q vs %q", capRow.EvidenceRef, res.EvidenceRef)
	}
}

func TestS3CanaryStorage_DeleteRunsOnFailure(t *testing.T) {
	rec := &mockCapabilityRecorder{}
	bucket := "acme-corp-s3-failtest"
	req := storage.S3CanaryRequest{
		CheckID: "s3-canary-fail-delete",
		Bucket:  bucket,
		Prefix:  "test-canaries",
	}

	client := storage.NewMemoryStorageClient()
	client.FailGet = errors.New("simulated read error on canary object")

	res, capRow, err := storage.ExecuteS3CanaryValidation(context.Background(), rec, true, req, client)
	if err == nil {
		t.Fatal("expected canary validation to return error on read failure")
	}
	if res == nil {
		t.Fatal("expected res to be non-nil")
	}
	if !res.Written {
		t.Fatal("canary object was written prior to read failure")
	}
	if res.Verified {
		t.Fatal("verification must be false when read failed")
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

func TestGCSCanaryStorage_UnsupportedWhenNoCreds(t *testing.T) {
	rec := &mockCapabilityRecorder{}
	req := storage.GCSCanaryRequest{
		CheckID: "gcs-canary-check-unsupported",
		Bucket:  "target-gcs-bucket",
	}

	client := storage.NewMemoryStorageClient()
	res, capRow, err := storage.ExecuteGCSCanaryValidation(context.Background(), rec, false, req, client)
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
	if res.EvidenceRef != "storage:gcs:canary:unsupported" {
		t.Fatalf("unexpected evidence ref: %q", res.EvidenceRef)
	}

	// Verify no objects were written to storage
	if client.ObjectCount() != 0 {
		t.Fatalf("storage client object count = %d, want empty", client.ObjectCount())
	}

	// Verify recorded CapabilityCheck row
	if capRow == nil {
		t.Fatal("capRow is nil")
	}
	if capRow.Technique != storage.TechniqueStorageCanaryGCS {
		t.Fatalf("technique = %q, want %q", capRow.Technique, storage.TechniqueStorageCanaryGCS)
	}
	if capRow.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("row status = %q", capRow.Status)
	}
}

func TestGCSCanaryStorage_WriteVerifyDeleteCycle(t *testing.T) {
	rec := &mockCapabilityRecorder{}
	bucket := "acme-corp-gcs-audit"
	req := storage.GCSCanaryRequest{
		CheckID: "gcs-canary-cycle-1",
		Bucket:  bucket,
		Prefix:  "test-canaries",
	}

	client := storage.NewMemoryStorageClient()
	res, capRow, err := storage.ExecuteGCSCanaryValidation(context.Background(), rec, true, req, client)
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
	if capRow.Technique != storage.TechniqueStorageCanaryGCS {
		t.Fatalf("technique = %q", capRow.Technique)
	}
	if capRow.Status != db.CapabilityCheckTested {
		t.Fatalf("status = %q, want tested", capRow.Status)
	}
}

func TestGCSCanaryStorage_DeleteRunsOnFailure(t *testing.T) {
	rec := &mockCapabilityRecorder{}
	bucket := "acme-corp-gcs-failtest"
	req := storage.GCSCanaryRequest{
		CheckID: "gcs-canary-fail-delete",
		Bucket:  bucket,
		Prefix:  "test-canaries",
	}

	client := storage.NewMemoryStorageClient()
	client.FailGet = errors.New("simulated read error on canary object")

	res, capRow, err := storage.ExecuteGCSCanaryValidation(context.Background(), rec, true, req, client)
	if err == nil {
		t.Fatal("expected canary validation to return error on read failure")
	}
	if res == nil {
		t.Fatal("expected res to be non-nil")
	}
	if !res.Written {
		t.Fatal("canary object was written prior to read failure")
	}
	if res.Verified {
		t.Fatal("verification must be false when read failed")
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

func TestS3StorageClient_RealProviderOperations(t *testing.T) {
	storeMu := sync.Mutex{}
	store := make(map[string][]byte)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256") {
			t.Errorf("missing or invalid AWS4-HMAC-SHA256 Authorization header: %s", auth)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("X-Amz-Date") == "" || r.Header.Get("X-Amz-Content-Sha256") == "" {
			t.Errorf("missing required X-Amz headers")
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}

		key := r.URL.Path
		storeMu.Lock()
		defer storeMu.Unlock()

		switch r.Method {
		case "PUT":
			data, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "read error", http.StatusInternalServerError)
				return
			}
			store[key] = data
			w.WriteHeader(http.StatusOK)
		case "GET":
			val, ok := store[key]
			if !ok {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(val)
		case "DELETE":
			delete(store, key)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	client, err := storage.NewS3StorageClient("AKIAMOCKTEST12345678", "secretkey1234567890", "", "us-east-1", srv.URL)
	if err != nil {
		t.Fatalf("NewS3StorageClient failed: %v", err)
	}

	ctx := context.Background()
	bucket := "test-s3-bucket"
	objectKey := "audit/canary-1.txt"
	payload := []byte("forge-real-s3-provider-test-payload")

	// 1. PutObject
	if err := client.PutObject(ctx, bucket, objectKey, payload); err != nil {
		t.Fatalf("PutObject failed: %v", err)
	}

	// 2. GetObject
	got, err := client.GetObject(ctx, bucket, objectKey)
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("GetObject content mismatch: got %q, want %q", got, payload)
	}

	// 3. DeleteObject
	if err := client.DeleteObject(ctx, bucket, objectKey); err != nil {
		t.Fatalf("DeleteObject failed: %v", err)
	}

	// 4. Verify gone
	storeMu.Lock()
	count := len(store)
	storeMu.Unlock()
	if count != 0 {
		t.Fatalf("expected store to be empty after delete, has %d items", count)
	}
}

func TestGCSStorageClient_RealProviderOperations(t *testing.T) {
	storeMu := sync.Mutex{}
	store := make(map[string][]byte)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth != "Bearer mock-gcs-token-xyz" {
			t.Errorf("missing or invalid Bearer token: %s", auth)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		storeMu.Lock()
		defer storeMu.Unlock()

		if r.Method == "POST" && strings.Contains(r.URL.Path, "/upload/storage/v1/b/") {
			name := r.URL.Query().Get("name")
			data, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "read error", http.StatusInternalServerError)
				return
			}
			store[name] = data
			w.WriteHeader(http.StatusOK)
			return
		}

		if r.Method == "GET" && strings.Contains(r.URL.Path, "/storage/v1/b/") {
			// Extract object name
			parts := strings.Split(r.URL.Path, "/o/")
			if len(parts) < 2 {
				http.Error(w, "bad path", http.StatusBadRequest)
				return
			}
			val, ok := store[parts[1]]
			if !ok {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(val)
			return
		}

		if r.Method == "DELETE" && strings.Contains(r.URL.Path, "/storage/v1/b/") {
			parts := strings.Split(r.URL.Path, "/o/")
			if len(parts) >= 2 {
				delete(store, parts[1])
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}

		http.Error(w, "not handled", http.StatusBadRequest)
	}))
	defer srv.Close()

	client, err := storage.NewGCSStorageClient("mock-gcs-token-xyz", srv.URL)
	if err != nil {
		t.Fatalf("NewGCSStorageClient failed: %v", err)
	}

	ctx := context.Background()
	bucket := "test-gcs-bucket"
	objectKey := "audit/canary-gcs-1.txt"
	payload := []byte("forge-real-gcs-provider-test-payload")

	// 1. PutObject
	if err := client.PutObject(ctx, bucket, objectKey, payload); err != nil {
		t.Fatalf("PutObject failed: %v", err)
	}

	// 2. GetObject
	got, err := client.GetObject(ctx, bucket, objectKey)
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("GetObject content mismatch: got %q, want %q", got, payload)
	}

	// 3. DeleteObject
	if err := client.DeleteObject(ctx, bucket, objectKey); err != nil {
		t.Fatalf("DeleteObject failed: %v", err)
	}

	// 4. Verify gone
	storeMu.Lock()
	count := len(store)
	storeMu.Unlock()
	if count != 0 {
		t.Fatalf("expected store to be empty after delete, has %d items", count)
	}
}

func TestValidateS3Canary_ConstructsRealClientWhenNil(t *testing.T) {
	storeMu := sync.Mutex{}
	store := make(map[string][]byte)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.Path
		storeMu.Lock()
		defer storeMu.Unlock()
		switch r.Method {
		case "PUT":
			data, _ := io.ReadAll(r.Body)
			store[key] = data
			w.WriteHeader(http.StatusOK)
		case "GET":
			val, ok := store[key]
			if !ok {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(val)
		case "DELETE":
			delete(store, key)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAMOCKAUTO12345678")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secretkey-auto-client")
	t.Setenv("S3_ENDPOINT", srv.URL)
	t.Setenv("S3_BUCKET", "audit-auto-s3-bucket")

	s := &Server{}
	req := storage.S3CanaryRequest{
		CheckID: "s3-canary-auto-construct",
		Bucket:  "audit-auto-s3-bucket",
	}

	// Call ValidateS3Canary with nil client -> MUST construct real client and succeed
	res, capRow, err := s.ValidateS3Canary(context.Background(), req, nil)
	if err != nil {
		t.Fatalf("ValidateS3Canary with nil client failed: %v", err)
	}
	if res.Status != db.CapabilityCheckTested {
		t.Fatalf("status = %q, want tested", res.Status)
	}
	if !res.Written || !res.Verified || !res.Deleted || !res.NoObjectLeft {
		t.Fatalf("cycle flags incorrect: Written=%v, Verified=%v, Deleted=%v, NoObjectLeft=%v",
			res.Written, res.Verified, res.Deleted, res.NoObjectLeft)
	}
	if capRow == nil || capRow.Status != db.CapabilityCheckTested {
		t.Fatalf("capRow = %#v, want tested", capRow)
	}

	// Verify no objects left behind in server storage
	storeMu.Lock()
	count := len(store)
	storeMu.Unlock()
	if count != 0 {
		t.Fatalf("objects remaining in storage: %d", count)
	}
}

func TestValidateGCSCanary_ConstructsRealClientWhenNil(t *testing.T) {
	storeMu := sync.Mutex{}
	store := make(map[string][]byte)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		storeMu.Lock()
		defer storeMu.Unlock()
		if r.Method == "POST" {
			name := r.URL.Query().Get("name")
			data, _ := io.ReadAll(r.Body)
			store[name] = data
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method == "GET" {
			parts := strings.Split(r.URL.Path, "/o/")
			if len(parts) >= 2 {
				val, ok := store[parts[1]]
				if ok {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(val)
					return
				}
			}
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if r.Method == "DELETE" {
			parts := strings.Split(r.URL.Path, "/o/")
			if len(parts) >= 2 {
				delete(store, parts[1])
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}))
	defer srv.Close()

	t.Setenv("GCP_ACCESS_TOKEN", "mock-gcp-token-auto")
	t.Setenv("GCS_ENDPOINT", srv.URL)
	t.Setenv("GCS_BUCKET", "audit-auto-gcs-bucket")

	s := &Server{}
	req := storage.GCSCanaryRequest{
		CheckID: "gcs-canary-auto-construct",
		Bucket:  "audit-auto-gcs-bucket",
	}

	// Call ValidateGCSCanary with nil client -> MUST construct real client and succeed
	res, capRow, err := s.ValidateGCSCanary(context.Background(), req, nil)
	if err != nil {
		t.Fatalf("ValidateGCSCanary with nil client failed: %v", err)
	}
	if res.Status != db.CapabilityCheckTested {
		t.Fatalf("status = %q, want tested", res.Status)
	}
	if !res.Written || !res.Verified || !res.Deleted || !res.NoObjectLeft {
		t.Fatalf("cycle flags incorrect: Written=%v, Verified=%v, Deleted=%v, NoObjectLeft=%v",
			res.Written, res.Verified, res.Deleted, res.NoObjectLeft)
	}
	if capRow == nil || capRow.Status != db.CapabilityCheckTested {
		t.Fatalf("capRow = %#v, want tested", capRow)
	}

	// Verify no objects left behind in server storage
	storeMu.Lock()
	count := len(store)
	storeMu.Unlock()
	if count != 0 {
		t.Fatalf("objects remaining in storage: %d", count)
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
	var out storage.StorageCanaryResult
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

func TestStorageCanaryTools_RealExecutionWithConfiguredCreds(t *testing.T) {
	// S3 mock
	s3Store := make(map[string][]byte)
	s3Mu := sync.Mutex{}
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s3Mu.Lock()
		defer s3Mu.Unlock()
		switch r.Method {
		case "PUT":
			data, _ := io.ReadAll(r.Body)
			s3Store[r.URL.Path] = data
			w.WriteHeader(http.StatusOK)
		case "GET":
			val, ok := s3Store[r.URL.Path]
			if ok {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(val)
				return
			}
			http.Error(w, "not found", http.StatusNotFound)
		case "DELETE":
			delete(s3Store, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer s3Srv.Close()

	// GCS mock
	gcsStore := make(map[string][]byte)
	gcsMu := sync.Mutex{}
	gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gcsMu.Lock()
		defer gcsMu.Unlock()
		if r.Method == "POST" {
			name := r.URL.Query().Get("name")
			data, _ := io.ReadAll(r.Body)
			gcsStore[name] = data
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method == "GET" {
			parts := strings.Split(r.URL.Path, "/o/")
			if len(parts) >= 2 {
				val, ok := gcsStore[parts[1]]
				if ok {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(val)
					return
				}
			}
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if r.Method == "DELETE" {
			parts := strings.Split(r.URL.Path, "/o/")
			if len(parts) >= 2 {
				delete(gcsStore, parts[1])
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}))
	defer gcsSrv.Close()

	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAMOCKTOOL123")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secretkey-tool-s3")
	t.Setenv("S3_ENDPOINT", s3Srv.URL)
	t.Setenv("S3_BUCKET", "tool-s3-bucket")

	t.Setenv("GCP_ACCESS_TOKEN", "mock-gcp-token-tool")
	t.Setenv("GCS_ENDPOINT", gcsSrv.URL)
	t.Setenv("GCS_BUCKET", "tool-gcs-bucket")

	s := &Server{}
	tools := s.storageCanaryTools()

	var s3Tool, gcsTool actool.CoreTool
	for _, tool := range tools {
		if tool.Name() == "s3_canary_validate" {
			s3Tool = tool
		} else if tool.Name() == "gcs_canary_validate" {
			gcsTool = tool
		}
	}

	// 1. Run s3_canary_validate tool with configured creds
	s3Payload, _ := json.Marshal(map[string]any{
		"check_id": "tool-s3-real",
		"bucket":   "tool-s3-bucket",
	})
	s3Res, err := s3Tool.Call(context.Background(), s3Payload, nil)
	if err != nil {
		t.Fatalf("s3Tool call failed: %v", err)
	}
	var s3Out storage.StorageCanaryResult
	if err := json.Unmarshal([]byte(s3Res.Flatten()), &s3Out); err != nil {
		t.Fatalf("unmarshal s3 tool out: %v", err)
	}
	if s3Out.Status != db.CapabilityCheckTested {
		t.Fatalf("s3 tool status = %q, want tested", s3Out.Status)
	}
	if !s3Out.Written || !s3Out.Verified || !s3Out.Deleted || !s3Out.NoObjectLeft {
		t.Fatalf("s3 tool cycle flags mismatch: %+v", s3Out)
	}

	// 2. Run gcs_canary_validate tool with configured creds
	gcsPayload, _ := json.Marshal(map[string]any{
		"check_id": "tool-gcs-real",
		"bucket":   "tool-gcs-bucket",
	})
	gcsRes, err := gcsTool.Call(context.Background(), gcsPayload, nil)
	if err != nil {
		t.Fatalf("gcsTool call failed: %v", err)
	}
	var gcsOut storage.StorageCanaryResult
	if err := json.Unmarshal([]byte(gcsRes.Flatten()), &gcsOut); err != nil {
		t.Fatalf("unmarshal gcs tool out: %v", err)
	}
	if gcsOut.Status != db.CapabilityCheckTested {
		t.Fatalf("gcs tool status = %q, want tested", gcsOut.Status)
	}
	if !gcsOut.Written || !gcsOut.Verified || !gcsOut.Deleted || !gcsOut.NoObjectLeft {
		t.Fatalf("gcs tool cycle flags mismatch: %+v", gcsOut)
	}
}

func TestStorageCanary_DBPersistenceWhenConfigured(t *testing.T) {
	_, pg, _ := newVaultTestServer(t)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM capability_checks WHERE technique IN ($1,$2)`,
			storage.TechniqueStorageCanaryS3, storage.TechniqueStorageCanaryGCS)
	})

	// S3 validation against real DB
	client := storage.NewMemoryStorageClient()
	s3Req := storage.S3CanaryRequest{
		CheckID: "db-test-s3-cycle",
		Bucket:  "db-test-bucket",
	}
	res, row, err := storage.ExecuteS3CanaryValidation(context.Background(), pg, true, s3Req, client)
	if err != nil {
		t.Fatalf("ExecuteS3CanaryValidation: %v", err)
	}
	if res.Status != db.CapabilityCheckTested || row.ID == 0 {
		t.Fatalf("res = %#v, row = %#v", res, row)
	}

	latest, err := pg.LatestCapabilityCheck(storage.TechniqueStorageCanaryS3, "db-test-s3-cycle")
	if err != nil {
		t.Fatalf("LatestCapabilityCheck: %v", err)
	}
	if latest.ID != row.ID || latest.Status != db.CapabilityCheckTested {
		t.Fatalf("latest = %#v", latest)
	}

	// GCS unsupported validation against real DB
	gcsReq := storage.GCSCanaryRequest{
		CheckID: "db-test-gcs-unsupported",
		Bucket:  "db-test-gcs-bucket",
	}
	gcsRes, gcsRow, err := storage.ExecuteGCSCanaryValidation(context.Background(), pg, false, gcsReq, client)
	if err != nil {
		t.Fatalf("ExecuteGCSCanaryValidation: %v", err)
	}
	if gcsRes.Status != db.CapabilityCheckUnsupported || gcsRow.ID == 0 {
		t.Fatalf("gcsRes = %#v, gcsRow = %#v", gcsRes, gcsRow)
	}

	latestGCS, err := pg.LatestCapabilityCheck(storage.TechniqueStorageCanaryGCS, "db-test-gcs-unsupported")
	if err != nil {
		t.Fatalf("LatestCapabilityCheck: %v", err)
	}
	if latestGCS.ID != gcsRow.ID || latestGCS.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("latestGCS = %#v", latestGCS)
	}
}
