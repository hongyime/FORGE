package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"forge/db"
	actool "forge/internal/norma/tool"
	"forge/server/storage"
)

const (
	settingS3Bucket  = "s3_canary_bucket"
	settingGCSBucket = "gcs_canary_bucket"
)

// HasS3Credentials checks (read-only) whether FORGE has S3 credentials and target bucket configured.
// Presence only, never values.
func HasS3Credentials(s *Server, bucket string) bool {
	hasAWS := HasAWSCredentials(s)
	if !hasAWS {
		return false
	}
	targetBucket := strings.TrimSpace(bucket)
	if targetBucket != "" {
		return true
	}
	if s != nil && s.m != nil && s.m.pg != nil {
		if v, ok, _ := s.m.pg.GetSetting(settingS3Bucket); ok && strings.TrimSpace(v) != "" {
			return true
		}
	}
	if b := strings.TrimSpace(os.Getenv("S3_CANARY_BUCKET")); b != "" {
		return true
	}
	if b := strings.TrimSpace(os.Getenv("S3_BUCKET")); b != "" {
		return true
	}
	return false
}

// HasGCSCredentials checks (read-only) whether FORGE has GCS credentials and target bucket configured.
// Presence only, never values.
func HasGCSCredentials(s *Server, bucket string) bool {
	hasGCP := false
	if s != nil && s.m != nil && s.m.pg != nil {
		if _, ok, err := s.gcpCreds(); err == nil && ok {
			hasGCP = true
		}
	}
	if !hasGCP {
		if credFile := strings.TrimSpace(os.Getenv("GOOGLE_APPLICATION_CREDENTIALS")); credFile != "" {
			if st, err := os.Stat(credFile); err == nil && !st.IsDir() {
				hasGCP = true
			}
		}
		if tok := strings.TrimSpace(os.Getenv("GCP_ACCESS_TOKEN")); tok != "" {
			hasGCP = true
		}
	}
	if !hasGCP {
		return false
	}
	targetBucket := strings.TrimSpace(bucket)
	if targetBucket != "" {
		return true
	}
	if s != nil && s.m != nil && s.m.pg != nil {
		if v, ok, _ := s.m.pg.GetSetting(settingGCSBucket); ok && strings.TrimSpace(v) != "" {
			return true
		}
	}
	if b := strings.TrimSpace(os.Getenv("GCS_CANARY_BUCKET")); b != "" {
		return true
	}
	if b := strings.TrimSpace(os.Getenv("GCS_BUCKET")); b != "" {
		return true
	}
	return false
}

func (s *Server) capabilityRecorder() db.CapabilityCheckRecorder {
	if s != nil && s.m != nil && s.m.pg != nil {
		return s.m.pg
	}
	return nil
}

func (s *Server) s3StorageClient(bucket string) (storage.StorageClient, error) {
	if s != nil && s.m != nil && s.m.pg != nil {
		creds, ok, err := s.awsCreds()
		if err == nil && ok {
			endpoint := strings.TrimSpace(os.Getenv("S3_ENDPOINT"))
			return storage.NewS3StorageClient(creds.AccessKeyID, creds.SecretAccessKey, creds.SessionToken, creds.Region, endpoint)
		}
	}
	return storage.NewS3StorageClientFromEnv(bucket)
}

func (s *Server) gcsStorageClient(bucket string) (storage.StorageClient, error) {
	if s != nil && s.m != nil && s.m.pg != nil {
		creds, ok, err := s.gcpCreds()
		if err == nil && ok && strings.TrimSpace(creds.AccessToken) != "" {
			endpoint := strings.TrimSpace(os.Getenv("GCS_ENDPOINT"))
			return storage.NewGCSStorageClient(creds.AccessToken, endpoint)
		}
	}
	return storage.NewGCSStorageClientFromEnv(bucket)
}

// ValidateS3Canary executes S3 canary validation on Server.
func (s *Server) ValidateS3Canary(ctx context.Context, req storage.S3CanaryRequest, client storage.StorageClient) (*storage.StorageCanaryResult, *db.CapabilityCheck, error) {
	var recorder db.CapabilityCheckRecorder
	if s != nil && s.m != nil && s.m.pg != nil {
		recorder = s.m.pg
	}
	hasCreds := HasS3Credentials(s, req.Bucket)
	if !hasCreds {
		return storage.ExecuteS3CanaryValidation(ctx, recorder, false, req, client)
	}
	if client == nil {
		var err error
		client, err = s.s3StorageClient(req.Bucket)
		if err != nil {
			return storage.RecordUnsupportedS3Canary(ctx, recorder, req.CheckID, req.Bucket, fmt.Sprintf("cannot construct S3 storage client: %v", err))
		}
	}
	return storage.ExecuteS3CanaryValidation(ctx, recorder, true, req, client)
}

// ValidateGCSCanary executes GCS canary validation on Server.
func (s *Server) ValidateGCSCanary(ctx context.Context, req storage.GCSCanaryRequest, client storage.StorageClient) (*storage.StorageCanaryResult, *db.CapabilityCheck, error) {
	var recorder db.CapabilityCheckRecorder
	if s != nil && s.m != nil && s.m.pg != nil {
		recorder = s.m.pg
	}
	hasCreds := HasGCSCredentials(s, req.Bucket)
	if !hasCreds {
		return storage.ExecuteGCSCanaryValidation(ctx, recorder, false, req, client)
	}
	if client == nil {
		var err error
		client, err = s.gcsStorageClient(req.Bucket)
		if err != nil {
			return storage.RecordUnsupportedGCSCanary(ctx, recorder, req.CheckID, req.Bucket, fmt.Sprintf("cannot construct GCS storage client: %v", err))
		}
	}
	return storage.ExecuteGCSCanaryValidation(ctx, recorder, true, req, client)
}

// storageCanaryTools returns worker tools for storage canary validation.
func (s *Server) storageCanaryTools() []actool.CoreTool {
	s3Tool := wrTool("s3_canary_validate",
		"Validate S3 write, read and guaranteed defer-delete canary lifecycle. If credentials are not configured, records an unsupported capability decision.",
		objSchema(map[string]any{
			"check_id": strParam("optional check ID"),
			"bucket":   strParam("target S3 bucket name"),
			"prefix":   strParam("optional object key prefix"),
		}, "bucket"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req storage.S3CanaryRequest
			_ = json.Unmarshal(in, &req)
			var client storage.StorageClient
			if HasS3Credentials(s, req.Bucket) {
				var err error
				client, err = s.s3StorageClient(req.Bucket)
				if err != nil {
					res, _, _ := storage.RecordUnsupportedS3Canary(ctx, s.capabilityRecorder(), req.CheckID, req.Bucket, fmt.Sprintf("construct S3 storage client: %v", err))
					data, _ := json.Marshal(res)
					return actool.Text(string(data)), nil
				}
			}
			res, _, err := s.ValidateS3Canary(ctx, req, client)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			data, _ := json.Marshal(res)
			return actool.Text(string(data)), nil
		},
	)

	gcsTool := wrTool("gcs_canary_validate",
		"Validate GCS write, read and guaranteed defer-delete canary lifecycle. If credentials are not configured, records an unsupported capability decision.",
		objSchema(map[string]any{
			"check_id": strParam("optional check ID"),
			"bucket":   strParam("target GCS bucket name"),
			"prefix":   strParam("optional object key prefix"),
		}, "bucket"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req storage.GCSCanaryRequest
			_ = json.Unmarshal(in, &req)
			var client storage.StorageClient
			if HasGCSCredentials(s, req.Bucket) {
				var err error
				client, err = s.gcsStorageClient(req.Bucket)
				if err != nil {
					res, _, _ := storage.RecordUnsupportedGCSCanary(ctx, s.capabilityRecorder(), req.CheckID, req.Bucket, fmt.Sprintf("construct GCS storage client: %v", err))
					data, _ := json.Marshal(res)
					return actool.Text(string(data)), nil
				}
			}
			res, _, err := s.ValidateGCSCanary(ctx, req, client)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			data, _ := json.Marshal(res)
			return actool.Text(string(data)), nil
		},
	)

	return []actool.CoreTool{s3Tool, gcsTool}
}

func init() {
	registerCloudCapabilityProvider((*Server).storageCanaryTools)
}
