package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"forge/db"
	actool "forge/internal/norma/tool"
)

const (
	TechniqueStorageCanaryS3  = "canary_storage_s3"
	TechniqueStorageCanaryGCS = "canary_storage_gcs"

	DefaultS3CanaryCheckID  = "s3-canary-validation"
	DefaultGCSCanaryCheckID = "gcs-canary-validation"

	settingS3Bucket  = "s3_canary_bucket"
	settingGCSBucket = "gcs_canary_bucket"
)

// StorageClient defines the interface for object storage operations.
type StorageClient interface {
	PutObject(ctx context.Context, bucket, key string, data []byte) error
	GetObject(ctx context.Context, bucket, key string) ([]byte, error)
	DeleteObject(ctx context.Context, bucket, key string) error
}

// MemoryStorageClient is an in-memory StorageClient implementation for tests and local validation.
type MemoryStorageClient struct {
	mu          sync.Mutex
	objects     map[string]map[string][]byte
	DeletedKeys []string
	FailGet     error
	FailPut     error
	FailDel     error
}

// NewMemoryStorageClient creates a clean MemoryStorageClient.
func NewMemoryStorageClient() *MemoryStorageClient {
	return &MemoryStorageClient{
		objects: make(map[string]map[string][]byte),
	}
}

func (m *MemoryStorageClient) PutObject(_ context.Context, bucket, key string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.FailPut != nil {
		return m.FailPut
	}
	if m.objects[bucket] == nil {
		m.objects[bucket] = make(map[string][]byte)
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	m.objects[bucket][key] = cp
	return nil
}

func (m *MemoryStorageClient) GetObject(_ context.Context, bucket, key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.FailGet != nil {
		return nil, m.FailGet
	}
	bMap, ok := m.objects[bucket]
	if !ok {
		return nil, fmt.Errorf("bucket %q not found", bucket)
	}
	val, ok := bMap[key]
	if !ok {
		return nil, fmt.Errorf("object %q not found in bucket %q", key, bucket)
	}
	cp := make([]byte, len(val))
	copy(cp, val)
	return cp, nil
}

func (m *MemoryStorageClient) DeleteObject(_ context.Context, bucket, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.DeletedKeys = append(m.DeletedKeys, key)
	if m.FailDel != nil {
		return m.FailDel
	}
	if bMap, ok := m.objects[bucket]; ok {
		delete(bMap, key)
	}
	return nil
}

// ObjectExists checks whether an object is currently stored in bucket.
func (m *MemoryStorageClient) ObjectExists(bucket, key string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if bMap, ok := m.objects[bucket]; ok {
		_, ok := bMap[key]
		return ok
	}
	return false
}

// S3StorageClient performs real S3 operations using AWS SigV4 signed HTTP requests.
type S3StorageClient struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Region          string
	Endpoint        string // Optional custom endpoint, e.g. for testing
	HTTPClient      *http.Client
}

// NewS3StorageClient creates a real S3StorageClient from credentials.
func NewS3StorageClient(accessKeyID, secretAccessKey, sessionToken, region, endpoint string) (*S3StorageClient, error) {
	accessKeyID = strings.TrimSpace(accessKeyID)
	secretAccessKey = strings.TrimSpace(secretAccessKey)
	if accessKeyID == "" || secretAccessKey == "" {
		return nil, errors.New("AWS access key ID and secret access key are required for S3 storage client")
	}
	region = strings.TrimSpace(region)
	if region == "" {
		region = "us-east-1"
	}
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		endpoint = strings.TrimSpace(os.Getenv("S3_ENDPOINT"))
	}
	return &S3StorageClient{
		AccessKeyID:     accessKeyID,
		SecretAccessKey: secretAccessKey,
		SessionToken:    strings.TrimSpace(sessionToken),
		Region:          region,
		Endpoint:        endpoint,
		HTTPClient:      &http.Client{Timeout: 30 * time.Second},
	}, nil
}

func (c *S3StorageClient) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (c *S3StorageClient) s3URL(bucket, key string) string {
	key = strings.TrimLeft(key, "/")
	if c.Endpoint != "" {
		return fmt.Sprintf("%s/%s/%s", strings.TrimRight(c.Endpoint, "/"), bucket, key)
	}
	reg := c.Region
	if reg == "" || reg == "us-east-1" {
		return fmt.Sprintf("https://%s.s3.amazonaws.com/%s", bucket, key)
	}
	return fmt.Sprintf("https://%s.s3.%s.amazonaws.com/%s", bucket, reg, key)
}

func (c *S3StorageClient) PutObject(ctx context.Context, bucket, key string, data []byte) error {
	targetURL := c.s3URL(bucket, key)
	req, err := http.NewRequestWithContext(ctx, "PUT", targetURL, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("create S3 PUT request: %w", err)
	}
	req.Header.Set("Content-Length", strconv.Itoa(len(data)))
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")

	reg := c.Region
	if reg == "" {
		reg = "us-east-1"
	}
	if err := signAWSV4(req, data, "s3", reg, c.AccessKeyID, c.SecretAccessKey, c.SessionToken, time.Now()); err != nil {
		return fmt.Errorf("sign S3 PUT request: %w", err)
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("execute S3 PUT request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("S3 PUT returned status %d: %s", resp.StatusCode, string(body))
	}
	return nil
}

func (c *S3StorageClient) GetObject(ctx context.Context, bucket, key string) ([]byte, error) {
	targetURL := c.s3URL(bucket, key)
	req, err := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create S3 GET request: %w", err)
	}
	reg := c.Region
	if reg == "" {
		reg = "us-east-1"
	}
	if err := signAWSV4(req, nil, "s3", reg, c.AccessKeyID, c.SecretAccessKey, c.SessionToken, time.Now()); err != nil {
		return nil, fmt.Errorf("sign S3 GET request: %w", err)
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("execute S3 GET request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("S3 GET returned status %d: %s", resp.StatusCode, string(body))
	}
	return io.ReadAll(io.LimitReader(resp.Body, 10<<20))
}

func (c *S3StorageClient) DeleteObject(ctx context.Context, bucket, key string) error {
	targetURL := c.s3URL(bucket, key)
	req, err := http.NewRequestWithContext(ctx, "DELETE", targetURL, nil)
	if err != nil {
		return fmt.Errorf("create S3 DELETE request: %w", err)
	}
	reg := c.Region
	if reg == "" {
		reg = "us-east-1"
	}
	if err := signAWSV4(req, nil, "s3", reg, c.AccessKeyID, c.SecretAccessKey, c.SessionToken, time.Now()); err != nil {
		return fmt.Errorf("sign S3 DELETE request: %w", err)
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("execute S3 DELETE request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("S3 DELETE returned status %d: %s", resp.StatusCode, string(body))
	}
	return nil
}

// GCSStorageClient performs real GCS operations using HTTP requests with Bearer token authentication.
type GCSStorageClient struct {
	AccessToken string
	Endpoint    string // Optional custom endpoint, e.g. for testing
	HTTPClient  *http.Client
}

// NewGCSStorageClient creates a real GCSStorageClient from credentials.
func NewGCSStorageClient(accessToken, endpoint string) (*GCSStorageClient, error) {
	accessToken = strings.TrimSpace(accessToken)
	if accessToken == "" {
		return nil, errors.New("GCP access token is required for GCS storage client")
	}
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		endpoint = strings.TrimSpace(os.Getenv("GCS_ENDPOINT"))
	}
	if endpoint == "" {
		endpoint = "https://storage.googleapis.com"
	}
	return &GCSStorageClient{
		AccessToken: accessToken,
		Endpoint:    strings.TrimRight(endpoint, "/"),
		HTTPClient:  &http.Client{Timeout: 30 * time.Second},
	}, nil
}

func (c *GCSStorageClient) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (c *GCSStorageClient) PutObject(ctx context.Context, bucket, key string, data []byte) error {
	endpoint := c.Endpoint
	if endpoint == "" {
		endpoint = "https://storage.googleapis.com"
	}
	targetURL := fmt.Sprintf("%s/upload/storage/v1/b/%s/o?uploadType=media&name=%s",
		strings.TrimRight(endpoint, "/"), url.PathEscape(bucket), url.QueryEscape(key))

	req, err := http.NewRequestWithContext(ctx, "POST", targetURL, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("create GCS upload request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.AccessToken)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Length", strconv.Itoa(len(data)))

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("execute GCS upload request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("GCS upload returned status %d: %s", resp.StatusCode, string(body))
	}
	return nil
}

func (c *GCSStorageClient) GetObject(ctx context.Context, bucket, key string) ([]byte, error) {
	endpoint := c.Endpoint
	if endpoint == "" {
		endpoint = "https://storage.googleapis.com"
	}
	targetURL := fmt.Sprintf("%s/storage/v1/b/%s/o/%s?alt=media",
		strings.TrimRight(endpoint, "/"), url.PathEscape(bucket), url.PathEscape(key))

	req, err := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create GCS download request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.AccessToken)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("execute GCS download request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("GCS download returned status %d: %s", resp.StatusCode, string(body))
	}
	return io.ReadAll(io.LimitReader(resp.Body, 10<<20))
}

func (c *GCSStorageClient) DeleteObject(ctx context.Context, bucket, key string) error {
	endpoint := c.Endpoint
	if endpoint == "" {
		endpoint = "https://storage.googleapis.com"
	}
	targetURL := fmt.Sprintf("%s/storage/v1/b/%s/o/%s",
		strings.TrimRight(endpoint, "/"), url.PathEscape(bucket), url.PathEscape(key))

	req, err := http.NewRequestWithContext(ctx, "DELETE", targetURL, nil)
	if err != nil {
		return fmt.Errorf("create GCS delete request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.AccessToken)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("execute GCS delete request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("GCS delete returned status %d: %s", resp.StatusCode, string(body))
	}
	return nil
}

// S3CanaryRequest defines parameters for S3 canary validation.
type S3CanaryRequest struct {
	CheckID string `json:"check_id,omitempty"`
	Bucket  string `json:"bucket,omitempty"`
	Prefix  string `json:"prefix,omitempty"`
}

// GCSCanaryRequest defines parameters for GCS canary validation.
type GCSCanaryRequest struct {
	CheckID string `json:"check_id,omitempty"`
	Bucket  string `json:"bucket,omitempty"`
	Prefix  string `json:"prefix,omitempty"`
}

// StorageCanaryResult captures the cycle verification details and cleanup assurance.
type StorageCanaryResult struct {
	Provider     string        `json:"provider"`
	Bucket       string        `json:"bucket"`
	Key          string        `json:"key"`
	Status       string        `json:"status"` // "tested", "unsupported"
	Written      bool          `json:"written"`
	Verified     bool          `json:"verified"`
	Deleted      bool          `json:"deleted"`
	NoObjectLeft bool          `json:"no_object_left"`
	Duration     time.Duration `json:"duration"`
	EvidenceRef  string        `json:"evidence_ref"`
	Reason       string        `json:"reason,omitempty"`
	Error        string        `json:"error,omitempty"`
}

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

func (s *Server) s3StorageClient(bucket string) (StorageClient, error) {
	if s != nil && s.m != nil && s.m.pg != nil {
		creds, ok, err := s.awsCreds()
		if err == nil && ok {
			endpoint := strings.TrimSpace(os.Getenv("S3_ENDPOINT"))
			return NewS3StorageClient(creds.AccessKeyID, creds.SecretAccessKey, creds.SessionToken, creds.Region, endpoint)
		}
	}
	return newS3StorageClientFromEnv(bucket)
}

func newS3StorageClientFromEnv(_ string) (StorageClient, error) {
	key := strings.TrimSpace(os.Getenv("AWS_ACCESS_KEY_ID"))
	sec := strings.TrimSpace(os.Getenv("AWS_SECRET_ACCESS_KEY"))
	if key == "" || sec == "" {
		return nil, errors.New("AWS credentials not configured in environment")
	}
	reg := strings.TrimSpace(os.Getenv("AWS_REGION"))
	if reg == "" {
		reg = strings.TrimSpace(os.Getenv("AWS_DEFAULT_REGION"))
	}
	tok := strings.TrimSpace(os.Getenv("AWS_SESSION_TOKEN"))
	endpoint := strings.TrimSpace(os.Getenv("S3_ENDPOINT"))
	return NewS3StorageClient(key, sec, tok, reg, endpoint)
}

func (s *Server) gcsStorageClient(bucket string) (StorageClient, error) {
	if s != nil && s.m != nil && s.m.pg != nil {
		creds, ok, err := s.gcpCreds()
		if err == nil && ok && strings.TrimSpace(creds.AccessToken) != "" {
			endpoint := strings.TrimSpace(os.Getenv("GCS_ENDPOINT"))
			return NewGCSStorageClient(creds.AccessToken, endpoint)
		}
	}
	return newGCSStorageClientFromEnv(bucket)
}

func newGCSStorageClientFromEnv(_ string) (StorageClient, error) {
	tok := strings.TrimSpace(os.Getenv("GCP_ACCESS_TOKEN"))
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("GCP_TOKEN"))
	}
	if tok == "" {
		return nil, errors.New("GCP access token not configured in environment")
	}
	endpoint := strings.TrimSpace(os.Getenv("GCS_ENDPOINT"))
	return NewGCSStorageClient(tok, endpoint)
}

func recordUnsupportedS3Canary(_ context.Context, recorder db.CapabilityCheckRecorder, checkID, bucket, reason string) (*StorageCanaryResult, *db.CapabilityCheck, error) {
	if strings.TrimSpace(checkID) == "" {
		checkID = DefaultS3CanaryCheckID
	}
	capRow := db.CapabilityCheck{
		Technique:     TechniqueStorageCanaryS3,
		CheckID:       checkID,
		ReadOnly:      false,
		Status:        db.CapabilityCheckUnsupported,
		Duration:      0,
		FailureReason: reason,
		EvidenceRef:   "storage:s3:canary:unsupported",
	}
	var persisted *db.CapabilityCheck = &capRow
	if recorder != nil {
		persisted, _ = recorder.CreateCapabilityCheck(capRow)
	}
	res := &StorageCanaryResult{
		Provider:     "s3",
		Bucket:       bucket,
		Status:       db.CapabilityCheckUnsupported,
		EvidenceRef:  capRow.EvidenceRef,
		Reason:       reason,
		NoObjectLeft: true,
	}
	return res, persisted, nil
}

func recordUnsupportedGCSCanary(_ context.Context, recorder db.CapabilityCheckRecorder, checkID, bucket, reason string) (*StorageCanaryResult, *db.CapabilityCheck, error) {
	if strings.TrimSpace(checkID) == "" {
		checkID = DefaultGCSCanaryCheckID
	}
	capRow := db.CapabilityCheck{
		Technique:     TechniqueStorageCanaryGCS,
		CheckID:       checkID,
		ReadOnly:      false,
		Status:        db.CapabilityCheckUnsupported,
		Duration:      0,
		FailureReason: reason,
		EvidenceRef:   "storage:gcs:canary:unsupported",
	}
	var persisted *db.CapabilityCheck = &capRow
	if recorder != nil {
		persisted, _ = recorder.CreateCapabilityCheck(capRow)
	}
	res := &StorageCanaryResult{
		Provider:     "gcs",
		Bucket:       bucket,
		Status:       db.CapabilityCheckUnsupported,
		EvidenceRef:  capRow.EvidenceRef,
		Reason:       reason,
		NoObjectLeft: true,
	}
	return res, persisted, nil
}

// executeCanaryValidationCycle runs the write -> verify -> defer-guaranteed delete cycle.
// The defer guarantees that DeleteObject is called even if GetObject or verification fails,
// ensuring no canary object is left behind.
func executeCanaryValidationCycle(ctx context.Context, provider, bucket, prefix string, client StorageClient) (*StorageCanaryResult, error) {
	if client == nil {
		return nil, errors.New("storage client is required")
	}
	bucket = strings.TrimSpace(bucket)
	if bucket == "" {
		return nil, errors.New("bucket name is required")
	}
	if strings.TrimSpace(prefix) == "" {
		prefix = "forge-canary"
	}

	tokenBytes := make([]byte, 16)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, fmt.Errorf("generate canary token: %w", err)
	}
	nonce := hex.EncodeToString(tokenBytes)
	key := fmt.Sprintf("%s/%d-%s.txt", prefix, time.Now().UnixNano(), nonce)
	payload := []byte(fmt.Sprintf("forge-storage-canary-%s-%s-%s", provider, bucket, nonce))

	res := &StorageCanaryResult{
		Provider: provider,
		Bucket:   bucket,
		Key:      key,
	}

	// 1. Write canary object
	if err := client.PutObject(ctx, bucket, key, payload); err != nil {
		res.Error = fmt.Sprintf("write failed: %v", err)
		return res, fmt.Errorf("write canary object: %w", err)
	}
	res.Written = true

	// 2. CRITICAL DEFER: Guaranteed deletion executes even on verification failure.
	defer func() {
		delCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := client.DeleteObject(delCtx, bucket, key); err != nil {
			res.Deleted = false
			res.NoObjectLeft = false
			if res.Error == "" {
				res.Error = fmt.Sprintf("defer delete failed: %v", err)
			}
		} else {
			res.Deleted = true
			res.NoObjectLeft = true
		}
	}()

	// 3. Verify readable
	data, err := client.GetObject(ctx, bucket, key)
	if err != nil {
		res.Error = fmt.Sprintf("verify read failed: %v", err)
		return res, fmt.Errorf("verify read canary: %w", err)
	}
	if !bytes.Equal(data, payload) {
		res.Error = fmt.Sprintf("verify content mismatch: got %d bytes, want %d bytes", len(data), len(payload))
		return res, errors.New(res.Error)
	}
	res.Verified = true
	return res, nil
}

// ExecuteS3CanaryValidation validates S3 canary storage.
// If hasCreds is false, it records an unsupported CapabilityCheck row with a clear reason,
// without attempting any live API calls or fabricating credentials.
// If hasCreds is true, it executes write -> verify -> defer-guaranteed delete cycle,
// asserting that the object was deleted and no canary object was left behind.
func ExecuteS3CanaryValidation(ctx context.Context, recorder db.CapabilityCheckRecorder, hasCreds bool, req S3CanaryRequest, client StorageClient) (*StorageCanaryResult, *db.CapabilityCheck, error) {
	start := time.Now()
	checkID := req.CheckID
	if strings.TrimSpace(checkID) == "" {
		checkID = DefaultS3CanaryCheckID
	}

	if !hasCreds {
		duration := time.Since(start)
		capRow := db.CapabilityCheck{
			Technique:     TechniqueStorageCanaryS3,
			CheckID:       checkID,
			ReadOnly:      false,
			Status:        db.CapabilityCheckUnsupported,
			Duration:      duration,
			FailureReason: "S3 credentials or target bucket not configured",
			EvidenceRef:   "storage:s3:canary:unsupported",
		}
		var persisted *db.CapabilityCheck = &capRow
		if recorder != nil {
			var err error
			persisted, err = recorder.CreateCapabilityCheck(capRow)
			if err != nil {
				return nil, nil, fmt.Errorf("record unsupported capability check: %w", err)
			}
		}
		res := &StorageCanaryResult{
			Provider:     "s3",
			Bucket:       req.Bucket,
			Status:       db.CapabilityCheckUnsupported,
			Duration:     duration,
			EvidenceRef:  capRow.EvidenceRef,
			Reason:       capRow.FailureReason,
			NoObjectLeft: true,
		}
		return res, persisted, nil
	}

	if client == nil {
		var err error
		client, err = newS3StorageClientFromEnv(req.Bucket)
		if err != nil {
			return recordUnsupportedS3Canary(ctx, recorder, checkID, req.Bucket, fmt.Sprintf("S3 storage client not provided and environment client construction failed: %v", err))
		}
	}

	cycleRes, cycleErr := executeCanaryValidationCycle(ctx, "s3", req.Bucket, req.Prefix, client)
	duration := time.Since(start)
	if cycleRes == nil {
		cycleRes = &StorageCanaryResult{Provider: "s3", Bucket: req.Bucket}
	}
	cycleRes.Duration = duration

	if cycleErr != nil {
		cycleRes.Status = db.CapabilityCheckUnsupported
		capRow := db.CapabilityCheck{
			Technique:     TechniqueStorageCanaryS3,
			CheckID:       checkID,
			ReadOnly:      false,
			Status:        db.CapabilityCheckUnsupported,
			Duration:      duration,
			FailureReason: cycleErr.Error(),
			EvidenceRef:   fmt.Sprintf("storage:s3:canary:failed:key=%s", cycleRes.Key),
		}
		var persisted *db.CapabilityCheck = &capRow
		if recorder != nil {
			persisted, _ = recorder.CreateCapabilityCheck(capRow)
		}
		return cycleRes, persisted, cycleErr
	}

	cycleRes.Status = db.CapabilityCheckTested
	cycleRes.EvidenceRef = fmt.Sprintf("storage:s3:canary:%s/%s:cycle_verified_and_deleted", cycleRes.Bucket, cycleRes.Key)
	capRow := db.CapabilityCheck{
		Technique:   TechniqueStorageCanaryS3,
		CheckID:     checkID,
		ReadOnly:    false,
		Status:      db.CapabilityCheckTested,
		Duration:    duration,
		EvidenceRef: cycleRes.EvidenceRef,
	}
	var persisted *db.CapabilityCheck = &capRow
	if recorder != nil {
		var err error
		persisted, err = recorder.CreateCapabilityCheck(capRow)
		if err != nil {
			return nil, nil, fmt.Errorf("record capability check: %w", err)
		}
	}
	return cycleRes, persisted, nil
}

// ExecuteGCSCanaryValidation validates GCS canary storage.
// If hasCreds is false, it records an unsupported CapabilityCheck row with a clear reason,
// without attempting any live API calls or fabricating credentials.
// If hasCreds is true, it executes write -> verify -> defer-guaranteed delete cycle,
// asserting that the object was deleted and no canary object was left behind.
func ExecuteGCSCanaryValidation(ctx context.Context, recorder db.CapabilityCheckRecorder, hasCreds bool, req GCSCanaryRequest, client StorageClient) (*StorageCanaryResult, *db.CapabilityCheck, error) {
	start := time.Now()
	checkID := req.CheckID
	if strings.TrimSpace(checkID) == "" {
		checkID = DefaultGCSCanaryCheckID
	}

	if !hasCreds {
		duration := time.Since(start)
		capRow := db.CapabilityCheck{
			Technique:     TechniqueStorageCanaryGCS,
			CheckID:       checkID,
			ReadOnly:      false,
			Status:        db.CapabilityCheckUnsupported,
			Duration:      duration,
			FailureReason: "GCS credentials or target bucket not configured",
			EvidenceRef:   "storage:gcs:canary:unsupported",
		}
		var persisted *db.CapabilityCheck = &capRow
		if recorder != nil {
			var err error
			persisted, err = recorder.CreateCapabilityCheck(capRow)
			if err != nil {
				return nil, nil, fmt.Errorf("record unsupported capability check: %w", err)
			}
		}
		res := &StorageCanaryResult{
			Provider:     "gcs",
			Bucket:       req.Bucket,
			Status:       db.CapabilityCheckUnsupported,
			Duration:     duration,
			EvidenceRef:  capRow.EvidenceRef,
			Reason:       capRow.FailureReason,
			NoObjectLeft: true,
		}
		return res, persisted, nil
	}

	if client == nil {
		var err error
		client, err = newGCSStorageClientFromEnv(req.Bucket)
		if err != nil {
			return recordUnsupportedGCSCanary(ctx, recorder, checkID, req.Bucket, fmt.Sprintf("GCS storage client not provided and environment client construction failed: %v", err))
		}
	}

	cycleRes, cycleErr := executeCanaryValidationCycle(ctx, "gcs", req.Bucket, req.Prefix, client)
	duration := time.Since(start)
	if cycleRes == nil {
		cycleRes = &StorageCanaryResult{Provider: "gcs", Bucket: req.Bucket}
	}
	cycleRes.Duration = duration

	if cycleErr != nil {
		cycleRes.Status = db.CapabilityCheckUnsupported
		capRow := db.CapabilityCheck{
			Technique:     TechniqueStorageCanaryGCS,
			CheckID:       checkID,
			ReadOnly:      false,
			Status:        db.CapabilityCheckUnsupported,
			Duration:      duration,
			FailureReason: cycleErr.Error(),
			EvidenceRef:   fmt.Sprintf("storage:gcs:canary:failed:key=%s", cycleRes.Key),
		}
		var persisted *db.CapabilityCheck = &capRow
		if recorder != nil {
			persisted, _ = recorder.CreateCapabilityCheck(capRow)
		}
		return cycleRes, persisted, cycleErr
	}

	cycleRes.Status = db.CapabilityCheckTested
	cycleRes.EvidenceRef = fmt.Sprintf("storage:gcs:canary:%s/%s:cycle_verified_and_deleted", cycleRes.Bucket, cycleRes.Key)
	capRow := db.CapabilityCheck{
		Technique:   TechniqueStorageCanaryGCS,
		CheckID:     checkID,
		ReadOnly:    false,
		Status:      db.CapabilityCheckTested,
		Duration:    duration,
		EvidenceRef: cycleRes.EvidenceRef,
	}
	var persisted *db.CapabilityCheck = &capRow
	if recorder != nil {
		var err error
		persisted, err = recorder.CreateCapabilityCheck(capRow)
		if err != nil {
			return nil, nil, fmt.Errorf("record capability check: %w", err)
		}
	}
	return cycleRes, persisted, nil
}

// ValidateS3Canary executes S3 canary validation on Server.
func (s *Server) ValidateS3Canary(ctx context.Context, req S3CanaryRequest, client StorageClient) (*StorageCanaryResult, *db.CapabilityCheck, error) {
	var recorder db.CapabilityCheckRecorder
	if s != nil && s.m != nil && s.m.pg != nil {
		recorder = s.m.pg
	}
	hasCreds := HasS3Credentials(s, req.Bucket)
	if !hasCreds {
		return ExecuteS3CanaryValidation(ctx, recorder, false, req, client)
	}
	if client == nil {
		var err error
		client, err = s.s3StorageClient(req.Bucket)
		if err != nil {
			return recordUnsupportedS3Canary(ctx, recorder, req.CheckID, req.Bucket, fmt.Sprintf("cannot construct S3 storage client: %v", err))
		}
	}
	return ExecuteS3CanaryValidation(ctx, recorder, true, req, client)
}

// ValidateGCSCanary executes GCS canary validation on Server.
func (s *Server) ValidateGCSCanary(ctx context.Context, req GCSCanaryRequest, client StorageClient) (*StorageCanaryResult, *db.CapabilityCheck, error) {
	var recorder db.CapabilityCheckRecorder
	if s != nil && s.m != nil && s.m.pg != nil {
		recorder = s.m.pg
	}
	hasCreds := HasGCSCredentials(s, req.Bucket)
	if !hasCreds {
		return ExecuteGCSCanaryValidation(ctx, recorder, false, req, client)
	}
	if client == nil {
		var err error
		client, err = s.gcsStorageClient(req.Bucket)
		if err != nil {
			return recordUnsupportedGCSCanary(ctx, recorder, req.CheckID, req.Bucket, fmt.Sprintf("cannot construct GCS storage client: %v", err))
		}
	}
	return ExecuteGCSCanaryValidation(ctx, recorder, true, req, client)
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
			var req S3CanaryRequest
			_ = json.Unmarshal(in, &req)
			var client StorageClient
			if HasS3Credentials(s, req.Bucket) {
				var err error
				client, err = s.s3StorageClient(req.Bucket)
				if err != nil {
					res, _, _ := recordUnsupportedS3Canary(ctx, s.capabilityRecorder(), req.CheckID, req.Bucket, fmt.Sprintf("construct S3 storage client: %v", err))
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
			var req GCSCanaryRequest
			_ = json.Unmarshal(in, &req)
			var client StorageClient
			if HasGCSCredentials(s, req.Bucket) {
				var err error
				client, err = s.gcsStorageClient(req.Bucket)
				if err != nil {
					res, _, _ := recordUnsupportedGCSCanary(ctx, s.capabilityRecorder(), req.CheckID, req.Bucket, fmt.Sprintf("construct GCS storage client: %v", err))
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
