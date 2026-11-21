package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"time"

	"forge/config"
	"forge/db"
)

// BlobProbeRequest represents a request to test blob write/delete access.
type BlobProbeRequest struct {
	CheckID   string `json:"check_id,omitempty"`
	Container string `json:"container"`
	Provider  string `json:"provider"` // aws, azure, gcp
	Region    string `json:"region,omitempty"`
}

// BlobProbeResult contains the blob probe outcome.
type BlobProbeResult struct {
	CheckID      string        `json:"check_id"`
	Status       string        `json:"status"` // "tested", "unsupported"
	SHA256       string        `json:"sha256,omitempty"`
	ObjectKey    string        `json:"object_key,omitempty"`
	Duration     time.Duration `json:"duration"`
	EvidenceRef  string        `json:"evidence_ref,omitempty"`
	ReadOnly     bool          `json:"read_only"`     // Always false: this is a write probe
	StateChanged bool          `json:"state_changed"` // true when probe succeeds
	Reason       string        `json:"reason,omitempty"`
}

// DefaultBlobProbeCheckID is the default check ID for blob probes.
const DefaultBlobProbeCheckID = "blob-write-delete-probe"

// RunBlobProbe executes a reversible blob write/delete probe.
// It creates a 16-byte object, verifies it exists, deletes it, and verifies deletion.
// Gate: runs only if config.AllowBlobProbe() returns true AND container is non-empty.
func RunBlobProbe(ctx context.Context, req BlobProbeRequest) (*BlobProbeResult, error) {
	return RunBlobProbeWithRunner(ctx, req, nil)
}

// RunBlobProbeWithRunner is the seam for testing.
func RunBlobProbeWithRunner(ctx context.Context, req BlobProbeRequest, runner BlobProbeRunner) (*BlobProbeResult, error) {
	start := time.Now()

	// Gate check
	if !config.AllowBlobProbe() {
		return &BlobProbeResult{
			CheckID:      req.CheckID,
			Status:       db.CapabilityCheckUnsupported,
			ReadOnly:     true,
			StateChanged: false,
			Reason:       "blob probe disabled (allow_blob_probe=false)",
		}, nil
	}

	if req.Container == "" {
		return &BlobProbeResult{
			CheckID:      req.CheckID,
			Status:       db.CapabilityCheckUnsupported,
			ReadOnly:     true,
			StateChanged: false,
			Reason:       "container name required",
		}, nil
	}

	if req.CheckID == "" {
		req.CheckID = DefaultBlobProbeCheckID
	}

	// Generate 16-byte content
	content := make([]byte, 16)
	if _, err := rand.Read(content); err != nil {
		return nil, fmt.Errorf("generate random content: %w", err)
	}

	hash := sha256.Sum256(content)
	sha256Hex := hex.EncodeToString(hash[:])
	objectKey := fmt.Sprintf("forge-probe-%s", sha256Hex[:16])

	var res *BlobProbeResult
	var err error

	if runner != nil {
		res, err = runner(ctx, req, content, objectKey)
	} else {
		res, err = defaultBlobProbeRunner(ctx, req, content, objectKey)
	}

	if res != nil {
		res.Duration = time.Since(start)
	}
	return res, err
}

// BlobProbeRunner is the seam for testing blob probes.
type BlobProbeRunner func(ctx context.Context, req BlobProbeRequest, content []byte, objectKey string) (*BlobProbeResult, error)

// defaultBlobProbeRunner performs the actual blob operations.
// This is a placeholder - real implementation would use provider SDKs.
func defaultBlobProbeRunner(ctx context.Context, req BlobProbeRequest, content []byte, objectKey string) (*BlobProbeResult, error) {
	// Provider-specific implementation would go here
	// For now, return unsupported to indicate SDK not configured
	return &BlobProbeResult{
		CheckID:      req.CheckID,
		Status:       db.CapabilityCheckUnsupported,
		ReadOnly:     true,
		StateChanged: false,
		Reason:       fmt.Sprintf("blob probe for provider %s not yet implemented", req.Provider),
	}, nil
}

// runBlobProbeHTTP is a generic HTTP-based blob probe for REST APIs.
func runBlobProbeHTTP(ctx context.Context, client *http.Client, baseURL, objectKey string, content []byte) (*BlobProbeResult, error) {
	hash := sha256.Sum256(content)
	sha256Hex := hex.EncodeToString(hash[:])

	// PUT
	putURL := fmt.Sprintf("%s/%s", baseURL, objectKey)
	putReq, err := http.NewRequestWithContext(ctx, "PUT", putURL, bytes.NewReader(content))
	if err != nil {
		return nil, fmt.Errorf("create PUT request: %w", err)
	}
	putResp, err := client.Do(putReq)
	if err != nil {
		return nil, fmt.Errorf("PUT object: %w", err)
	}
	putResp.Body.Close()
	if putResp.StatusCode >= 400 {
		return &BlobProbeResult{
			Status:       "failed",
			ReadOnly:     false,
			StateChanged: false,
			Reason:       fmt.Sprintf("PUT failed with status %d", putResp.StatusCode),
		}, nil
	}

	// HEAD
	headReq, err := http.NewRequestWithContext(ctx, "HEAD", putURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create HEAD request: %w", err)
	}
	headResp, err := client.Do(headReq)
	if err != nil {
		// Object exists but HEAD failed - record key for manual cleanup
		return &BlobProbeResult{
			Status:       "partial",
			ObjectKey:    objectKey,
			ReadOnly:     false,
			StateChanged: true,
			Reason:       fmt.Sprintf("object created but HEAD failed: %v (key: %s)", err, objectKey),
		}, nil
	}
	headResp.Body.Close()

	// DELETE
	deleteReq, err := http.NewRequestWithContext(ctx, "DELETE", putURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create DELETE request: %w", err)
	}
	deleteResp, err := client.Do(deleteReq)
	if err != nil {
		// Object exists but DELETE failed - record key for manual cleanup
		return &BlobProbeResult{
			Status:       "partial",
			ObjectKey:    objectKey,
			SHA256:       sha256Hex,
			ReadOnly:     false,
			StateChanged: true,
			Reason:       fmt.Sprintf("object created but DELETE failed: %v (key: %s)", err, objectKey),
		}, nil
	}
	deleteResp.Body.Close()

	// Final HEAD to verify deletion
	verifyReq, err := http.NewRequestWithContext(ctx, "HEAD", putURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create verification HEAD request: %w", err)
	}
	verifyResp, err := client.Do(verifyReq)
	if err != nil {
		return nil, fmt.Errorf("verification HEAD failed: %w", err)
	}
	defer verifyResp.Body.Close()

	if verifyResp.StatusCode == http.StatusNotFound {
		// Success: object was deleted
		return &BlobProbeResult{
			Status:       "tested",
			SHA256:       sha256Hex,
			ObjectKey:    objectKey,
			ReadOnly:     false,
			StateChanged: true,
		}, nil
	}

	// Delete failed - object still exists
	return &BlobProbeResult{
		Status:       "partial",
		ObjectKey:    objectKey,
		SHA256:       sha256Hex,
		ReadOnly:     false,
		StateChanged: true,
		Reason:       fmt.Sprintf("object still exists after DELETE (status %d, key: %s)", verifyResp.StatusCode, objectKey),
	}, nil
}

// ReadAllBlobContent is a helper for tests.
func ReadAllBlobContent(r io.Reader) ([]byte, error) {
	return io.ReadAll(r)
}
