package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// landExfilArtefact writes the sealed bytes under the evidence directory and
// appends a JSONL record carrying the SHA-256, key id, channel and size. The key
// itself is never written.
func landExfilArtefact(root string, result ExfilResult, sealed []byte) error {
	if len(result.SHA256) != 64 {
		return errors.New("exfil evidence: invalid artefact hash")
	}
	sum := sha256.Sum256(sealed)
	if got := hex.EncodeToString(sum[:]); got != result.SHA256 {
		return errors.New("exfil evidence: sealed artefact hash mismatch")
	}
	base := filepath.Join(root, "exfil")
	blobDir := filepath.Join(base, "blobs", result.SHA256[:2])
	if err := os.MkdirAll(blobDir, 0o700); err != nil {
		return fmt.Errorf("exfil evidence: %w", err)
	}
	path := filepath.Join(blobDir, result.SHA256+".bin")
	tmp, err := os.CreateTemp(blobDir, ".artefact-")
	if err != nil {
		return fmt.Errorf("exfil evidence: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(sealed); err != nil {
		tmp.Close()
		return fmt.Errorf("exfil evidence: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("exfil evidence: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("exfil evidence: %w", err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return fmt.Errorf("exfil evidence: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("exfil evidence: %w", err)
	}

	line, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("exfil evidence: %w", err)
	}
	index, err := os.OpenFile(filepath.Join(base, "index.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("exfil evidence: %w", err)
	}
	_, writeErr := index.Write(append(line, '\n'))
	syncErr := index.Sync()
	closeErr := index.Close()
	return errors.Join(writeErr, syncErr, closeErr)
}
