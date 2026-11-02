package workstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Heartbeat is the per-session liveness marker written under .omo/run.
type Heartbeat struct {
	Session   string    `json:"session"`
	Task      string    `json:"task"`
	Phase     string    `json:"phase"`
	Head      string    `json:"head"`
	PID       int       `json:"pid"`
	UpdatedAt time.Time `json:"updated_at"`
}

// WriteHeartbeat writes .omo/run/<session>.json atomically: temp file in the
// same directory, fsync, rename, then fsync the directory.
func WriteHeartbeat(dir string, hb Heartbeat) (string, error) {
	if err := validateSession(hb.Session); err != nil {
		return "", err
	}
	if hb.UpdatedAt.IsZero() {
		hb.UpdatedAt = time.Now()
	}
	hb.UpdatedAt = hb.UpdatedAt.UTC()

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	data, err := json.Marshal(hb)
	if err != nil {
		return "", err
	}
	data = append(data, '\n')

	f, err := os.CreateTemp(dir, ".heartbeat-*.tmp")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return "", err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return "", err
	}
	final := filepath.Join(dir, hb.Session+".json")
	if err := os.Rename(tmp, final); err != nil {
		os.Remove(tmp)
		return "", err
	}
	syncDir(dir)
	return final, nil
}

// Stale returns heartbeats in dir older than threshold (default 5 minutes when
// threshold is <= 0). A missing directory means no heartbeats.
func Stale(dir string, threshold time.Duration) ([]Heartbeat, error) {
	return StaleAt(dir, time.Now(), threshold)
}

// StaleAt is Stale with an explicit clock for tests.
func StaleAt(dir string, now time.Time, threshold time.Duration) ([]Heartbeat, error) {
	if threshold <= 0 {
		threshold = 5 * time.Minute
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Heartbeat
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		var hb Heartbeat
		if json.Unmarshal(data, &hb) != nil || hb.UpdatedAt.IsZero() {
			// Foreign or half-written files are not heartbeats.
			continue
		}
		if now.Sub(hb.UpdatedAt) > threshold {
			out = append(out, hb)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.Before(out[j].UpdatedAt) })
	return out, nil
}

func validateSession(s string) error {
	if s == "" || s == "." || s == ".." || strings.ContainsAny(s, `/\`) {
		return fmt.Errorf("invalid heartbeat session %q: use a bare file name", s)
	}
	return nil
}

// syncDir makes the rename durable. Directory fsync is unsupported on some
// platforms (notably Windows), so its error is ignored.
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}
