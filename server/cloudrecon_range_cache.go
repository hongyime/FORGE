package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Provider-dataset cache refresh. The cache is a fixed directory of three
// machine-generated files; a missing file is fetched once from the provider's
// own URL, bounded in time and size. A failed provider is a warning, never a
// failure of the whole family.

const (
	// cloudRangeFetchMax caps one provider dataset (AWS ip-ranges.json is ~10 MB).
	cloudRangeFetchMax int64 = 32 << 20
	// cloudRangeFetchTimeout bounds one provider dataset fetch.
	cloudRangeFetchTimeout = 60 * time.Second
)

// cloudRangeMu serialises the cache refresh: two workers must not race the same
// files.
var cloudRangeMu sync.Mutex

// cloudRangeFetch downloads one dataset. Tests replace it.
var cloudRangeFetch = func(ctx context.Context, url string) ([]byte, error) {
	return fetchCloudJSON(ctx, cloudReconHTTPClient, url, cloudRangeFetchMax)
}

// ensureCloudRanges fetches any dataset that is not cached yet. A failed provider
// is a warning, not an error: AWS and GCP alone still map most addresses.
func ensureCloudRanges(ctx context.Context, dir string) (refreshed bool, warnings []string) {
	cloudRangeMu.Lock()
	defer cloudRangeMu.Unlock()
	for _, ds := range cloudRangeDatasets {
		path := filepath.Join(dir, ds.File)
		if _, err := os.Stat(path); err == nil {
			continue
		}
		body, err := cloudRangeFetch(ctx, ds.URL)
		if err != nil {
			warnings = append(warnings, ds.File+": "+err.Error())
			continue
		}
		if _, err := cloudRangeParsers[ds.File](bytes.NewReader(body)); err != nil {
			warnings = append(warnings, ds.File+": "+err.Error())
			continue
		}
		if err := writeCacheFile(path, body); err != nil {
			warnings = append(warnings, ds.File+": "+err.Error())
			continue
		}
		refreshed = true
	}
	return refreshed, warnings
}

// writeCacheFile writes atomically so a killed refresh cannot leave a partial file.
func writeCacheFile(path string, body []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) //nolint:errcheck // no-op after a successful rename
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// fetchCloudJSON GETs one provider dataset with a hard timeout and size cap.
// Redirects are not followed: a changed upstream URL is a finding, not a hop.
func fetchCloudJSON(ctx context.Context, client *http.Client, url string, max int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, cloudRangeFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("User-Agent", cloudReconUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only body
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	if int64(len(body)) > max {
		return nil, fmt.Errorf("response exceeds %d bytes", max)
	}
	return body, nil
}
