package feedsources

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// FetchEPSS reads the daily EPSS CSV (cve,epss,percentile) and emits one
// record per row up to MaxRecords; MaxRecords <= 0 means unlimited (whole
// ~426k-row file).
func (c *Client) FetchEPSS(ctx context.Context, url string, sink Sink) (int, error) {
	if sink == nil {
		return 0, fmt.Errorf("feedsource: nil sink")
	}
	if err := c.sleep(ctx, c.RateLimit); err != nil {
		return 0, err
	}
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = NewClient().HTTP
	}
	if c.MaxRecords <= 0 && httpClient.Timeout < 5*time.Minute {
		// Whole-file download over VPN egress can exceed the 30s default.
		clone := *httpClient
		clone.Timeout = 10 * time.Minute
		httpClient = &clone
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("feedsource: status %d", resp.StatusCode)
	}
	max := c.MaxRecords // <= 0 = unlimited
	bodyReader := io.Reader(io.LimitReader(resp.Body, 64<<20))
	buffered := bufio.NewReader(bodyReader)
	if magic, err := buffered.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, gerr := gzip.NewReader(buffered)
		if gerr != nil {
			return 0, fmt.Errorf("feedsource: epss gzip: %w", gerr)
		}
		defer gz.Close()
		buffered = bufio.NewReader(gz)
	}
	reader := csv.NewReader(buffered)
	// The EPSS file opens with a one-field "#model_version:..." comment line;
	// FieldsPerRecord=-1 tolerates it (the row is skipped by the len check).
	reader.FieldsPerRecord = -1
	fetched := 0
	for max <= 0 || fetched < max {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fetched, fmt.Errorf("feedsource: epss csv: %w", err)
		}
		if len(row) < 2 || row[0] == "cve" || strings.HasPrefix(row[0], "#") {
			continue
		}
		score, _ := strconv.ParseFloat(row[1], 64)
		if err := sink(Record{CVE: row[0], EPSS: score, Source: "epss", Class: ClassThreatIntel}); err != nil {
			return fetched, err
		}
		fetched++
	}
	return fetched, nil
}
