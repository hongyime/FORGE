package feedsources

import (
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"net/http"
	"strconv"
)

// FetchEPSS reads the bounded daily EPSS CSV (cve,epss,percentile) and emits one
// record per row up to MaxRecords.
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
	max := c.MaxRecords
	if max <= 0 {
		max = 5000
	}
	reader := csv.NewReader(io.LimitReader(resp.Body, 64<<20))
	fetched := 0
	for fetched < max {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fetched, fmt.Errorf("feedsource: epss csv: %w", err)
		}
		if len(row) < 2 || row[0] == "cve" {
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
