package feedsources

import (
	"context"
	"fmt"
)

type kevCatalog struct {
	Vulnerabilities []struct {
		CVEID             string `json:"cveID"`
		VulnerabilityName string `json:"vulnerabilityName"`
		DueDate           string `json:"dueDate"`
	} `json:"vulnerabilities"`
}

// FetchKEV reads the single KEV catalog and emits one record per entry.
func (c *Client) FetchKEV(ctx context.Context, url string, sink Sink) (int, error) {
	if sink == nil {
		return 0, fmt.Errorf("feedsource: nil sink")
	}
	if err := c.sleep(ctx, c.RateLimit); err != nil {
		return 0, err
	}
	body, err := c.getJSON(ctx, url)
	if err != nil {
		return 0, err
	}
	var catalog kevCatalog
	if err := decodeJSON(body, &catalog); err != nil {
		return 0, err
	}
	fetched := 0
	for _, item := range catalog.Vulnerabilities {
		if item.CVEID == "" {
			continue
		}
		if err := sink(Record{
			CVE: item.CVEID, DueDate: item.DueDate, KEV: true,
			Source: "kev", Class: ClassThreatIntel,
		}); err != nil {
			return fetched, err
		}
		fetched++
	}
	return fetched, nil
}
