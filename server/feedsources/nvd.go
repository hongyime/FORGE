package feedsources

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

type nvdResponse struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID        string `json:"id"`
			Published string `json:"published"`
			Metrics   map[string][]struct {
				CVSSData struct {
					BaseSeverity string `json:"baseSeverity"`
				} `json:"cvssData"`
			} `json:"metrics"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

// FetchNVD pages through the NVD API until totalResults is reached or MaxPages
// is exhausted. Every page waits for the configured rate limit first.
func (c *Client) FetchNVD(ctx context.Context, base string, sink Sink) (int, error) {
	if sink == nil {
		return 0, fmt.Errorf("feedsource: nil sink")
	}
	if c.MaxPages <= 0 {
		c.MaxPages = 1
	}
	if c.PageSize <= 0 {
		c.PageSize = 200
	}
	fetched := 0
	startIndex := 0
	for page := 0; page < c.MaxPages; page++ {
		if err := c.sleep(ctx, c.RateLimit); err != nil {
			return fetched, err
		}
		url := nvdPageURL(base, startIndex, c.PageSize)
		body, err := c.getJSON(ctx, url)
		if err != nil {
			return fetched, err
		}
		var resp nvdResponse
		if err := decodeJSON(body, &resp); err != nil {
			return fetched, err
		}
		for _, item := range resp.Vulnerabilities {
			if item.CVE.ID == "" {
				continue
			}
			rec := Record{
				CVE: item.CVE.ID, Published: item.CVE.Published,
				Severity: nvdSeverity(item.CVE.Metrics), Source: "nvd", Class: ClassThreatIntel,
			}
			if err := sink(rec); err != nil {
				return fetched, err
			}
			fetched++
		}
		startIndex += len(resp.Vulnerabilities)
		if len(resp.Vulnerabilities) == 0 || startIndex >= resp.TotalResults {
			break
		}
	}
	return fetched, nil
}

func nvdPageURL(base string, startIndex, pageSize int) string {
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return base + sep + "startIndex=" + strconv.Itoa(startIndex) + "&resultsPerPage=" + strconv.Itoa(pageSize)
}

func nvdSeverity(metrics map[string][]struct {
	CVSSData struct {
		BaseSeverity string `json:"baseSeverity"`
	} `json:"cvssData"`
}) string {
	for _, key := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
		if entries := metrics[key]; len(entries) > 0 && entries[0].CVSSData.BaseSeverity != "" {
			return entries[0].CVSSData.BaseSeverity
		}
	}
	return ""
}
