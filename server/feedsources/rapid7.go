package feedsources

import (
	"context"
	"fmt"
)

// Rapid7 vulnerability database response structures.
type rapid7Response struct {
	Resources []rapid7Vulnerability `json:"resources"`
	Metadata  struct {
		TotalPages int `json:"total_pages"`
	} `json:"metadata"`
}

type rapid7Vulnerability struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	CVEs        []struct {
		ID string `json:"id"`
	} `json:"vulnerabilities"`
	Severity  string `json:"severity"`
	Published struct {
		Date string `json:"date"`
	} `json:"published"`
}

// FetchRapid7 pages through the Rapid7 vulnerability database API.
// Base URL: https://vuln-db.rapid7.com/api/v1/vulnerabilities
func (c *Client) FetchRapid7(ctx context.Context, base string, sink Sink) (int, error) {
	if sink == nil {
		return 0, fmt.Errorf("feedsource: nil sink")
	}
	if c.MaxPages <= 0 {
		c.MaxPages = 5
	}
	if c.PageSize <= 0 {
		c.PageSize = 100
	}
	fetched := 0
	for page := 1; page <= c.MaxPages; page++ {
		if err := c.sleep(ctx, c.RateLimit); err != nil {
			return fetched, err
		}
		url := rapid7PageURL(base, page, c.PageSize)
		body, err := c.getJSON(ctx, url)
		if err != nil {
			return fetched, err
		}
		var resp rapid7Response
		if err := decodeJSON(body, &resp); err != nil {
			return fetched, err
		}
		for _, item := range resp.Resources {
			cve := ""
			if len(item.CVEs) > 0 {
				cve = item.CVEs[0].ID
			}
			if err := sink(Record{
				CVE:        cve,
				Severity:   item.Severity,
				Published:  item.Published.Date,
				Source:     "rapid7",
				Class:      ClassThreatIntel,
				ExternalID: item.ID,
				Title:      item.Title,
			}); err != nil {
				return fetched, err
			}
			fetched++
		}
		if page >= resp.Metadata.TotalPages {
			break
		}
	}
	return fetched, nil
}

func rapid7PageURL(base string, page, pageSize int) string {
	return fmt.Sprintf("%s?page=%d&size=%d", base, page, pageSize)
}
