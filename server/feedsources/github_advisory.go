package feedsources

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// GitHub Security Advisory API response structures.
type ghAdvisoryResponse struct {
	TotalCount int                  `json:"total_count"`
	Advisories []ghSecurityAdvisory `json:"advisories"`
}

type ghSecurityAdvisory struct {
	GHSAID          string `json:"ghsa_id"`
	CVEID           string `json:"cve_id"`
	Summary         string `json:"summary"`
	Severity        string `json:"severity"`
	PublishedAt     string `json:"published_at"`
	WithdrawnAt     string `json:"withdrawn_at"`
	Vulnerabilities []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
	} `json:"vulnerabilities"`
}

// FetchGitHubAdvisory pages through the GitHub Security Advisory API.
// Base URL: https://api.github.com/advisories
func (c *Client) FetchGitHubAdvisory(ctx context.Context, base string, sink Sink) (int, error) {
	if sink == nil {
		return 0, fmt.Errorf("feedsource: nil sink")
	}
	if c.MaxPages <= 0 {
		c.MaxPages = 10
	}
	if c.PageSize <= 0 {
		c.PageSize = 100
	}
	fetched := 0
	for page := 1; page <= c.MaxPages; page++ {
		if err := c.sleep(ctx, c.RateLimit); err != nil {
			return fetched, err
		}
		url := ghAdvisoryPageURL(base, page, c.PageSize)
		body, err := c.getJSON(ctx, url)
		if err != nil {
			return fetched, err
		}
		var resp ghAdvisoryResponse
		if err := decodeJSON(body, &resp); err != nil {
			return fetched, err
		}
		for _, item := range resp.Advisories {
			// Skip withdrawn advisories
			if item.WithdrawnAt != "" {
				continue
			}
			pubAt, _ := time.Parse(time.RFC3339, item.PublishedAt)
			if err := sink(Record{
				CVE:         item.CVEID,
				Severity:    item.Severity,
				Published:   item.PublishedAt,
				PublishedAt: pubAt,
				Source:      "github_advisory",
				Class:       ClassThreatIntel,
				ExternalID:  item.GHSAID,
				Title:       item.Summary,
			}); err != nil {
				return fetched, err
			}
			fetched++
		}
		// GitHub returns empty array when done
		if len(resp.Advisories) == 0 {
			break
		}
	}
	return fetched, nil
}

func ghAdvisoryPageURL(base string, page, pageSize int) string {
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return base + sep + "page=" + strconv.Itoa(page) + "&per_page=" + strconv.Itoa(pageSize)
}
