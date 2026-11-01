package feedsources

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
)

// RSSEntry is one feed entry reduced to its observation metadata.
type RSSEntry struct {
	Title     string
	Link      string
	Published string
}

type rssDocument struct {
	Channel struct {
		Items []struct {
			Title   string `xml:"title"`
			Link    string `xml:"link"`
			PubDate string `xml:"pubDate"`
			GUID    string `xml:"guid"`
		} `xml:"item"`
	} `xml:"channel"`
}

// FetchRSS reads one feed and emits up to max entries (newest first as served).
func (c *Client) FetchRSS(ctx context.Context, url string, max int, sink func(RSSEntry) error) (int, error) {
	if sink == nil {
		return 0, fmt.Errorf("feedsource: nil sink")
	}
	if max <= 0 {
		max = 50
	}
	if err := c.sleep(ctx, c.RateLimit); err != nil {
		return 0, err
	}
	body, err := c.getJSON(ctx, url)
	if err != nil {
		return 0, err
	}
	var doc rssDocument
	if err := xml.Unmarshal(body, &doc); err != nil {
		return 0, fmt.Errorf("feedsource: rss decode: %w", err)
	}
	fetched := 0
	for _, item := range doc.Channel.Items {
		if fetched >= max {
			break
		}
		entry := RSSEntry{Title: item.Title, Link: item.Link, Published: item.PubDate}
		if err := sink(entry); err != nil {
			return fetched, err
		}
		fetched++
	}
	return fetched, nil
}

// UrlscanHost is one host observed in a urlscan result page.
type UrlscanHost struct {
	Host string
	UUID string
}

// FetchUrlscan reads a urlscan search response and emits up to max hostnames.
// The API key travels only in the api-key header and is never included in an
// error.
func (c *Client) FetchUrlscan(ctx context.Context, url, apiKey string, max int, sink func(UrlscanHost) error) (int, error) {
	if sink == nil {
		return 0, fmt.Errorf("feedsource: nil sink")
	}
	if max <= 0 {
		max = 100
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
	req.Header.Set("api-key", apiKey)
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("feedsource: urlscan request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("feedsource: urlscan status %d", resp.StatusCode)
	}
	var doc struct {
		Results []struct {
			ID   string `json:"_id"`
			Page struct {
				Domain string `json:"domain"`
			} `json:"page"`
		} `json:"results"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return 0, fmt.Errorf("feedsource: urlscan decode: %w", err)
	}
	fetched := 0
	for _, result := range doc.Results {
		if fetched >= max {
			break
		}
		if result.Page.Domain == "" {
			continue
		}
		if err := sink(UrlscanHost{Host: result.Page.Domain, UUID: result.ID}); err != nil {
			return fetched, err
		}
		fetched++
	}
	return fetched, nil
}
