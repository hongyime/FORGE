package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"forge/config"
)

// gitHub searches public repositories only. Code search is deliberately absent:
// it requires authentication and carries a higher Terms-of-Use risk. A token is
// optional and only raises the rate limit (10/min unauthenticated, 30/min with).
type gitHub struct {
	*httpClient
	env  config.Env
	base string
}

func newGitHub(env config.Env, hc *httpClient) *gitHub {
	return &gitHub{httpClient: hc, env: env, base: "https://api.github.com"}
}

func (c *gitHub) Name() string      { return "github" }
func (c *gitHub) RequiresKey() bool { return false }
func (c *gitHub) Configured() bool  { return true }

func (c *gitHub) LookupQuery(ctx context.Context, query string) (Result, error) {
	return Result{}, ErrNotSupported
}

func (c *gitHub) Lookup(ctx context.Context, target string) (Result, error) {
	if err := c.preflight(target); err != nil {
		return Result{}, err
	}
	org := strings.TrimSpace(target)
	q := url.Values{"q": {org}, "per_page": {"30"}}
	header := http.Header{"Accept": {"application/vnd.github+json"}}
	if tok := strings.TrimSpace(c.env.GitHubToken); tok != "" {
		header.Set("Authorization", "Bearer "+tok)
	}
	body, err := c.get(ctx, "github", c.base+"/search/repositories?"+q.Encode(), header)
	if err != nil {
		return Result{}, err
	}
	var out struct {
		Items []struct {
			FullName    string `json:"full_name"`
			Description string `json:"description"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return Result{}, fmt.Errorf("github: malformed response: %w", err)
	}
	var values []string
	for _, it := range out.Items {
		name := strings.TrimSpace(it.FullName)
		if name == "" {
			continue
		}
		if desc := strings.TrimSpace(it.Description); desc != "" {
			name += " - " + desc
		}
		values = append(values, name)
	}
	return Result{
		Source:    "github",
		Target:    org,
		Values:    dedupe(values),
		FetchedAt: time.Now().UTC(),
	}, nil
}
