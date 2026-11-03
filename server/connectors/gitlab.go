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

// gitLab searches public GitLab projects. A token is optional and only raises
// the rate limit and exposes private projects the token can read.
type gitLab struct {
	*httpClient
	env  config.Env
	base string
}

func newGitLab(env config.Env, hc *httpClient) *gitLab {
	return &gitLab{httpClient: hc, env: env, base: "https://gitlab.com"}
}

func (c *gitLab) Name() string      { return "gitlab" }
func (c *gitLab) RequiresKey() bool { return false }
func (c *gitLab) Configured() bool  { return true }

func (c *gitLab) LookupQuery(ctx context.Context, query string) (Result, error) {
	return Result{}, ErrNotSupported
}

func (c *gitLab) Lookup(ctx context.Context, target string) (Result, error) {
	if err := c.preflight(target); err != nil {
		return Result{}, err
	}
	search := strings.TrimSpace(target)
	q := url.Values{
		"search":   {search},
		"per_page": {"30"},
		"order_by": {"last_activity_at"},
		"sort":     {"desc"},
	}
	var header http.Header
	if tok := strings.TrimSpace(c.env.GitLabToken); tok != "" {
		header = http.Header{"PRIVATE-TOKEN": {tok}}
	}
	body, err := c.get(ctx, "gitlab", c.base+"/api/v4/projects?"+q.Encode(), header)
	if err != nil {
		return Result{}, err
	}
	var out []struct {
		PathWithNamespace string `json:"path_with_namespace"`
		Description       string `json:"description"`
		WebURL            string `json:"web_url"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return Result{}, fmt.Errorf("gitlab: malformed response: %w", err)
	}
	var values []string
	for _, it := range out {
		name := strings.TrimSpace(it.PathWithNamespace)
		if name == "" {
			continue
		}
		if desc := strings.TrimSpace(it.Description); desc != "" {
			name += " - " + desc
		}
		values = append(values, name)
	}
	return Result{
		Source:    "gitlab",
		Target:    search,
		Values:    dedupe(values),
		FetchedAt: time.Now().UTC(),
	}, nil
}
