package connectors

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"forge/config"
)

// fofa queries FOFA (https://fofa.info) for hosts matching a query expression.
// Auth uses email + API key; neither value ever appears in an error string.
// The API endpoint: GET https://fofa.info/api/v1/search/all
//   ?email=&key=&qbase64=<base64(query)>&fields=ip,port,host&size=N
type fofa struct {
	*httpClient
	env  config.Env
	base string
}

func newFofa(env config.Env, hc *httpClient) *fofa {
	return &fofa{httpClient: hc, env: env, base: "https://fofa.info"}
}

func (c *fofa) Name() string      { return "fofa" }
func (c *fofa) RequiresKey() bool { return true }

func (c *fofa) Configured() bool {
	return strings.TrimSpace(c.env.FofaEmail) != "" &&
		strings.TrimSpace(c.env.FofaAPIKey) != ""
}

// Lookup searches FOFA for a target (IP, CIDR, or domain) and returns matching
// hosts. The target is embedded in a FOFA query expression:
//   - IP/CIDR -> ip="<target>"
//   - domain  -> domain="<target>"
func (c *fofa) Lookup(ctx context.Context, target string) (Result, error) {
	if err := c.preflight(target); err != nil {
		return Result{}, err
	}
	if !c.Configured() {
		return Result{}, ErrNotConfigured
	}
	target = strings.TrimSpace(target)

	var query string
	if looksLikeCIDRorIP(target) {
		query = fmt.Sprintf(`ip="%s"`, target)
	} else {
		host := normalizeHost(target)
		if host == "" {
			return Result{}, ErrEmptyTarget
		}
		query = fmt.Sprintf(`domain="%s"`, host)
	}

	qb64 := base64.StdEncoding.EncodeToString([]byte(query))
	q := url.Values{
		"email":   {strings.TrimSpace(c.env.FofaEmail)},
		"key":     {strings.TrimSpace(c.env.FofaAPIKey)},
		"qbase64": {qb64},
		"fields":  {"ip,port,host"},
		"size":    {"100"},
	}
	body, err := c.get(ctx, "fofa", c.base+"/api/v1/search/all?"+q.Encode(), nil)
	if err != nil {
		var se *statusError
		if errors.As(err, &se) {
			return Result{}, se
		}
		return Result{}, errors.New("fofa: request failed")
	}

	var resp struct {
		Error   bool     `json:"error"`
		ErrMsg  string   `json:"errmsg"`
		Results [][]any  `json:"results"` // [ip, port, host]
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return Result{}, fmt.Errorf("fofa: malformed response: %w", err)
	}
	if resp.Error {
		return Result{}, errors.New("fofa: api error")
	}

	seen := map[string]struct{}{}
	var values []string
	for _, row := range resp.Results {
		for _, v := range row {
			s, ok := v.(string)
			if !ok || strings.TrimSpace(s) == "" {
				continue
			}
			s = strings.TrimSpace(s)
			if _, dup := seen[s]; dup {
				continue
			}
			seen[s] = struct{}{}
			values = append(values, s)
		}
	}
	return Result{
		Source:    "fofa",
		Target:    target,
		Values:    values,
		FetchedAt: time.Now().UTC(),
	}, nil
}

// LookupQuery searches FOFA with an arbitrary query string and returns matching
// hosts. The query is passed verbatim; caller controls the expression.
func (c *fofa) LookupQuery(ctx context.Context, query string) (Result, error) {
	if err := c.preflight(query); err != nil {
		return Result{}, err
	}
	if !c.Configured() {
		return Result{}, ErrNotConfigured
	}
	query = strings.TrimSpace(query)
	if query == "" {
		return Result{}, ErrEmptyTarget
	}

	qb64 := base64.StdEncoding.EncodeToString([]byte(query))
	q := url.Values{
		"email":   {strings.TrimSpace(c.env.FofaEmail)},
		"key":     {strings.TrimSpace(c.env.FofaAPIKey)},
		"qbase64": {qb64},
		"fields":  {"ip,port,host"},
		"size":    {"100"},
	}
	body, err := c.get(ctx, "fofa", c.base+"/api/v1/search/all?"+q.Encode(), nil)
	if err != nil {
		var se *statusError
		if errors.As(err, &se) {
			return Result{}, se
		}
		return Result{}, errors.New("fofa: request failed")
	}

	var resp struct {
		Error   bool     `json:"error"`
		ErrMsg  string   `json:"errmsg"`
		Results [][]any  `json:"results"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return Result{}, fmt.Errorf("fofa: malformed response: %w", err)
	}
	if resp.Error {
		return Result{}, errors.New("fofa: api error")
	}

	seen := map[string]struct{}{}
	var values []string
	for _, row := range resp.Results {
		for _, v := range row {
			s, ok := v.(string)
			if !ok || strings.TrimSpace(s) == "" {
				continue
			}
			s = strings.TrimSpace(s)
			if _, dup := seen[s]; dup {
				continue
			}
			seen[s] = struct{}{}
			values = append(values, s)
		}
	}
	return Result{
		Source:    "fofa",
		Target:    query,
		Values:    values,
		FetchedAt: time.Now().UTC(),
	}, nil
}

// looksLikeCIDRorIP returns true for bare IPv4/IPv6 addresses and CIDR notation.
func looksLikeCIDRorIP(s string) bool {
	if strings.Contains(s, "/") {
		return true // CIDR
	}
	// Simple heuristic: contains only digits, dots, colons (IPv4/IPv6)
	for _, r := range s {
		if (r < '0' || r > '9') && r != '.' && r != ':' {
			return false
		}
	}
	return strings.Count(s, ".") == 3 || strings.ContainsRune(s, ':')
}
