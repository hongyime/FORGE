package connectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"forge/config"
)

// shodan queries host intelligence for an IP or subdomain enumeration for a
// domain. The key travels in the query string, so no URL may reach an error.
type shodan struct {
	*httpClient
	env  config.Env
	base string
}

func newShodan(env config.Env, hc *httpClient) *shodan {
	return &shodan{httpClient: hc, env: env, base: "https://api.shodan.io"}
}

func (c *shodan) Name() string      { return "shodan" }
func (c *shodan) RequiresKey() bool { return true }

func (c *shodan) Configured() bool {
	return strings.TrimSpace(c.env.ShodanAPIKey) != ""
}

// LookupQuery searches Shodan with an arbitrary query string and returns matching
// hosts. The query is passed verbatim to the Shodan search API.
func (c *shodan) LookupQuery(ctx context.Context, query string) (Result, error) {
	if err := c.preflight(query); err != nil {
		return Result{}, err
	}
	if !c.Configured() {
		return Result{}, ErrNotConfigured
	}
	key := strings.TrimSpace(c.env.ShodanAPIKey)
	query = strings.TrimSpace(query)
	if query == "" {
		return Result{}, ErrEmptyTarget
	}

	q := url.Values{"key": {key}, "query": {query}}
	body, err := c.get(ctx, "shodan", c.base+"/shodan/host/search?"+q.Encode(), nil)
	if err != nil {
		var se *statusError
		if errors.As(err, &se) {
			return Result{}, se
		}
		return Result{}, errors.New("shodan: request failed")
	}

	var out struct {
		Matches []struct {
			IPStr     string   `json:"ip_str"`
			Port      int      `json:"port"`
			Hostnames []string `json:"hostnames"`
		} `json:"matches"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return Result{}, fmt.Errorf("shodan: malformed response: %w", err)
	}

	seen := map[string]struct{}{}
	var values []string
	for _, m := range out.Matches {
		if m.IPStr != "" {
			ip := net.ParseIP(m.IPStr)
			if ip != nil {
				hostport := net.JoinHostPort(ip.String(), strconv.Itoa(m.Port))
				if _, dup := seen[hostport]; !dup {
					seen[hostport] = struct{}{}
					values = append(values, hostport)
				}
			}
		}
		for _, h := range m.Hostnames {
			if h = strings.TrimSpace(h); h != "" {
				if _, dup := seen[h]; !dup {
					seen[h] = struct{}{}
					values = append(values, h)
				}
			}
		}
	}
	return Result{
		Source:    "shodan",
		Target:    query,
		Values:    dedupe(values),
		FetchedAt: time.Now().UTC(),
	}, nil
}

func (c *shodan) Lookup(ctx context.Context, target string) (Result, error) {
	if err := c.preflight(target); err != nil {
		return Result{}, err
	}
	if !c.Configured() {
		return Result{}, ErrNotConfigured
	}
	key := strings.TrimSpace(c.env.ShodanAPIKey)
	target = strings.TrimSpace(target)

	ip := net.ParseIP(target)
	var path string
	if ip != nil {
		path = "/shodan/host/" + url.PathEscape(ip.String())
	} else {
		domain := normalizeHost(target)
		if domain == "" {
			return Result{}, ErrEmptyTarget
		}
		path = "/dns/domain/" + url.PathEscape(domain)
	}

	q := url.Values{"key": {key}}
	body, err := c.get(ctx, "shodan", c.base+path+"?"+q.Encode(), nil)
	if err != nil {
		var se *statusError
		if errors.As(err, &se) {
			return Result{}, se
		}
		return Result{}, errors.New("shodan: request failed")
	}

	var values []string
	if ip != nil {
		var out struct {
			Org       string   `json:"org"`
			ISP       string   `json:"isp"`
			Hostnames []string `json:"hostnames"`
			Data      []struct {
				Port int `json:"port"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			return Result{}, fmt.Errorf("shodan: malformed response: %w", err)
		}
		for _, d := range out.Data {
			values = append(values, net.JoinHostPort(ip.String(), strconv.Itoa(d.Port)))
		}
		if org := strings.TrimSpace(out.Org); org != "" {
			values = append(values, org)
		}
		if isp := strings.TrimSpace(out.ISP); isp != "" {
			values = append(values, isp)
		}
		for _, h := range out.Hostnames {
			if h = strings.TrimSpace(h); h != "" {
				values = append(values, h)
			}
		}
		return Result{
			Source:    "shodan",
			Target:    ip.String(),
			Values:    dedupe(values),
			FetchedAt: time.Now().UTC(),
		}, nil
	}

	domain := normalizeHost(target)
	var out struct {
		Subdomains []string `json:"subdomains"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return Result{}, fmt.Errorf("shodan: malformed response: %w", err)
	}
	for _, s := range out.Subdomains {
		if s = strings.TrimSpace(s); s != "" {
			values = append(values, s)
		}
	}
	return Result{
		Source:    "shodan",
		Target:    domain,
		Values:    dedupe(values),
		FetchedAt: time.Now().UTC(),
	}, nil
}
