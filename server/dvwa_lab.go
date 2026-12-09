package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"

	"forge/db"
)

const dvwaLabSecurity = "low"

func dvwaSessionFromFacts(facts []*db.Node) (base, session, security string, ok bool) {
	for _, n := range facts {
		if n == nil || len(n.Payload) == 0 {
			continue
		}
		var p map[string]any
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		s, _ := p["dvwa_session"].(string)
		if s == "" {
			continue
		}
		base, _ = p["dvwa_base_url"].(string)
		security, _ = p["dvwa_security"].(string)
		if security == "" {
			security = dvwaLabSecurity
		}
		return base, s, security, true
	}
	return "", "", "", false
}

func dvwaBaseURL(webURL string) string {
	u, err := url.Parse(webURL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func applyDVWAVars(vars map[string]any, webURL string, facts []*db.Node) bool {
	base, session, security, ok := dvwaSessionFromFacts(facts)
	if !ok {
		return false
	}
	if base == "" {
		base = dvwaBaseURL(webURL)
	}
	if base == "" {
		return false
	}
	vars["dvwa_base_url"] = base
	vars["dvwa_session"] = session
	vars["dvwa_security"] = security
	return true
}

func ensureDVWALabSession(ctx context.Context, t *Task, hasWeb bool, webURL string, facts []*db.Node) []*db.Node {
	if !isDVWATarget(hasWeb, webURL, facts) {
		return facts
	}
	u, err := url.Parse(webURL)
	if err != nil || !isLabHost(u.Hostname()) {
		return facts
	}
	if _, _, _, ok := dvwaSessionFromFacts(facts); ok {
		return facts
	}
	base := dvwaBaseURL(webURL)
	session, berr := bootstrapDVWALabSession(ctx, base)
	if berr != nil {
		log.Printf("[dvwa-lab] session bootstrap %s: %v", base, berr)
		return facts
	}
	payloadMap := map[string]any{
		"summary":         "dvwa lab session established",
		"kind":            "exploit",
		"provenance":      "recipe",
		"decision_source": "recipe",
		"recipe_id":       "dvwa-lab-bootstrap",
		"dvwa":            true,
		"app":             "dvwa",
		"dvwa_base_url":   base,
		"dvwa_session":    session,
		"dvwa_security":   dvwaLabSecurity,
		"confidence":      "observed",
		"llm_calls":       0,
	}
	if t != nil && t.Store != nil {
		if _, aerr := t.Store.AddNode(db.KindFact, payloadMap, 4, "confirmed", "recipe", nil); aerr != nil {
			log.Printf("[dvwa-lab] record session fact: %v", aerr)
			return facts
		}
		if rerr := recordFootholdFact(t.Store, footholdKindSession, "dvwa", "admin"); rerr != nil {
			log.Printf("[dvwa-lab] record foothold fact: %v", rerr)
		}
	}
	payload, _ := json.Marshal(payloadMap)
	return append(facts, &db.Node{Kind: db.KindFact, Payload: json.RawMessage(payload)})
}

func bootstrapDVWALabSession(ctx context.Context, base string) (string, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{Jar: jar, Timeout: 15 * time.Second}
	loginURL := base + "/login.php"
	resp, err := client.Get(loginURL)
	if err != nil {
		return "", fmt.Errorf("get login page: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	token := dvwaUserToken(string(body))

	data := url.Values{}
	data.Set("username", "admin")
	data.Set("password", "password")
	data.Set("Login", "Login")
	if token != "" {
		data.Set("user_token", token)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, loginURL, strings.NewReader(data.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err = client.Do(req)
	if err != nil {
		return "", fmt.Errorf("login: %w", err)
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()

	baseURL, _ := url.Parse(base)
	var session string
	for _, c := range jar.Cookies(baseURL) {
		if c.Name == "PHPSESSID" {
			session = c.Value
		}
	}
	if session == "" {
		return "", fmt.Errorf("login: no PHPSESSID cookie (status %d)", resp.StatusCode)
	}
	resp, err = client.Get(base + "/security.php?security=" + dvwaLabSecurity + "&phpids=disabled")
	if err == nil {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
	}
	return session, nil
}

func dvwaUserToken(html string) string {
	idx := strings.Index(html, "user_token")
	if idx == -1 {
		return ""
	}
	sub := html[idx:]
	for _, quote := range []string{"value='", "value=\""} {
		if i := strings.Index(sub, quote); i != -1 {
			rest := sub[i+len(quote):]
			if end := strings.Index(rest, quote[len(quote)-1:]); end != -1 {
				return rest[:end]
			}
		}
	}
	return ""
}
