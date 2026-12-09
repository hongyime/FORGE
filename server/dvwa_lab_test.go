package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"forge/db"
)

func dvwaFact(payload map[string]any) []*db.Node {
	data, _ := json.Marshal(payload)
	return []*db.Node{{Payload: json.RawMessage(data)}}
}

func TestDVWAVarsAndStateFromFacts(t *testing.T) {
	facts := dvwaFact(map[string]any{
		"dvwa": true, "dvwa_base_url": "http://dvwa", "dvwa_session": "abc123", "dvwa_security": "low",
	})
	vars := map[string]any{}
	if !applyDVWAVars(vars, "http://dvwa/vulnerabilities/sqli/", facts) {
		t.Fatal("applyDVWAVars = false, want true")
	}
	if vars["dvwa_base_url"] != "http://dvwa" || vars["dvwa_session"] != "abc123" || vars["dvwa_security"] != "low" {
		t.Fatalf("vars = %v", vars)
	}
	st := typedExploitState(true, false, facts)
	found := false
	for _, p := range st.PriorState {
		if p == "dvwa-reachable" {
			found = true
		}
	}
	if !found {
		t.Fatalf("state prior = %v, want dvwa-reachable", st.PriorState)
	}
	vars = map[string]any{}
	if applyDVWAVars(vars, "http://dvwa/", nil) || len(vars) != 0 {
		t.Fatalf("vars touched without session: %v", vars)
	}
}

func TestBootstrapDVWALabSession(t *testing.T) {
	securityHit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login.php":
			if r.Method == http.MethodGet {
				http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "pre1", Path: "/"})
				w.Write([]byte(`<form><input type='hidden' name='user_token' value='tok123' /></form>`))
				return
			}
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse form: %v", err)
			}
			if r.Form.Get("username") != "admin" || r.Form.Get("password") != "password" || r.Form.Get("user_token") != "tok123" {
				t.Errorf("login form = %v", r.Form)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "sess42", Path: "/"})
			http.Redirect(w, r, "/index.php", http.StatusFound)
		case "/index.php":
			w.Write([]byte("Welcome to DVWA"))
		case "/security.php":
			if r.URL.Query().Get("security") == "low" {
				securityHit = true
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	session, err := bootstrapDVWALabSession(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if session != "sess42" {
		t.Fatalf("session = %q, want sess42", session)
	}
	if !securityHit {
		t.Error("security.php?security=low was not requested")
	}
	if got := dvwaUserToken(`<input name="user_token" value="zz9" />`); got != "zz9" {
		t.Errorf("dvwaUserToken double-quote = %q", got)
	}
	if got := dvwaUserToken("no token here"); got != "" {
		t.Errorf("dvwaUserToken absent = %q, want empty", got)
	}
	if !strings.Contains(srv.URL, "127.0.0.1") {
		t.Skip("httptest url unexpected")
	}
}
