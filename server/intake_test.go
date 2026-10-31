package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"forge/server/distributed"
)

func TestNormalizeIntakeTarget(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		kind    string
		wantErr bool
	}{
		{"example.com", "example.com", "root_domain", false},
		{" Example.COM. ", "example.com", "root_domain", false},
		{"https://app.example.com/login?q=1", "app.example.com", "root_domain", false},
		{"example.com:8443", "example.com", "root_domain", false},
		{"127.0.0.1", "127.0.0.1", "ip", false},
		{"[2001:db8::1]:443", "2001:db8::1", "ip", false},
		{"2001:db8::1", "2001:db8::1", "ip", false},
		{"", "", "", true},
		{"not_a_domain", "", "", true},
		{"exa mple.com", "", "", true},
		{"http://", "", "", true},
	}
	for _, c := range cases {
		got, kind, err := normalizeIntakeTarget(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("%q: want error, got %q/%q", c.in, got, kind)
			}
			continue
		}
		if err != nil || got != c.want || kind != c.kind {
			t.Errorf("%q: got (%q,%q,%v), want (%q,%q)", c.in, got, kind, err, c.want, c.kind)
		}
	}
}

func TestIntakeKeepsExplicitTaskName(t *testing.T) {
	s, m := newCreationTestServer(t)
	_, spy := attachSpy(s, string(distributed.RoleControl))

	body := `{"targets":["explicit-name.example"],"name":"  Custom Engagement  ","goal":"recon"}`
	req := httptest.NewRequest(http.MethodPost, "/api/intake", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.intake(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("intake status = %d: %s", rec.Code, rec.Body.String())
	}
	ids := spy.taskIDs(t)
	if len(ids) != 1 {
		t.Fatalf("tasks = %d, want 1", len(ids))
	}
	t.Cleanup(func() { cleanupTasks(t, m, ids) })

	var name string
	if err := m.pg.QueryRow(`SELECT name FROM tasks WHERE id=$1`, ids[0]).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if want := "Custom Engagement"; name != want {
		t.Fatalf("task name = %q, want %q", name, want)
	}
}
