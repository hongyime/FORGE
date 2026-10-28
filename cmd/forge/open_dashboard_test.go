package main

import "testing"

func TestDashboardURL(t *testing.T) {
	ok := map[string]string{
		"127.0.0.1:8787": "http://127.0.0.1:8787/",
		"localhost:8787": "http://localhost:8787/",
		"[::1]:8787":     "http://[::1]:8787/",
	}
	for addr, want := range ok {
		got, valid := dashboardURL(addr)
		if !valid || got != want {
			t.Errorf("%s -> %q valid=%v, want %q", addr, got, valid, want)
		}
	}
	for _, addr := range []string{"0.0.0.0:8787", ":8787", "10.0.0.5:8787", "bad"} {
		if _, valid := dashboardURL(addr); valid {
			t.Errorf("%s accepted, want no auto-open", addr)
		}
	}
}
