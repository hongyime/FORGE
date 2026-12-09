package server

import "testing"

func TestFeedTargetResolverForms(t *testing.T) {
	for _, target := range []string{
		"https://localhost/",
		"localhost",
		"127.0.0.1",
		"127.0.0.1:4280",
		"10.99.99.3",
	} {
		if !feedTargetResolver(target) {
			t.Errorf("feedTargetResolver(%q) = false, want true", target)
		}
	}
	if feedTargetResolver("http://nonexistent-host-forge-test.invalid/") {
		t.Error("feedTargetResolver(unresolvable) = true, want false")
	}
	for _, tc := range []struct{ in, want string }{
		{"http://dvwa:8080/x", "dvwa"},
		{"1.2.3.4:80", "1.2.3.4"},
		{"example.com/path", "example.com"},
		{"example.com", "example.com"},
	} {
		if got := feedTargetHost(tc.in); got != tc.want {
			t.Errorf("feedTargetHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
