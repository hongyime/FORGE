package server

import "testing"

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
