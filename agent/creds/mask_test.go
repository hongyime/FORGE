package creds

import (
	"strings"
	"testing"
)

func TestCredsMaskValue(t *testing.T) {
	cases := []struct{ value, want string }{
		{"sk-ant-api03-abcdefghijklmnop9876", "sk-a...9876 (len=33)"},
		{"abcdefghijkl", "abcd...ijkl (len=12)"},
		{"abc12345", "...45 (len=8)"},
		{"abc", "...bc (len=3)"},
		{"a", "... (len=1)"},
	}
	for _, tc := range cases {
		got := maskValue(tc.value)
		if got != tc.want {
			t.Fatalf("maskValue(%q)=%q, want %q", tc.value, got, tc.want)
		}
		if strings.Contains(got, tc.value) {
			t.Fatalf("maskValue(%q) contains the raw value", tc.value)
		}
	}
}
