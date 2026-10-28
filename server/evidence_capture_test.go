package server

import "testing"

func TestValidateCaptureURL(t *testing.T) {
	for _, ok := range []string{"http://127.0.0.1:8080/", "https://app.example.com/login"} {
		if _, err := validateCaptureURL(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "file:///etc/passwd", "ftp://example.com", "not a url"} {
		if _, err := validateCaptureURL(bad); err == nil {
			t.Errorf("%q accepted, want error", bad)
		}
	}
}
