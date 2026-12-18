package oauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBeginDeviceCode(t *testing.T) {
	var gotForm map[string][]string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatalf("parse form: %v", err)
		}
		gotForm = r.PostForm
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"device_code":"dev-1","user_code":"BCDF-GHJK","verification_uri":"https://example.test/device","verification_uri_complete":"https://example.test/device?user_code=BCDF-GHJK","expires_in":600}`))
	}))
	defer upstream.Close()

	dc, err := BeginDeviceCode(context.Background(), upstream.Client(), upstream.URL, "client-1", "openid profile")
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if dc.DeviceCode != "dev-1" || dc.UserCode != "BCDF-GHJK" || dc.VerificationURI != "https://example.test/device" || dc.ExpiresIn != 600 || dc.Interval != deviceDefaultInterval {
		t.Fatalf("device code = %+v", dc)
	}
	if gotForm["client_id"][0] != "client-1" || gotForm["scope"][0] != "openid profile" {
		t.Fatalf("form = %v", gotForm)
	}
}

func TestBeginDeviceCodeErrorClasses(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"http error hides body", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"secret-body-must-not-leak"}`))
		}},
		{"malformed json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{`)) }},
		{"missing fields", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"device_code":"d"}`)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewServer(tc.handler)
			defer upstream.Close()
			_, err := BeginDeviceCode(context.Background(), upstream.Client(), upstream.URL, "client-1", "")
			if err == nil {
				t.Fatal("expected an error")
			}
			if strings.Contains(err.Error(), "secret-body-must-not-leak") {
				t.Fatalf("error leaked the response body: %v", err)
			}
		})
	}
	if _, err := BeginDeviceCode(context.Background(), nil, "", "client-1", ""); err == nil {
		t.Fatal("empty endpoint must be rejected")
	}
}

func TestPollDeviceTokenStates(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want error
	}{
		{"pending", `{"error":"authorization_pending"}`, ErrDevicePending},
		{"slow down", `{"error":"slow_down"}`, ErrDeviceSlowDown},
		{"expired", `{"error":"expired_token"}`, ErrDeviceExpired},
		{"denied", `{"error":"access_denied"}`, ErrDeviceDenied},
		{"unknown error", `{"error":"invalid_grant","error_description":"raw-secret-must-not-leak"}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := r.ParseForm(); err != nil {
					t.Fatalf("parse form: %v", err)
				}
				if r.PostForm.Get("grant_type") != deviceCodeGrantType || r.PostForm.Get("device_code") != "dev-1" || r.PostForm.Get("client_id") != "client-1" {
					t.Fatalf("poll form = %v", r.PostForm)
				}
				_, _ = w.Write([]byte(tc.body))
			}))
			defer upstream.Close()
			_, err := PollDeviceToken(context.Background(), upstream.Client(), upstream.URL, "client-1", "dev-1")
			if tc.want != nil {
				if !errors.Is(err, tc.want) {
					t.Fatalf("err = %v, want %v", err, tc.want)
				}
				return
			}
			if err == nil || strings.Contains(err.Error(), "raw-secret-must-not-leak") {
				t.Fatalf("unknown error = %v", err)
			}
		})
	}
}

func TestPollDeviceTokenSuccess(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"at","refresh_token":"rt","id_token":"it","expires_in":3600}`))
	}))
	defer upstream.Close()
	tok, err := PollDeviceToken(context.Background(), upstream.Client(), upstream.URL, "client-1", "dev-1")
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	if tok.AccessToken != "at" || tok.RefreshToken != "rt" || tok.IDToken != "it" || tok.TokenType != "Bearer" || tok.ExpiresIn != 3600 {
		t.Fatalf("token = %+v", tok)
	}
}

func TestDevicePollInterval(t *testing.T) {
	if got := DevicePollInterval(0, false); got != deviceDefaultInterval {
		t.Fatalf("default interval = %d", got)
	}
	if got := DevicePollInterval(5, true); got != 10 {
		t.Fatalf("slow-down interval = %d", got)
	}
	if got := DevicePollInterval(3, false); got != 3 {
		t.Fatalf("explicit interval = %d", got)
	}
}
