package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// DeviceCode is one RFC 8628 device-authorization response. DeviceCode is the
// server-side polling secret; only UserCode and the verification URI are shown
// to the operator.
type DeviceCode struct {
	DeviceCode              string
	UserCode                string
	VerificationURI         string
	VerificationURIComplete string
	ExpiresIn               int
	Interval                int
}

// DeviceToken is one successful device-code token response. It is never
// formatted.
type DeviceToken struct {
	AccessToken  string
	RefreshToken string
	IDToken      string
	TokenType    string
	ExpiresIn    int
}

// RFC 8628 section 3.5 poll outcomes. A pending or slow-down poll is retried; expired
// and denied are terminal.
var (
	ErrDevicePending  = errors.New("device authorization is still pending")
	ErrDeviceSlowDown = errors.New("device authorization was polled too fast")
	ErrDeviceExpired  = errors.New("device authorization expired")
	ErrDeviceDenied   = errors.New("device authorization was denied")
)

const (
	deviceCodeGrantType     = "urn:ietf:params:oauth:grant-type:device_code"
	deviceDefaultInterval   = 5
	deviceSlowDownIncrement = 5
)

// DevicePollInterval returns the wait between polls, adding the RFC 8628 section 3.5
// slow-down increment when the last poll asked for it.
func DevicePollInterval(interval int, slowDown bool) int {
	if interval <= 0 {
		interval = deviceDefaultInterval
	}
	if slowDown {
		interval += deviceSlowDownIncrement
	}
	return interval
}

// BeginDeviceCode asks the provider for a user code and verification URI.
// Errors carry only the HTTP status, never the response body.
func BeginDeviceCode(ctx context.Context, client *http.Client, endpoint, clientID, scope string) (DeviceCode, error) {
	if strings.TrimSpace(endpoint) == "" || strings.TrimSpace(clientID) == "" {
		return DeviceCode{}, errors.New("device authorization: endpoint and client id are required")
	}
	if client == nil {
		client = http.DefaultClient
	}
	form := url.Values{"client_id": {clientID}}
	if scope = strings.TrimSpace(scope); scope != "" {
		form.Set("scope", scope)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return DeviceCode{}, err
	}
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	req.Header.Set("accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return DeviceCode{}, fmt.Errorf("device authorization: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return DeviceCode{}, fmt.Errorf("device authorization failed (HTTP %d)", resp.StatusCode)
	}
	var payload struct {
		DeviceCode              string `json:"device_code"`
		UserCode                string `json:"user_code"`
		VerificationURI         string `json:"verification_uri"`
		VerificationURIComplete string `json:"verification_uri_complete"`
		ExpiresIn               int    `json:"expires_in"`
		Interval                int    `json:"interval"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return DeviceCode{}, errors.New("device authorization returned malformed JSON")
	}
	if payload.DeviceCode == "" || payload.UserCode == "" || payload.VerificationURI == "" || payload.ExpiresIn <= 0 {
		return DeviceCode{}, errors.New("device authorization response is missing required fields")
	}
	if payload.Interval <= 0 {
		payload.Interval = deviceDefaultInterval
	}
	return DeviceCode{
		DeviceCode:              payload.DeviceCode,
		UserCode:                payload.UserCode,
		VerificationURI:         payload.VerificationURI,
		VerificationURIComplete: payload.VerificationURIComplete,
		ExpiresIn:               payload.ExpiresIn,
		Interval:                payload.Interval,
	}, nil
}

// PollDeviceToken performs one poll. It returns a sentinel error for the
// pending, slow-down, expired and denied states and a DeviceToken on success.
func PollDeviceToken(ctx context.Context, client *http.Client, tokenURL, clientID, deviceCode string) (DeviceToken, error) {
	if strings.TrimSpace(tokenURL) == "" || strings.TrimSpace(clientID) == "" || strings.TrimSpace(deviceCode) == "" {
		return DeviceToken{}, errors.New("device token poll: token URL, client id and device code are required")
	}
	if client == nil {
		client = http.DefaultClient
	}
	form := url.Values{
		"client_id":   {clientID},
		"device_code": {deviceCode},
		"grant_type":  {deviceCodeGrantType},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return DeviceToken{}, err
	}
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	req.Header.Set("accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return DeviceToken{}, fmt.Errorf("device token poll: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusBadRequest {
		return DeviceToken{}, fmt.Errorf("device token poll failed (HTTP %d)", resp.StatusCode)
	}
	var payload struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		IDToken      string `json:"id_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int    `json:"expires_in"`
		Error        string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return DeviceToken{}, errors.New("device token poll returned malformed JSON")
	}
	switch payload.Error {
	case "":
		// A token response follows.
	case "authorization_pending":
		return DeviceToken{}, ErrDevicePending
	case "slow_down":
		return DeviceToken{}, ErrDeviceSlowDown
	case "expired_token":
		return DeviceToken{}, ErrDeviceExpired
	case "access_denied":
		return DeviceToken{}, ErrDeviceDenied
	default:
		// Never echo provider-controlled error text; it may carry secrets.
		return DeviceToken{}, errors.New("device authorization was refused")
	}
	if payload.AccessToken == "" {
		return DeviceToken{}, errors.New("device token response is missing access_token")
	}
	if payload.TokenType == "" {
		payload.TokenType = "Bearer"
	}
	return DeviceToken{
		AccessToken:  payload.AccessToken,
		RefreshToken: payload.RefreshToken,
		IDToken:      payload.IDToken,
		TokenType:    payload.TokenType,
		ExpiresIn:    payload.ExpiresIn,
	}, nil
}
