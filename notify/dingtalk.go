package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"time"
)

// dingTalkChannel implements the DingTalk custom robot.
//
// Platform characteristics (which drive the implementation choices):
//   - Single robot rate limit is 20 messages/minute; excess is silently dropped (HTTP may
//     still return 200), so rate limiting must be enforced client-side -- see DefaultRatePerMin.
//   - Three security modes: HMAC signing / custom keyword / IP whitelist. Signing is the only
//     option that does not depend on message content, so only signing is supported (plus
//     bare webhooks with no security enabled).
//   - Both success and failure return HTTP 200; the errcode in the body distinguishes them --
//     not checking errcode would record a failed delivery as successful.
type dingTalkChannel struct{}

func (dingTalkChannel) Kind() string { return KindDingTalk }

func (dingTalkChannel) DefaultRatePerMin() int { return 20 }

// The DingTalk webhook URL contains the access_token, so the URL itself is a credential and
// is masked as a whole.
func (dingTalkChannel) SecretKeys() []string { return []string{"webhook", "secret"} }

// The destination is the webhook URL itself; changing the URL requires re-entering the signing key.
func (dingTalkChannel) DestinationKeys() []string { return []string{"webhook"} }

func (dingTalkChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("Webhook URL is missing")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("Webhook URL is invalid: %w", err)
	}
	return nil
}

// Send delivers one message. Uses ActionCard (with a button) when there is a detail link and
// only one item; otherwise uses markdown.
func (c dingTalkChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	hook := cfgString(cfg, "webhook")
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	endpoint, err := dingTalkSignedURL(hook, cfgString(cfg, "secret"), time.Now())
	if err != nil {
		return 0, Permanent(err)
	}

	title := markdownTitle(m)
	// DingTalk markdown body has no documented byte limit, but cap it anyway to
	// guard against abnormally large evidence fields.
	text, kept := markdownBody(m, 20000)

	var payload any
	if !m.Batch && len(m.Items) == 1 && m.Items[0].DetailURL != "" {
		payload = map[string]any{
			"msgtype": "actionCard",
			"actionCard": map[string]any{
				"title":          title,
				"text":           text,
				"btnOrientation": "0",
				"singleTitle":    "View details",
				"singleURL":      m.Items[0].DetailURL,
			},
		}
	} else {
		payload = map[string]any{
			"msgtype":  "markdown",
			"markdown": map[string]any{"title": title, "text": text},
		}
	}

	raw, err := doJSON(ctx, "POST", endpoint, nil, payload)
	if err != nil {
		return 0, err
	}
	// DingTalk hides business errors inside HTTP 200 responses.
	var res struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fmt.Errorf("failed to parse DingTalk response: %w (%s)", err, snippet(raw))
	}
	if res.ErrCode != 0 {
		// 301000 is signature verification failure; 310000 is keyword mismatch -- both are
		// config errors that won't self-heal on retry.
		return 0, Permanent(fmt.Errorf("DingTalk returned an error (%d): %s", res.ErrCode, res.ErrMsg))
	}
	return kept, nil
}

// dingTalkSignedURL appends timestamp and sign query parameters to the webhook URL
// per the official signing spec.
//
// Algorithm: string_to_sign = timestamp + "\n" + secret; HMAC-SHA256 keyed with secret;
// result is base64-encoded then URL-encoded. Timestamp is in milliseconds.
// When secret is empty the URL is returned as-is, supporting bots without signing enabled.
func dingTalkSignedURL(hook, secret string, now time.Time) (string, error) {
	if secret == "" {
		return hook, nil
	}
	ts := strconv.FormatInt(now.UnixMilli(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "\n" + secret))
	sign := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	u, err := url.Parse(hook)
	if err != nil {
		// Do not pass err through: url.Parse error text includes the full address (with access_token).
		return "", fmt.Errorf("failed to parse the Webhook URL: %s", redactRequestTarget(hook))
	}
	q := u.Query()
	q.Set("timestamp", ts)
	q.Set("sign", sign)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// validateHTTPURL checks that an address is usable, uses a supported scheme, and rejects
// literal IP targets that are in blocked ranges.
//
// Two important points:
//
//  1. Error messages must be redacted. url.Parse returns *url.Error whose Error() contains
//     the full original address, and for this feature the address embeds credentials (DingTalk
//     access_token, WeCom key, Telegram bot token, Feishu hook id). Previously this function
//     called `return err` directly, which leaked credentials into the 400 response from the
//     test endpoint, every delivery's last_error stored in the database, server logs, and the
//     delivery history API.
//
//  2. Literal IPs are checked here directly; hostnames are left for the dial phase
//     (blockInternalDial is the final enforcement point and also covers DNS rebinding).
//     The config-time check provides early feedback before the first delivery attempt.
//
// Restricting schemes is defensive: file:///gopher:// etc. cause unexpected http.Client
// behaviour (already blocked by the scheme check, but there is no reason to open that surface).
func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("cannot parse URL (%s)", redactRequestTarget(raw))
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("only http or https is supported. Got: %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("hostname is missing")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && isBlockedDialIP(ip) && !allowLocalTargets() {
		return fmt.Errorf("refusing to send to local or link-local address %s (set %s=1 to allow local services)", ip, AllowLocalTargetsEnv)
	}
	return nil
}
