package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// weComMarkdownLimit is the hard byte limit for WeCom group robot markdown content (bytes,
// not characters). This is the tightest constraint of all six channels and the main reason
// TruncateBytes exists.
const weComMarkdownLimit = 4096

// weComChannel implements the WeCom (Enterprise WeChat) group robot.
//
// Platform characteristics:
//   - Auth is solely via a key in the webhook URL; signing is not supported -- the URL itself
//     is the entire credential.
//   - markdown content limit is 4096 bytes (not characters). A Chinese character is 3 bytes,
//     so only ~1365 characters of body are available. Client-side truncation is mandatory;
//     the platform rejects oversized messages entirely rather than truncating them.
//   - Rate limit is 20 messages/minute, enforced client-side.
type weComChannel struct{}

func (weComChannel) Kind() string { return KindWeCom }

func (weComChannel) DefaultRatePerMin() int { return 20 }

// WeCom has only one credential field (the webhook URL key) and does not support signing,
// so there is no "credential that outlives an address change" to worry about.
func (weComChannel) SecretKeys() []string { return []string{"webhook"} }

// WeCom has only one field; it is both destination and credential, so there is no
// "credential left behind after an address change" scenario.
func (weComChannel) DestinationKeys() []string { return []string{"webhook"} }

func (weComChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("Webhook URL is missing")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("Webhook URL is invalid: %w", err)
	}
	return nil
}

func (c weComChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	// A digest batch can be long (50 items x one line each + prefix); 4096 bytes is easy to exceed.
	// Truncation happens here rather than relying on a platform error: a rejected message loses
	// the entire batch, while truncation delivers at least the first few items.
	content, kept := markdownBody(m, weComMarkdownLimit)
	payload := map[string]any{
		"msgtype":  "markdown",
		"markdown": map[string]any{"content": content},
	}
	raw, err := doJSON(ctx, "POST", cfgString(cfg, "webhook"), nil, payload)
	if err != nil {
		return 0, err
	}
	var res struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fmt.Errorf("failed to parse WeCom response: %w (%s)", err, snippet(raw))
	}
	if res.ErrCode != 0 {
		// 45009 is "API call count exceeded" -- the platform's rate-limit window rolls over,
		// so backoff-retry is effective. Reaching this means client-side rate_per_min was too
		// aggressive; retry is a backstop, not the fix (lower the channel's rate limit instead).
		if res.ErrCode == 45009 {
			return 0, fmt.Errorf("WeCom rate limit reached (%d): %s", res.ErrCode, res.ErrMsg)
		}
		// 93000 is an invalid webhook key -- permanent failure; retry won't self-heal.
		return 0, Permanent(fmt.Errorf("WeCom returned an error (%d): %s", res.ErrCode, res.ErrMsg))
	}
	return kept, nil
}
