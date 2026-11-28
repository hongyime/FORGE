package notify

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"
)

// Channel is an adapter for one notification channel. Implementations must be stateless:
// the same instance is used concurrently for multiple channel configurations; credentials
// are always passed in via the cfg parameter.
type Channel interface {
	// Kind returns the channel type identifier; must match the registry key.
	Kind() string
	// Validate is called when a channel config is saved. It checks required fields and format.
	// Errors are shown directly to the configurator and must say which field is missing, not
	// just "invalid configuration".
	Validate(cfg map[string]any) error
	// Send delivers one message and returns the number of items actually delivered and an error.
	//
	// Why return a count: all platforms have message length limits; a digest may not fit the
	// whole batch. If callers unconditionally mark the whole batch as delivered, truncated items
	// disappear -- invisible in the message, shown as successful in delivery history, never
	// reported as missing. Returning kept lets callers mark only the first kept items and leave
	// the rest for the next batch.
	//
	// An error means delivery failed; *PermanentError means it should not be retried.
	// kept is meaningless on error.
	Send(ctx context.Context, cfg map[string]any, m Message) (int, error)
	// DefaultRatePerMin returns the platform's recommended per-minute delivery limit, used as
	// the default rate for newly created channel instances. 0 means no known limit.
	DefaultRatePerMin() int
	// SecretKeys returns the names of credential fields in this channel's config. These values
	// are masked in API responses; on update, a masked value means "keep the stored value".
	// Only the channel implementation knows which fields are credentials (WeCom's entire webhook
	// URL is one; DingTalk's only the separate secret field), so this knowledge must come from
	// the channel rather than being guessed by the layer above.
	SecretKeys() []string
	// DestinationKeys returns the names of fields that determine where messages are sent.
	//
	// Security-sensitive for the same reason as SecretKeys: destination and credentials are
	// two independent sets of fields. Allowing "change the address, keep the credentials as-is"
	// lets anyone who can edit channel config send stored credentials to a server they control --
	// completely defeating the purpose of masking. See PrepareConfigUpdate.
	DestinationKeys() []string
}

// registry is the channel registry. Intentionally a literal map rather than init() self-
// registration: all available channels are visible in one place, and adding a new channel
// causes a compile-time error if it is forgotten here, rather than a runtime surprise.
var registry = map[string]Channel{
	KindDingTalk: dingTalkChannel{},
	KindFeishu:   feishuChannel{},
	KindWeCom:    weComChannel{},
	KindWebhook:  webhookChannel{},
	KindTelegram: telegramChannel{},
	KindEmail:    emailChannel{},
}

// Get retrieves a channel implementation by kind.
func Get(kind string) (Channel, bool) {
	c, ok := registry[kind]
	return c, ok
}

// ValidKind reports whether kind is a supported channel type.
func ValidKind(kind string) bool {
	_, ok := registry[kind]
	return ok
}

// Kinds returns all supported channel types in alphabetical order (for stable UI dropdowns).
func Kinds() []string {
	out := make([]string, 0, len(registry))
	for k := range registry {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// PermanentError marks a delivery failure that should not be retried: bad credentials,
// target refused, invalid request body, etc. Retry only helps transient failures (network
// jitter, rate limiting, server 5xx); retrying a permanent error with backoff just buries
// the real error in retry noise.
type PermanentError struct{ Err error }

func (e *PermanentError) Error() string { return e.Err.Error() }
func (e *PermanentError) Unwrap() error { return e.Err }

// Permanent marks err as a permanent failure. Returns nil when err is nil, so callers can
// write `return Permanent(someCheck())`.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return &PermanentError{Err: err}
}

// IsPermanent reports whether err's chain carries a permanent failure marker.
func IsPermanent(err error) bool {
	var pe *PermanentError
	return errors.As(err, &pe)
}

// ---- Config read helpers ----
//
// Channel configs come from a JSONB column, deserialized by encoding/json into map[string]any
// where numbers are float64 and arrays are []any. These helpers unify that conversion and
// tolerate type drift from UI form submissions (e.g. port entered as a string).

// cfgString reads a string config field, trimming surrounding whitespace -- copy-pasting from
// web forms often introduces it.
func cfgString(cfg map[string]any, key string) string {
	v, ok := cfg[key]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

// cfgInt reads an integer config field, accepting float64 (JSON default) and string sources.
func cfgInt(cfg map[string]any, key string) int {
	switch v := cfg[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0
		}
		return n
	default:
		return 0
	}
}

// cfgBool reads a boolean config field, also accepting string "true"/"1".
func cfgBool(cfg map[string]any, key string) bool {
	switch v := cfg[key].(type) {
	case bool:
		return v
	case string:
		s := strings.ToLower(strings.TrimSpace(v))
		return s == "true" || s == "1" || s == "yes"
	default:
		return false
	}
}

// cfgStrings reads a string-array config field, trimming whitespace and dropping empty strings.
func cfgStrings(cfg map[string]any, key string) []string {
	raw, ok := cfg[key].([]any)
	if !ok {
		// Also accept a single string, for form submissions that only have one value.
		if s := cfgString(cfg, key); s != "" {
			return []string{s}
		}
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		s, ok := v.(string)
		if !ok {
			continue
		}
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// cfgMap reads a string-map config field (e.g. custom HTTP headers), trimming whitespace and
// dropping blank keys.
func cfgMap(cfg map[string]any, key string) map[string]string {
	raw, ok := cfg[key].(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		s, ok := v.(string)
		if !ok {
			continue
		}
		out[k] = s
	}
	return out
}
