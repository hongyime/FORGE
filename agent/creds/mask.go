package creds

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

const (
	maskSep        = "..."
	minValueLength = 4
	hashChars      = 16
)

// maskValue renders the only representation of a secret that may ever leave
// this package: up to the first four characters, a separator, the last four
// characters, and the total length. Values shorter than twelve characters
// reveal only their last two. The full value is never a substring of the mask.
func maskValue(v string) string {
	n := len(v)
	switch {
	case n >= 12:
		return v[:4] + maskSep + v[n-4:] + " (len=" + itoa(n) + ")"
	case n > 2:
		return maskSep + v[n-2:] + " (len=" + itoa(n) + ")"
	default:
		return maskSep + " (len=" + itoa(n) + ")"
	}
}

// valueHash is the dedupe identity of a secret: sha256 over the exact bytes,
// rendered as hex. The first hashChars characters are what a Finding stores.
func valueHash(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// isPlaceholder rejects obvious non-secrets so fixture/documented values do not
// masquerade as findings. It is deliberately conservative: anything that could
// be a real credential is accepted.
func isPlaceholder(v string) bool {
	if len(v) < minValueLength {
		return true
	}
	low := strings.ToLower(v)
	if strings.Contains(low, "${") || strings.HasPrefix(low, "$") {
		return true
	}
	if strings.HasPrefix(low, "<") && strings.HasSuffix(low, ">") {
		return true
	}
	if strings.Contains(low, "your-") || strings.Contains(low, "your_") || strings.Contains(low, "yourkey") {
		return true
	}
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		return true
	}
	switch low {
	case "changeme", "change_me", "change-me", "xxx", "xxxx", "xxxxx", "xxxxxx",
		"none", "null", "nil", "todo", "placeholder", "redacted", "dummy",
		"example", "password", "passwd", "secret", "token", "apikey", "value":
		return true
	}
	return strings.Trim(low, "x") == ""
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
