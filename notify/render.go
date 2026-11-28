package notify

import (
	"strings"
	"unicode/utf8"
)

const ellipsis = "\u2026"

// TruncateBytes truncates s to at most max bytes, ensuring the result is valid UTF-8 and
// does not cut a multi-byte character.
//
// Why truncating at character boundaries is required: WeCom group robot's markdown has a
// 4096-byte hard limit (not character count), and a Chinese character is 3 bytes. A raw
// byte slice would split a character, producing invalid UTF-8 -- the platform either rejects
// the entire message or renders garbage squares. The implementation walks backwards from the
// cut position to the nearest rune start byte (identified by utf8.RuneStart checking for
// continuation bytes 0b10xxxxxx).
//
// max<=0 means unlimited. An ellipsis is appended after truncation unless max is too small
// to fit it.
func TruncateBytes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	budget := max - len(ellipsis)
	suffix := ellipsis
	if budget < 0 {
		// max is shorter than the ellipsis: skip the ellipsis to avoid exceeding max.
		budget = max
		suffix = ""
	}
	cut := budget
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}

// OneLine collapses multi-line text to a single line: folds all whitespace, then truncates
// by character count. Used for IM message title lines -- summaries often contain newlines that
// would break table/title layout if kept.
// max<=0 means unlimited.
func OneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	return TruncateRunes(s, max)
}

// TruncateRunes truncates s to at most max runes (not bytes), appending an ellipsis when
// truncated. max<=0 means unlimited.
//
// Distinct from TruncateBytes because platforms use different limits: WeCom limits by bytes,
// Telegram by character count. Using the wrong unit won't error -- it will just make messages
// much shorter than intended (Chinese: 1 character = 3 bytes; a 4096-byte cut yields ~1365
// characters), so both functions must be kept and chosen by channel.
func TruncateRunes(s string, max int) string {
	if max <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max <= 1 {
		return string(runes[:max])
	}
	return string(runes[:max-1]) + ellipsis
}

// TruncateHTML truncates an HTML fragment by character count without producing a broken tag.
//
// A plain character truncation of HTML can produce `<a href="htt` -- a truncated tag that the
// platform parser either rejects entirely or swallows following text as an attribute value.
// The approach here: truncate by characters, then check whether the tail contains an unclosed
// `<`; if so, retreat to before it.
//
// Full tag balancing (closing </b> etc.) is not done: Telegram's HTML parser auto-closes
// unclosed tags, and implementing balancing correctly for quoted attributes, comments, and
// self-closing tags would be disproportionately complex.
func TruncateHTML(s string, max int) string {
	if max <= 0 || len([]rune(s)) <= max {
		return s
	}
	cut := TruncateRunes(s, max)
	// If the tail has an unclosed `<` (i.e. `<` appears after the last `>`), retreat to before it.
	if lt := strings.LastIndex(cut, "<"); lt >= 0 && !strings.Contains(cut[lt:], ">") {
		cut = cut[:lt]
	}
	// If the tail has a truncated HTML entity (e.g. `&amp` without the closing `;`), retreat.
	// A dangling entity in a strict-entity parser can cause the entire message to be rejected --
	// a truncated digest message is already a common occurrence and not worth losing entirely.
	if amp := strings.LastIndex(cut, "&"); amp >= 0 && !strings.Contains(cut[amp:], ";") {
		cut = cut[:amp]
	}
	return cut
}

// packItemCount computes how many items fit within a budget when packing a digest message.
//
// Why pack whole items rather than render the full body and then truncate: truncation silently
// drops the back half of the item list, but those items' delivery records would still be marked
// as sent -- invisible in the message, invisible in the delivery history; the finding is simply
// gone. Packing whole items leaves the remainder in the database as the next batch, and the
// returned kept value is the count that was actually delivered.
//
// Parameters: maxSize<=0 means unlimited; reserve is budget held back for header/footer;
// size measures a rendered string (channels differ: WeCom/DingTalk by bytes, Telegram by
// rune count -- using the wrong unit won't error but will make messages far shorter than
// intended for multi-byte characters); render turns item idx into its actual rendered string
// (length varies by content; estimation is not feasible).
//
// Always returns at least 1 (when there are any items). A single extremely long item is sent
// anyway and final truncation acts as backstop; otherwise one oversized finding would stall
// the entire batch permanently.
func packItemCount(items []Item, maxSize, reserve int, footer string, size func(string) int, render func(Item, int) string) int {
	if maxSize <= 0 {
		return len(items)
	}
	budget := maxSize - reserve - size(footer)
	if budget < 0 {
		budget = 0
	}
	used := 0
	for i, it := range items {
		used += size(render(it, i))
		if used > budget && i > 0 {
			return i
		}
	}
	return len(items)
}

// byteSize / runeSize are the two measurement units for packItemCount, named to avoid bare
// func(s string) int closures at call sites where the chosen unit would otherwise be unclear.
func byteSize(s string) int { return len(s) }
func runeSize(s string) int { return utf8.RuneCountInString(s) }

// assetLine renders an asset list as a single display line; omits the rest with a count when
// there are more than limit assets. One finding may be anchored to dozens of assets; listing
// all of them would overflow the message with no information value.
func assetLine(assets []string, limit int) string {
	if len(assets) == 0 {
		return ""
	}
	if limit <= 0 || len(assets) <= limit {
		return strings.Join(assets, ", ")
	}
	return strings.Join(assets[:limit], ", ") + " and " + itoa(len(assets)) + " more"
}

// itoa is a short alias for strconv.Itoa, used only for building display strings to avoid
// importing strconv everywhere.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
