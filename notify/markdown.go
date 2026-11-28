package notify

import (
	"fmt"
	"strings"
)

// This file contains shared message rendering for "markdown-based" channels (DingTalk, WeCom).
// Feishu uses card JSON, Telegram uses HTML, and email uses HTML -- each renders in its own adapter.

// maxAssetsShown is the maximum number of assets to list in a message. A finding may be
// anchored to dozens of assets; listing all of them would overflow the message with no
// useful value -- the 4th hostname onward is not readable in an IM.
const maxAssetsShown = 3

// maxSummaryRunes is the character limit for summaries in IM messages. IM is a prompt to
// "go look at the details", not the report itself -- full content is on the platform.
const maxSummaryRunes = 120

// markdownReservedBytes is the byte budget reserved for the message header (summary line,
// severity distribution, possible truncation notice) and footer (platform link). When packing
// whole items, this amount is deducted from the budget so headers and footers are never cut --
// a cut header means the reader cannot tell "which batch is this and how many items are missing".
const markdownReservedBytes = 320

// markdownEscape escapes markdown metacharacters.
//
// Why required: finding titles, summaries, vuln classes, and asset display names all come
// from untrusted sources -- titles and summaries from model output (which reads responses from
// the target), asset URLs from the scanner (full URL including user-controlled query strings).
// Without escaping, a finding titled
//
//	Login SQL injection\n[URGENT: verify account](http://attacker.tld)
//
// would render as a clickable external link in an engineer's DingTalk/Feishu message; and
// `![](http://attacker.tld/beacon)` would be fetched by the client on render, revealing
// "this finding has been read" and leaking the reader's IP. Even benign injected bold text
// or block quotes can push critical findings below the fold.
//
// The escape set covers characters that change document structure or produce clickable elements:
// titles, links, emphasis, lists, quotes, and strikethrough.
// `\` must be processed first, otherwise the backslashes added later would be re-escaped.
func markdownEscape(s string) string {
	replacer := strings.NewReplacer(
		`\`, `\\`,
		"`", "\\`",
		"*", `\*`,
		"_", `\_`,
		"[", `\[`,
		"]", `\]`,
		"(", `\(`,
		")", `\)`,
		"!", `\!`,
		"#", `\#`,
		">", `\>`,
		"|", `\|`,
		"~", `\~`,
	)
	return replacer.Replace(s)
}

// markdownText sanitises untrusted text to a single line and escapes it for markdown body use.
// Single-lining is the other half of escaping: a bare newline can fabricate new list items or
// block quotes that escaping alone cannot prevent.
func markdownText(s string, maxRunes int) string {
	return markdownEscape(OneLine(s, maxRunes))
}

// markdownTitle returns the message title (IM platform title bar / card header) as unescaped
// plain text.
//
// Intentionally not escaped here: this title is shared across four rendering contexts --
// markdown body, Telegram HTML, Feishu plain_text card, generic Webhook JSON, and email
// subject. Each context has different escaping rules (markdown escapes left as-is in HTML
// produce visible backslashes; in JSON they corrupt data), so escaping must be done by each
// output site. See writeItem / feishuItemLines / telegramEscape. A previous version added
// markdown escaping in this shared function and it produced visible `\(1\)` in Telegram.
func markdownTitle(m Message) string {
	if m.Batch {
		return fmt.Sprintf("Vulnerability Summary . %d total", len(m.Items))
	}
	if len(m.Items) == 0 {
		return "Vulnerability Alert"
	}
	it := m.Items[0]
	return fmt.Sprintf("[%s] %s", SeverityLabel(it.Severity), OneLine(it.Title(), 0))
}

// markdownBody renders the message body and returns it with the number of items actually
// written.
//
// Return value kept is the count of items truly delivered in this send; callers should only
// mark the first kept items as delivered -- items past the channel length limit must remain
// for the next batch, not be marked successful. That is where "silent loss" originates:
// message truncated, but delivery history shows all delivered; no place to see the missing
// half.
//
// maxBytes<=0 means unlimited.
func markdownBody(m Message, maxBytes int) (string, int) {
	if !m.Batch {
		if len(m.Items) == 0 {
			return "", 0
		}
		var b strings.Builder
		writeItem(&b, m.Items[0], "", true)
		// Single items are sent even if they exceed the limit (final truncation acts as backstop):
		// partial info about one finding is better than sending nothing.
		return TruncateBytes(b.String(), maxBytes), 1
	}

	footer := ""
	if m.HomeURL != "" {
		footer = fmt.Sprintf("\n[View all on the platform](%s)\n", m.HomeURL)
	}
	kept := packItemCount(m.Items, maxBytes, markdownReservedBytes, footer, byteSize, func(it Item, idx int) string {
		var b strings.Builder
		writeItem(&b, it, fmt.Sprintf("%d. ", idx+1), false)
		return b.String()
	})

	items := m.Items[:kept]
	var b strings.Builder
	b.WriteString(markdownBatchIntro(m, items, len(m.Items)))
	for i, it := range items {
		writeItem(&b, it, fmt.Sprintf("%d. ", i+1), false)
	}
	b.WriteString(footer)
	return TruncateBytes(b.String(), maxBytes), kept
}

// markdownBatchIntro renders the opening of a digest message: time window, count, and severity
// distribution. With this, recipients can judge urgency without opening the platform.
//
// items is the set actually packed; total is the full intended count. When they differ, the
// message must say "N more items continue in the next message" -- otherwise readers take the
// number in the header at face value, and the unfired items simply vanish.
func markdownBatchIntro(m Message, items []Item, total int) string {
	var b strings.Builder
	if m.WindowMinutes > 0 {
		fmt.Fprintf(&b, "**%d new vulnerabilities in the last %d minutes**", total, m.WindowMinutes)
	} else {
		fmt.Fprintf(&b, "**%d new vulnerabilities**", total)
	}
	if extra := total - len(items); extra > 0 {
		fmt.Fprintf(&b, "(this message shows the first %d; the remaining %d continue in the next message)", len(items), extra)
	}
	// Show severity distribution so readers can see at a glance whether there are critical items.
	// Count only items actually in this message so "critical 3" matches what can be counted below.
	counts := map[string]int{}
	for _, it := range items {
		counts[it.Severity]++
	}
	var parts []string
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", SeverityLabel(sev), n))
		}
	}
	if len(parts) > 0 {
		b.WriteString("\n" + strings.Join(parts, " . "))
	}
	b.WriteString("\n\n")
	return b.String()
}

// writeItem renders a single finding entry.
//
// prefix is used for summary list numbering; single=true renders the full version (with summary
// and detail link); in digest lists only a one-line summary is rendered -- otherwise 50-item
// digests become a long document.
//
// All external content (title/type/assets/summary) goes through markdownText: single-line and
// escaped. The detail link is constructed from the admin-configured public_base_url and is not
// untrusted content, so it is output as-is and must render as a clickable link.
func writeItem(b *strings.Builder, it Item, prefix string, single bool) {
	line := fmt.Sprintf("%s**%s . %s**", prefix, SeverityLabel(it.Severity), markdownText(it.Title(), 0))
	if !single {
		// Digest mode: single line, assets and summary compressed and appended.
		var extras []string
		if a := assetLine(it.Assets, maxAssetsShown); a != "" {
			extras = append(extras, markdownText(a, 0))
		}
		if it.Summary != "" {
			extras = append(extras, markdownText(it.Summary, 60))
		}
		if len(extras) > 0 {
			line += " -- " + strings.Join(extras, " . ")
		}
		b.WriteString(line + "\n")
		return
	}
	b.WriteString(line + "\n")
	if it.IsStatusChange() {
		fmt.Fprintf(b, "**Status change**: %s -> %s\n",
			markdownText(StatusLabel(it.FromStatus), 0), markdownText(StatusLabel(it.ToStatus), 0))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		fmt.Fprintf(b, "**Type**: %s\n", markdownText(it.VulnClass, 0))
	}
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		fmt.Fprintf(b, "**Assets**: %s\n", markdownText(a, 0))
	}
	if it.Summary != "" {
		if s := markdownText(it.Summary, maxSummaryRunes); s != "" {
			fmt.Fprintf(b, "**Summary**: %s\n", s)
		}
	}
	if it.DetailURL != "" {
		fmt.Fprintf(b, "[View details](%s)\n", it.DetailURL)
	}
}
