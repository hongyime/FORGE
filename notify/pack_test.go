package notify

import (
	"strings"
	"testing"
	"unicode/utf8"
)

//

func TestMarkdownBodyPacksWholeItemsWithinByteLimit(t *testing.T) {

	m := batchMsg(200)
	body, kept := markdownBody(m, weComMarkdownLimit)

	if len(body) > weComMarkdownLimit {
		t.Fatalf("\u6B63\u6587 %d \u5B57\u8282\u8D85\u4E0A\u9650 %d", len(body), weComMarkdownLimit)
	}
	if !utf8.ValidString(body) {
		t.Fatal("\u6B63\u6587\u4E0D\u662F\u5408\u6CD5 UTF-8")
	}
	if kept <= 0 || kept >= len(m.Items) {
		t.Fatalf("\u5E94\u53EA\u88C5\u4E0B\u4E00\u90E8\u5206(0 < kept < %d),\u5F97\u5230 %d", len(m.Items), kept)
	}

	if !strings.Contains(body, "remaining") || !strings.Contains(body, "next message") {
		t.Fatalf("\u5934\u90E8\u5E94\u8BF4\u660E\u8FD8\u6709\u591A\u5C11\u6761\u672A\u5305\u542B\u5728\u672C\u6761\u91CC:\n%s", body[:minInt(400, len(body))])
	}

	for i := 0; i < kept; i++ {
		if !strings.Contains(body, "finding"+itoa(i+1)) {
			t.Fatalf("\u7B2C %d \u6761\u5E94\u5728\u672C\u6761\u6D88\u606F\u91CC:\n%s", i+1, body)
		}
	}
	if strings.Contains(body, "finding"+itoa(kept+1)) {
		t.Fatalf("\u7B2C %d \u6761\u4E0D\u8BE5\u51FA\u73B0(\u5B83\u5C5E\u4E8E\u4E0B\u4E00\u6279)", kept+1)
	}
}

func TestMarkdownBodyKeepsEverythingWhenUnderLimit(t *testing.T) {
	m := batchMsg(3)
	body, kept := markdownBody(m, 0) // 0 = \u4E0D\u9650\u5236
	if kept != len(m.Items) {
		t.Fatalf("\u4E0D\u9650\u5236\u957F\u5EA6\u65F6\u5E94\u5168\u90E8\u4FDD\u7559,\u5F97\u5230 kept=%d", kept)
	}
	if strings.Contains(body, "remaining") {
		t.Fatalf("\u6CA1\u6709\u622A\u65AD\u65F6\u4E0D\u8BE5\u51FA\u73B0\u622A\u65AD\u63D0\u793A:\n%s", body)
	}
}

func TestMarkdownBodyAlwaysKeepsAtLeastOneItem(t *testing.T) {

	m := batchMsg(5)
	_, kept := markdownBody(m, 50)
	if kept != 1 {
		t.Fatalf("\u81F3\u5C11\u5E94\u4FDD\u7559 1 \u6761,\u5F97\u5230 %d", kept)
	}
}

func TestMarkdownBodySingleReturnsOne(t *testing.T) {
	_, kept := markdownBody(singleMsg(), 4096)
	if kept != 1 {
		t.Fatalf("\u5355\u6761\u6D88\u606F\u5E94\u62A5\u9001\u8FBE 1 \u6761,\u5F97\u5230 %d", kept)
	}

	if _, k := markdownBody(Message{}, 4096); k != 0 {
		t.Fatalf("\u7A7A\u6D88\u606F\u5E94\u62A5 0 \u6761,\u5F97\u5230 %d", k)
	}
}

func TestTelegramPackingUsesRuneBudget(t *testing.T) {
	m := batchMsg(200)
	text, kept := telegramHTML(m)

	if n := utf8.RuneCountInString(text); n > telegramTextLimit {
		t.Fatalf("\u6B63\u6587 %d \u5B57\u7B26\u8D85\u4E0A\u9650 %d", n, telegramTextLimit)
	}
	if kept <= 0 || kept >= len(m.Items) {
		t.Fatalf("\u5E94\u53EA\u88C5\u4E0B\u4E00\u90E8\u5206,\u5F97\u5230 %d", kept)
	}
	if !strings.Contains(text, "next message") {
		t.Fatalf("\u5E94\u8BF4\u660E\u8FD8\u6709\u4F59\u91CF\u672A\u5305\u542B:\n%.300s", text)
	}
}

func TestFeishuPackingReportsKept(t *testing.T) {
	m := batchMsg(2000)
	_, kept := feishuCard(m)
	if kept <= 0 || kept >= len(m.Items) {
		t.Fatalf("\u5361\u7247\u5E94\u53EA\u88C5\u4E0B\u4E00\u90E8\u5206,\u5F97\u5230 %d", kept)
	}
}

func TestWebhookAndEmailReportAllItems(t *testing.T) {

	m := batchMsg(7)
	if n := len(m.Items); n != 7 {
		t.Fatal("\u524D\u7F6E\u6761\u4EF6\u4E0D\u6210\u7ACB")
	}

	if _, k := markdownBody(m, 0); k != len(m.Items) {
		t.Fatalf("\u4E0D\u9650\u5236\u957F\u5EA6\u65F6\u5E94\u7528\u5168\u90E8,\u5F97\u5230 %d", k)
	}
}

func TestMarkdownEscapesUntrustedContent(t *testing.T) {
	cases := []struct {
		name  string
		item  Item
		must  []string // \u7ED3\u679C\u91CC\u5FC5\u987B\u51FA\u73B0(\u8F6C\u4E49\u5F62\u6001)
		wrong []string // \u7ED3\u679C\u91CC\u4E0D\u5F97\u51FA\u73B0(\u672A\u8F6C\u4E49\u5F62\u6001)
	}{
		{
			name: "\u6807\u9898\u91CC\u7684\u6362\u884C + \u5916\u94FE",
			item: Item{
				Severity: "high",
				Name:     "\u767B\u5F55\u53E3 SQL \u6CE8\u5165\n[\u7D27\u6025:\u70B9\u6B64\u9A8C\u8BC1\u8D26\u53F7](http://attacker.tld)",
			},

			must:  []string{"\\[\u7D27\u6025:\u70B9\u6B64\u9A8C\u8BC1\u8D26\u53F7\\]", `\(http://attacker.tld\)`},
			wrong: []string{"\n[\u7D27\u6025", "\n\n[\u7D27\u6025"},
		},
		{
			name: "\u6807\u9898\u91CC\u7684\u56FE\u7247\u4FE1\u6807",
			item: Item{
				Severity: "high",
				Name:     "\u6F0F\u6D1E ![](http://attacker.tld/beacon)",
			},
			must:  []string{`\!`, `\(http://attacker.tld/beacon\)`},
			wrong: []string{"![]("},
		},
		{
			name: "\u8D44\u4EA7\u540D\u91CC\u7684\u5F3A\u8C03\u4E0E\u5F15\u7528",
			item: Item{
				Severity: "high",
				Name:     "\u666E\u901A\u6807\u9898",
				Assets:   []string{"a.com/*\u6CE8\u5165*>\u5F15\u7528"},
			},
			must:  []string{"\\*\u6CE8\u5165\\*", `\>`},
			wrong: []string{"*\u6CE8\u5165*"},
		},
		{
			name: "\u6458\u8981\u91CC\u7684\u53CD\u5F15\u53F7\u4E0E\u7AD6\u7EBF",
			item: Item{
				Severity: "high",
				Name:     "\u6807\u9898",
				Summary:  "`code` | \u8868\u683C",
			},
			must:  []string{"\\`code\\`", `\|`},
			wrong: []string{"`code`"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := Message{Items: []Item{tc.item}}

			var b strings.Builder
			writeItem(&b, tc.item, "", true)
			got := b.String()
			for _, want := range tc.must {
				if !strings.Contains(got, want) {
					t.Errorf("\u7F3A\u5C11\u8F6C\u4E49\u5F62\u6001 %q:\n%s", want, got)
				}
			}
			for _, bad := range tc.wrong {
				if strings.Contains(got, bad) {
					t.Errorf("\u51FA\u73B0\u4E86\u672A\u8F6C\u4E49\u5F62\u6001 %q(\u53EF\u88AB\u7528\u6765\u6CE8\u5165\u7ED3\u6784\u6216\u5916\u94FE):\n%s", bad, got)
				}
			}
			_ = m
		})
	}
}

func TestMarkdownEscapeBackslashFirst(t *testing.T) {
	if got := markdownEscape(`a\b*c`); got != `a\\b\*c` {
		t.Fatalf("\u8F6C\u4E49\u987A\u5E8F\u6709\u8BEF,\u5F97\u5230 %q", got)
	}
}

func TestTelegramTitleHasNoMarkdownEscapes(t *testing.T) {
	m := Message{Items: []Item{{Severity: "high", Name: "alert(1) *\u91CD\u70B9*"}}}
	text, _ := telegramHTML(m)
	if strings.Contains(text, `\(`) || strings.Contains(text, `\*`) {
		t.Fatalf("Telegram \u6B63\u6587\u91CC\u51FA\u73B0\u4E86 markdown \u7684\u53CD\u659C\u6760\u8F6C\u4E49:\n%s", text)
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
