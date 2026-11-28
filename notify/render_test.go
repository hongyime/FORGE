package notify

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateBytesKeepsValidUTF8(t *testing.T) {

	inputs := []string{
		"\u4E2D\u6587\u6D4B\u8BD5\u5185\u5BB9",
		"\u6DF7\u5408 mixed \u5185\u5BB9 content",
		"a\u4E2Db\u6587c\u6D4Bd\u8BD5e",
		"\u1F534\u1F7E0\u1F7E1\u1F535", // 4 \u5B57\u8282 emoji,\u5207\u9519\u66F4\u660E\u663E
		strings.Repeat("\u6F0F\u6D1E", 100),
	}
	for _, in := range inputs {
		for max := 1; max <= len(in)+2; max++ {
			got := TruncateBytes(in, max)
			if !utf8.ValidString(got) {
				t.Fatalf("\u8F93\u5165 %q max=%d: \u4EA7\u51FA\u975E\u6CD5 UTF-8 %q", in, max, got)
			}
			if len(got) > max {
				t.Fatalf("\u8F93\u5165 %q max=%d: \u7ED3\u679C %d \u5B57\u8282\u8D85\u51FA\u4E0A\u9650", in, max, len(got))
			}

			if len(in) <= max && got != in {
				t.Fatalf("\u8F93\u5165 %q max=%d: \u672A\u8D85\u9650\u5374\u6539\u52A8\u4E86\u5185\u5BB9 -> %q", in, max, got)
			}
		}
	}
}

func TestTruncateBytesZeroMeansUnlimited(t *testing.T) {
	long := strings.Repeat("x", 10000)
	if got := TruncateBytes(long, 0); got != long {
		t.Fatal("max=0 \u5E94\u8868\u793A\u4E0D\u9650\u5236")
	}
	if got := TruncateBytes(long, -5); got != long {
		t.Fatal("max<0 \u5E94\u8868\u793A\u4E0D\u9650\u5236")
	}
}

func TestTruncateBytesEllipsisBudget(t *testing.T) {

	got := TruncateBytes("abcdefgh", 1)
	if len(got) > 1 {
		t.Fatalf("max=1 \u65F6\u7ED3\u679C %q \u957F\u5EA6 %d \u8D85\u9650", got, len(got))
	}

	if got := TruncateBytes("abcdefgh", 5); !strings.HasSuffix(got, ellipsis) {
		t.Fatalf("\u671F\u671B\u5E26\u7701\u7565\u53F7,\u5F97\u5230 %q", got)
	}
}

func TestTruncateRunesCountsCharactersNotBytes(t *testing.T) {

	s := "\u4E00\u4E8C\u4E09\u56DB\u4E94\u516D\u4E03\u516B\u4E5D\u5341"
	got := TruncateRunes(s, 5)
	if n := utf8.RuneCountInString(got); n != 5 {
		t.Fatalf("\u671F\u671B 5 \u4E2A\u5B57\u7B26,\u5F97\u5230 %d \u4E2A (%q)", n, got)
	}

	if utf8.RuneCountInString(TruncateBytes(s, 5)) >= 5 {
		t.Fatal("\u5B57\u8282\u53E3\u5F84\u4E0D\u5E94\u4EA7\u51FA\u4E0E\u5B57\u7B26\u53E3\u5F84\u76F8\u540C\u7684\u5B57\u7B26\u6570")
	}
}

func TestOneLineCollapsesWhitespace(t *testing.T) {
	got := OneLine("\u7B2C\u4E00\u884C\n\n\u7B2C\u4E8C\u884C\t\u5E26\u5236\u8868   \u591A\u7A7A\u683C", 0)
	if strings.ContainsAny(got, "\n\t") {
		t.Fatalf("\u5E94\u6298\u53E0\u6240\u6709\u7A7A\u767D,\u5F97\u5230 %q", got)
	}
	if strings.Contains(got, "  ") {
		t.Fatalf("\u4E0D\u5E94\u4FDD\u7559\u8FDE\u7EED\u7A7A\u683C,\u5F97\u5230 %q", got)
	}

	got = OneLine("\u4E00\u4E8C\u4E09\u56DB\u4E94\u516D\u4E03\u516B\u4E5D\u5341", 4)
	if n := utf8.RuneCountInString(got); n != 4 {
		t.Fatalf("\u671F\u671B 4 \u5B57\u7B26,\u5F97\u5230 %d (%q)", n, got)
	}
}

func TestTruncateHTMLNeverCutsTagInHalf(t *testing.T) {

	s := `<b>\u6807\u9898</b>\u6B63\u6587\u6B63\u6587\u6B63\u6587<a href="https://example.com/very/long/path">\u67E5\u770B\u8BE6\u60C5</a>`
	for max := 1; max <= utf8.RuneCountInString(s)+2; max++ {
		got := TruncateHTML(s, max)
		if n := utf8.RuneCountInString(got); max > 0 && n > max {
			t.Fatalf("max=%d: \u7ED3\u679C %d \u5B57\u7B26\u8D85\u9650", max, n)
		}

		if lt := strings.LastIndex(got, "<"); lt >= 0 && !strings.Contains(got[lt:], ">") {
			t.Fatalf("max=%d: \u5C3E\u90E8\u6807\u7B7E\u88AB\u5207\u65AD -> %q", max, got)
		}
	}
}

func TestAssetLineOmitsExcess(t *testing.T) {
	if got := assetLine(nil, 3); got != "" {
		t.Fatalf("\u65E0\u8D44\u4EA7\u5E94\u8FD4\u56DE\u7A7A\u4E32,\u5F97\u5230 %q", got)
	}
	if got := assetLine([]string{"a", "b"}, 3); got != "a, b" {
		t.Fatalf("\u672A\u8D85\u9650\u5E94\u5168\u5217,\u5F97\u5230 %q", got)
	}

	got := assetLine([]string{"a", "b", "c", "d", "e"}, 2)
	if !strings.Contains(got, "and 5 more") {
		t.Fatalf("\u5E94\u6807\u6CE8\u603B\u6570 5,\u5F97\u5230 %q", got)
	}
}

func TestSeverityAndStatusLabels(t *testing.T) {
	if AtLeast("", "low") {
		t.Fatal("\u7A7A\u7EA7\u522B\u5E8F\u6570\u4E3A 0,\u5E94\u88AB\u4EFB\u4F55\u95E8\u69DB\u6321\u4F4F")
	}
	if !AtLeast("critical", "") {
		t.Fatal("\u7A7A\u95E8\u69DB\u5E94\u653E\u884C")
	}
	if got := StatusLabel("fixed"); got != "Fixed" {
		t.Fatalf("\u672A\u77E5\u72B6\u6001\u6620\u5C04,\u5F97\u5230 %q", got)
	}

	if got := StatusLabel("weird_status"); got != "weird_status" {
		t.Fatalf("\u672A\u77E5\u72B6\u6001\u5E94\u539F\u6837\u56DE\u663E,\u5F97\u5230 %q", got)
	}
}

//

func TestTruncateHTMLNeverCutsEntity(t *testing.T) {
	s := "aaaa&amp;bbbb&lt;cccc&quot;dddd"
	for max := 1; max <= utf8.RuneCountInString(s)+2; max++ {
		got := TruncateHTML(s, max)

		if amp := strings.LastIndex(got, "&"); amp >= 0 && !strings.Contains(got[amp:], ";") {
			t.Fatalf("max=%d: \u5C3E\u90E8\u7559\u4E0B\u5B9E\u4F53\u6B8B\u7247 %q", max, got[amp:])
		}
		if strings.Contains(got, "&amp\x00") {
			t.Fatalf("max=%d: \u51FA\u73B0\u7578\u5F62\u5B9E\u4F53", max)
		}
	}
}
