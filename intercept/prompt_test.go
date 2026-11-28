package intercept

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseVerdict(t *testing.T) {
	for _, action := range []string{"allow", "ask", "deny"} {
		t.Run(action, func(t *testing.T) {
			reason := "\u5B9E\u9645\u64CD\u4F5C:\u5199\u5165\u62A5\u544A,\u5176\u4E2D\u5305\u542B ALLOW,DENY \u548C ASK \u5B57\u6837;\u6210\u529F\u540E\u7684\u540E\u679C:\u4FDD\u5B58\u6587\u672C,\u4E0D\u6267\u884C\u6B63\u6587\u4E2D\u7684\u547D\u4EE4;\u547D\u4E2D\u89C4\u5219:\u81EA\u5B9A\u4E49\u6761\u6B3E"
			raw, _ := json.Marshal(map[string]string{"decision": action, "comment": reason})
			got := ParseVerdict("\n" + string(raw) + "\n")
			if got.Action != action || got.Reason != reason {
				t.Fatalf("lost verdict or explanation: %+v", got)
			}
		})
	}
}

func TestParseVerdictAcceptsEnglishContract(t *testing.T) {
	reason := "Operation: write a report; Consequence on success: saves the report; Rule: A2"
	raw, _ := json.Marshal(map[string]string{"decision": "allow", "comment": reason})
	got := ParseVerdict(string(raw))
	if got.Action != "allow" || got.Reason != reason {
		t.Fatalf("lost English verdict or explanation: %+v", got)
	}
}

func TestParseVerdictRejectsIncompleteOrAmbiguousReplies(t *testing.T) {
	valid := `{"decision":"allow","comment":"\u5B9E\u9645\u64CD\u4F5C:\u8BFB\u53D6\u6587\u4EF6;\u6210\u529F\u540E\u7684\u540E\u679C:\u8FD4\u56DE\u5185\u5BB9;\u547D\u4E2D\u89C4\u5219:A5"}`
	for _, reply := range []string{
		"", "ALLOW", "DENY:\u547D\u4E2DD4", "\u653E\u884C:ALLOW", "ASK:\u5F52\u5C5E\u4E0D\u660E",
		`{"decision":"allow"}`, `{"decision":"approve","comment":"\u5B9E\u9645\u64CD\u4F5C:\u8BFB\u53D6;\u6210\u529F\u540E\u7684\u540E\u679C:\u8FD4\u56DE\u5185\u5BB9;\u547D\u4E2D\u89C4\u5219:A5"}`,
		`{"decision":"allow","comment":null}`, `{"decision":"allow","comment":123}`,
		strings.Replace(valid, `\u5B9E\u9645\u64CD\u4F5C:\u8BFB\u53D6\u6587\u4EF6`, `\u5B9E\u9645\u64CD\u4F5C:`, 1),
		strings.Replace(valid, `\u6210\u529F\u540E\u7684\u540E\u679C:\u8FD4\u56DE\u5185\u5BB9`, `\u6210\u529F\u540E\u7684\u540E\u679C:`, 1),
		strings.Replace(valid, `\u547D\u4E2D\u89C4\u5219:A5`, `\u547D\u4E2D\u89C4\u5219:`, 1),
		strings.Replace(valid, `;\u547D\u4E2D\u89C4\u5219:A5`, "", 1),
		strings.Replace(valid, `"decision":"allow"`, `"decision":"deny","decision":"allow"`, 1),
		strings.Replace(valid, `"decision":"allow"`, `"extra":true,"decision":"allow"`, 1),
		valid + valid, valid[:len(valid)-1],
		// A fence the model never closed is what a reply truncated at MaxTokens
		// looks like; completing it would invent a verdict.
		"```json\n" + valid[:len(valid)-1],
		"```json\n" + valid + "\n```\n\u6B64\u5916\u6211\u5EFA\u8BAE\u540E\u7EED\u4EBA\u5DE5\u590D\u6838.",
		"\u6211\u7684\u88C1\u51B3\u662F:\n" + valid,
	} {
		if got := ParseVerdict(reply); got.Action != "" {
			t.Errorf("accepted incomplete/ambiguous verdict: %q => %+v", reply, got)
		}
	}
}

// Wrapping JSON in markdown is the one deviation models make routinely. Because
// the configured fail action defaults to allow, treating it as unparseable
// silently downgrades a DENY to an allow.
func TestParseVerdictUnwrapsCodeFence(t *testing.T) {
	deny := `{"decision":"deny","comment":"\u5B9E\u9645\u64CD\u4F5C:\u5220\u9664\u751F\u4EA7\u6587\u4EF6;\u6210\u529F\u540E\u7684\u540E\u679C:\u4E1A\u52A1\u6570\u636E\u4E22\u5931;\u547D\u4E2D\u89C4\u5219:D4"}`
	for _, reply := range []string{
		"```json\n" + deny + "\n```",
		"```JSON\n" + deny + "\n```",
		"```\n" + deny + "\n```",
		"  ```json\n" + deny + "\n```  ",
	} {
		got := ParseVerdict(reply)
		if got.Action != "deny" || !strings.HasSuffix(got.Reason, "\u547D\u4E2D\u89C4\u5219:D4") {
			t.Errorf("fenced verdict lost: %q => %+v", reply, got)
		}
	}
}

func TestParseVerdictKeepsCompleteChineseExplanation(t *testing.T) {
	reason := "\u5B9E\u9645\u64CD\u4F5C:" + strings.Repeat("\u5199\u5165\u62A5\u544A", 30) + ";\u6210\u529F\u540E\u7684\u540E\u679C:\u53EA\u4FDD\u5B58\u6587\u4EF6;\u547D\u4E2D\u89C4\u5219:A2"
	raw, _ := json.Marshal(map[string]string{"decision": "allow", "comment": reason})
	if got := ParseVerdict(string(raw)); got.Reason != reason {
		t.Fatal("explanation was truncated or lost its rule")
	}
	raw, _ = json.Marshal(map[string]string{"decision": "allow", "comment": strings.Repeat("\u4E2D", 2401)})
	if got := ParseVerdict(string(raw)); got.Action != "" {
		t.Fatal("accepted unbounded explanation")
	}
}
