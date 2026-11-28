package notify

import "testing"

func TestParseFilterMalformedFallsBackToMatchAll(t *testing.T) {

	cases := []struct {
		name string
		raw  string
	}{
		{"\u7A7A\u8F93\u5165", ""},
		{"\u975E\u6CD5 JSON", `{not json`},
		{"\u622A\u65AD\u7684 JSON", `{"min_severity":`},
		{"\u7C7B\u578B\u4E0D\u5339\u914D", `{"min_severity": 123, "task_ids": "abc"}`},
		{"\u9876\u5C42\u662F\u6570\u7EC4", `[1,2,3]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := ParseFilter([]byte(tc.raw))
			if f.MinSeverity != "" || len(f.TaskIDs) != 0 || len(f.AssetIDs) != 0 {
				t.Fatalf("\u7578\u5F62\u914D\u7F6E\u5E94\u9000\u5316\u4E3A\u96F6\u503C Filter,\u5F97\u5230 %+v", f)
			}

			ev := Snapshot{Kind: EventFindingCreated, Severity: "low", VulnClass: "XSS"}
			if !Match(f, ev) {
				t.Fatal("\u96F6\u503C Filter \u5E94\u547D\u4E2D\u6240\u6709\u4E8B\u4EF6")
			}
		})
	}
}

func TestMatchSeverityThreshold(t *testing.T) {
	ev := func(sev string) Snapshot {
		return Snapshot{Kind: EventFindingCreated, Severity: sev}
	}
	cases := []struct {
		min    string
		sev    string
		expect bool
	}{
		{"", "low", true},
		{"", "critical", true},
		{"high", "critical", true},
		{"high", "high", true},
		{"high", "medium", false},
		{"high", "low", false},
		{"critical", "high", false},
		{"critical", "critical", true},

		{"low", "", false},
		{"low", "unknown", false},
		{"", "", true},
	}
	for _, tc := range cases {
		got := Match(Filter{MinSeverity: tc.min}, ev(tc.sev))
		if got != tc.expect {
			t.Errorf("min=%q sev=%q: \u671F\u671B %v \u5F97\u5230 %v", tc.min, tc.sev, tc.expect, got)
		}
	}
}

func TestMatchScopeRestrictions(t *testing.T) {
	ev := Snapshot{
		Kind:      EventFindingCreated,
		Severity:  "high",
		TaskID:    7,
		AssetIDs:  []int64{10, 20},
		VulnClass: "SQL\u6CE8\u5165",
	}
	cases := []struct {
		name   string
		filter Filter
		expect bool
	}{
		{"\u7A7A\u8303\u56F4=\u4E0D\u9650", Filter{}, true},
		{"\u4EFB\u52A1\u547D\u4E2D", Filter{TaskIDs: []int64{7}}, true},
		{"\u4EFB\u52A1\u672A\u547D\u4E2D", Filter{TaskIDs: []int64{8}}, false},
		{"\u4EFB\u52A1\u591A\u9009\u542B\u547D\u4E2D", Filter{TaskIDs: []int64{8, 7}}, true},
		{"\u8D44\u4EA7\u6709\u4EA4\u96C6", Filter{AssetIDs: []int64{20, 99}}, true},
		{"\u8D44\u4EA7\u65E0\u4EA4\u96C6", Filter{AssetIDs: []int64{99}}, false},
		{"\u4EFB\u52A1\u4E0E\u8D44\u4EA7\u540C\u65F6\u547D\u4E2D", Filter{TaskIDs: []int64{7}, AssetIDs: []int64{10}}, true},
		{"\u4EFB\u52A1\u547D\u4E2D\u4F46\u8D44\u4EA7\u672A\u547D\u4E2D", Filter{TaskIDs: []int64{7}, AssetIDs: []int64{99}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Match(tc.filter, ev); got != tc.expect {
				t.Errorf("\u671F\u671B %v \u5F97\u5230 %v", tc.expect, got)
			}
		})
	}
}

func TestMatchVulnClassKeywords(t *testing.T) {
	ev := func(class string) Snapshot {
		return Snapshot{Kind: EventFindingCreated, Severity: "high", VulnClass: class}
	}
	cases := []struct {
		name   string
		filter Filter
		class  string
		expect bool
	}{
		{"include \u4E3A\u7A7A=\u5168\u6536", Filter{}, "\u4EFB\u610F\u7C7B\u578B", true},
		{"include \u547D\u4E2D", Filter{VulnClassInclude: []string{"SQL"}}, "SQL\u6CE8\u5165", true},
		{"include \u672A\u547D\u4E2D", Filter{VulnClassInclude: []string{"\u547D\u4EE4\u6267\u884C"}}, "SQL\u6CE8\u5165", false},
		{"include \u591A\u8BCD\u4EFB\u4E00\u547D\u4E2D", Filter{VulnClassInclude: []string{"\u547D\u4EE4\u6267\u884C", "SQL"}}, "SQL\u6CE8\u5165", true},
		{"\u5927\u5C0F\u5199\u4E0D\u654F\u611F", Filter{VulnClassInclude: []string{"sql"}}, "SQL\u6CE8\u5165", true},
		{"exclude \u547D\u4E2D\u5373\u6392\u9664", Filter{VulnClassExclude: []string{"\u4FE1\u606F\u6CC4\u9732"}}, "\u4FE1\u606F\u6CC4\u9732", false},
		{"exclude \u672A\u547D\u4E2D\u5219\u653E\u884C", Filter{VulnClassExclude: []string{"\u4FE1\u606F\u6CC4\u9732"}}, "SQL\u6CE8\u5165", true},

		{"\u6392\u9664\u4F18\u5148\u4E8E\u5305\u542B", Filter{
			VulnClassInclude: []string{"SQL"},
			VulnClassExclude: []string{"\u6CE8\u5165"},
		}, "SQL\u6CE8\u5165", false},

		{"\u7A7A\u767D\u5173\u952E\u8BCD\u88AB\u5FFD\u7565", Filter{VulnClassInclude: []string{"", "  "}}, "SQL\u6CE8\u5165", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Match(tc.filter, ev(tc.class)); got != tc.expect {
				t.Errorf("\u671F\u671B %v \u5F97\u5230 %v", tc.expect, got)
			}
		})
	}
}

func TestMatchStatusChangeRequiresOptIn(t *testing.T) {
	ev := Snapshot{Kind: EventFindingStatusChanged, Severity: "critical", FromStatus: "pending", ToStatus: "fixed"}

	if Match(Filter{MinSeverity: "low"}, ev) {
		t.Fatal("\u72B6\u6001\u53D8\u66F4\u4E8B\u4EF6\u5728\u672A\u5F00\u542F\u65F6\u5E94\u88AB\u8DF3\u8FC7")
	}
	if !Match(Filter{OnStatusChange: true}, ev) {
		t.Fatal("\u5F00\u542F on_status_change \u540E\u72B6\u6001\u53D8\u66F4\u4E8B\u4EF6\u5E94\u547D\u4E2D")
	}

	created := Snapshot{Kind: EventFindingCreated, Severity: "critical"}
	if !Match(Filter{MinSeverity: "low"}, created) {
		t.Fatal("\u521B\u5EFA\u4E8B\u4EF6\u4E0D\u5E94\u4F9D\u8D56 on_status_change")
	}
}

func TestMatchOperationalAlertRequiresSeparateOptIn(t *testing.T) {
	alert := Snapshot{Kind: EventOperationalAlert, Severity: "high"}
	if Match(Filter{}, alert) {
		t.Fatal("operational alert matched without opt-in")
	}
	if !Match(Filter{OnOperationalAlerts: true}, alert) {
		t.Fatal("operational alert did not match its dedicated filter")
	}
}
