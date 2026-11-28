package db

import "testing"

func rule(kind, pattern string, enabled bool) AssetInterceptRule {
	return AssetInterceptRule{Kind: kind, Pattern: pattern, Enabled: enabled}
}

func TestMatchAssetInterceptRules(t *testing.T) {
	cases := []struct {
		name    string
		rules   []AssetInterceptRule
		domains []string
		ips     []string
		urls    []string
		want    bool
		wantVal string
	}{
		{"\u5185\u7F6E\u6A21\u7CCA\u653F\u5E9C\u57DF\u540D\u547D\u4E2D", []AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)},
			[]string{"www.beijing.gov.cn"}, nil, nil, true, "www.beijing.gov.cn"},
		{"\u6A21\u7CCA\u6559\u80B2\u57DF\u540D\u547D\u4E2D", []AssetInterceptRule{rule("fuzzy_domain", ".edu", true)},
			[]string{"mit.edu"}, nil, nil, true, "mit.edu"},
		{"\u5168\u7B49\u57DF\u540D\u547D\u4E2D\u5927\u5C0F\u5199\u4E0D\u654F\u611F", []AssetInterceptRule{rule("exact_domain", "Example.com", true)},
			[]string{"example.com"}, nil, nil, true, "example.com"},
		{"\u5168\u7B49\u57DF\u540D\u4E0D\u547D\u4E2D\u5B50\u57DF", []AssetInterceptRule{rule("exact_domain", "example.com", true)},
			[]string{"a.example.com"}, nil, nil, false, ""},
		{"\u5168\u7B49IP\u547D\u4E2D", []AssetInterceptRule{rule("exact_ip", "203.0.113.5", true)},
			nil, []string{"203.0.113.5"}, nil, true, "203.0.113.5"},
		{"\u6A21\u7CCAIP\u524D\u7F00\u547D\u4E2D", []AssetInterceptRule{rule("fuzzy_ip", "203.0.113.", true)},
			nil, []string{"203.0.113.99"}, nil, true, "203.0.113.99"},
		{"CIDR \u547D\u4E2D", []AssetInterceptRule{rule("cidr", "192.168.0.0/16", true)},
			nil, []string{"192.168.5.20"}, nil, true, "192.168.5.20"},
		{"CIDR \u4E0D\u547D\u4E2D", []AssetInterceptRule{rule("cidr", "192.168.0.0/16", true)},
			nil, []string{"10.0.0.1"}, nil, false, ""},
		{"\u5168\u7B49URL\u547D\u4E2D", []AssetInterceptRule{rule("exact_url", "https://a.gov.cn/login", true)},
			nil, nil, []string{"https://a.gov.cn/login"}, true, "https://a.gov.cn/login"},
		{"\u6A21\u7CCAURL\u547D\u4E2D\u8DEF\u5F84", []AssetInterceptRule{rule("fuzzy_url", "/admin", true)},
			nil, nil, []string{"https://x.com/admin/panel"}, true, "https://x.com/admin/panel"},
		{"\u7981\u7528\u89C4\u5219\u4E0D\u547D\u4E2D", []AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", false)},
			[]string{"www.gov.cn"}, nil, nil, false, ""},
		{"\u65E0\u89C4\u5219\u4E0D\u547D\u4E2D", nil, []string{"www.gov.cn"}, nil, nil, false, ""},
		{"\u7A7Apattern\u4E0D\u547D\u4E2D", []AssetInterceptRule{rule("fuzzy_domain", "  ", true)},
			[]string{"www.gov.cn"}, nil, nil, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, val, ok := MatchAssetInterceptRules(c.rules, c.domains, c.ips, c.urls)
			if ok != c.want {
				t.Fatalf("\u547D\u4E2D = %v, \u671F\u671B %v (rule=%+v)", ok, c.want, r)
			}
			if ok && val != c.wantVal {
				t.Fatalf("\u547D\u4E2D\u503C = %q, \u671F\u671B %q", val, c.wantVal)
			}
		})
	}
}

func TestEvaluateAssetGate(t *testing.T) {
	block := []AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)}
	allow := []AssetInterceptRule{rule("fuzzy_domain", "example.com", true)}

	if d := EvaluateAssetGate(block, allow, []string{"www.gov.cn"}, nil, nil); d.Allowed {
		t.Fatal("\u547D\u4E2D\u62E6\u622A\u89C4\u5219\u5E94\u88AB\u62D2\u7EDD")
	}

	d := EvaluateAssetGate(block, allow, []string{"foo.other.com"}, nil, nil)
	if d.Allowed {
		t.Fatal("\u6709\u767D\u540D\u5355\u4E14\u4E0D\u547D\u4E2D\u5E94\u88AB\u62D2\u7EDD")
	}
	if d.Reason == "" {
		t.Fatal("\u62D2\u7EDD\u5E94\u5E26\u539F\u56E0")
	}

	if d := EvaluateAssetGate(block, allow, []string{"api.example.com"}, nil, nil); !d.Allowed {
		t.Fatal("\u547D\u4E2D\u767D\u540D\u5355\u5E94\u653E\u884C")
	}

	if d := EvaluateAssetGate(block, nil, []string{"foo.other.com"}, nil, nil); !d.Allowed {
		t.Fatal("\u65E0\u767D\u540D\u5355\u65F6\u672A\u547D\u4E2D\u62E6\u622A\u5E94\u653E\u884C")
	}

	disabledAllow := []AssetInterceptRule{rule("fuzzy_domain", "example.com", false)}
	if d := EvaluateAssetGate(nil, disabledAllow, []string{"foo.other.com"}, nil, nil); !d.Allowed {
		t.Fatal("\u767D\u540D\u5355\u5168\u7981\u7528\u65F6\u5E94\u653E\u884C")
	}

	if d := EvaluateAssetGate(
		[]AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)},
		[]AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)},
		[]string{"www.gov.cn"}, nil, nil,
	); d.Allowed {
		t.Fatal("\u62E6\u622A\u5E94\u4F18\u5148\u4E8E\u5141\u8BB8")
	}
}

func TestAssetInterceptCandidates(t *testing.T) {

	a := &Asset{Type: "service", URL: "https://portal.beijing.gov.cn:8443/app"}
	domains, _, urls := a.interceptCandidates()
	if len(urls) != 1 || urls[0] != a.URL {
		t.Fatalf("urls = %v", urls)
	}
	found := false
	for _, d := range domains {
		if d == "portal.beijing.gov.cn" {
			found = true
		}
	}
	if !found {
		t.Fatalf("URL host \u672A\u62C6\u5165\u57DF\u540D\u5019\u9009: %v", domains)
	}
	r, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)}, domains, nil, urls)
	if !ok {
		t.Fatalf("\u4EC5\u5E26 URL \u7684\u653F\u5E9C\u670D\u52A1\u8D44\u4EA7\u5E94\u88AB fuzzy_domain \u547D\u4E2D, rule=%+v", r)
	}

	b := &Asset{Type: "service", URL: "http://10.1.2.3/x"}
	_, ips, _ := b.interceptCandidates()
	if r, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{rule("cidr", "10.0.0.0/8", true)}, nil, ips, nil); !ok {
		t.Fatalf("URL \u4E2D\u7684 IP \u5E94\u88AB CIDR \u547D\u4E2D, ips=%v rule=%+v", ips, r)
	}
}
