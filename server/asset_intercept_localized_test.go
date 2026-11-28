package server

import "testing"

func TestAssetInterceptErrorsLocalized(t *testing.T) {

	for _, c := range []struct{ label, msg string }{
		{"pattern_empty", errAssetInterceptPatternEmpty},
		{"bad_exact_ip", errAssetInterceptInvalidExactIPFmt},
		{"bad_cidr", errAssetInterceptInvalidCIDRFmt},
		{"bad_kind", errAssetInterceptInvalidKindFmt},
		{"bad_action", errTaskInterceptInvalidAction},
	} {
		assertEnglishOutput(t, c.label, c.msg)
	}

	for _, c := range []struct {
		label string
		req   assetInterceptRuleReq
	}{
		{"empty_pattern", assetInterceptRuleReq{Kind: "exact_ip", Pattern: "   "}},
		{"invalid_exact_ip", assetInterceptRuleReq{Kind: "exact_ip", Pattern: "not-an-ip"}},
		{"invalid_cidr", assetInterceptRuleReq{Kind: "cidr", Pattern: "nonsense"}},
		{"invalid_kind", assetInterceptRuleReq{Kind: "nope", Pattern: "example.com"}},
	} {
		req := c.req
		err := validateAssetInterceptRuleReq(&req)
		if err == nil {
			t.Fatalf("%s: \uC624\uB958\uAC00 \uC5C6\uC2B5\uB2C8\uB2E4(\uAC80\uC99D\uC744 \uD1B5\uACFC\uD568)", c.label)
		}
		assertEnglishOutput(t, c.label, err.Error())
	}

	okReq := assetInterceptRuleReq{Kind: "cidr", Pattern: "192.168.0.0/16"}
	if err := validateAssetInterceptRuleReq(&okReq); err != nil {
		t.Fatalf("\uC720\uD6A8\uD55C CIDR \uAC00 \uAC70\uBD80\uB418\uC5C8\uC2B5\uB2C8\uB2E4: %v", err)
	}

	badAction := taskInterceptRuleReq{Action: "nope", Kind: "exact_domain", Pattern: "example.com"}
	if err := validateTaskInterceptRuleReq(&badAction); err == nil {
		t.Fatalf("bad_action_path: \uC624\uB958\uAC00 \uC5C6\uC2B5\uB2C8\uB2E4(\uAC80\uC99D\uC744 \uD1B5\uACFC\uD568)")
	} else {
		assertEnglishOutput(t, "bad_action_path", err.Error())
	}

	defaultAction := taskInterceptRuleReq{Action: "", Kind: "exact_domain", Pattern: "example.com"}
	if err := validateTaskInterceptRuleReq(&defaultAction); err != nil {
		t.Fatalf("\uAE30\uBCF8 action \uC815\uADDC\uD654\uC5D0 \uC2E4\uD328\uD588\uC2B5\uB2C8\uB2E4: %v", err)
	}
	if defaultAction.Action != "block" {
		t.Fatalf("\uAE30\uBCF8 action \uC774 block \uC73C\uB85C \uC815\uADDC\uD654\uB418\uC9C0 \uC54A\uC558\uC2B5\uB2C8\uB2E4: %q", defaultAction.Action)
	}
}
