package server

import "testing"

func TestTriggerErrorConstantsLocalized(t *testing.T) {
	cases := []struct {
		name string
		msg  string
	}{
		{"no_condition", errTriggerNoCondition},
		{"tool_set_empty", errTriggerToolSetEmpty},
		{"custom_only", errTriggerCustomOnly},
	}
	for _, c := range cases {
		assertEnglishOutput(t, c.name, c.msg)
	}
}

func TestValidateTriggerLocalized(t *testing.T) {
	if msg := validateTrigger(&triggerReq{}); msg != errTriggerNoCondition {
		t.Fatalf("\uC870\uAC74 \uB204\uB77D \uBB38\uAD6C = %q, \uAE30\uB300 = %q", msg, errTriggerNoCondition)
	}
	if msg := validateTrigger(&triggerReq{OnToolCall: true}); msg != errTriggerToolSetEmpty {
		t.Fatalf("\uB3C4\uAD6C \uBBF8\uC120\uD0DD \uBB38\uAD6C = %q, \uAE30\uB300 = %q", msg, errTriggerToolSetEmpty)
	}
	if msg := validateTrigger(&triggerReq{OnFinding: true}); msg != "" {
		t.Fatalf("\uC720\uD6A8 \uC785\uB825 \uBB38\uAD6C = %q, \uAE30\uB300 = \uBE48 \uBB38\uC790\uC5F4", msg)
	}
	if msg := validateTrigger(&triggerReq{OnToolCall: true, ToolNames: []string{"nmap"}}); msg != "" {
		t.Fatalf("\uC720\uD6A8 \uB3C4\uAD6C \uD638\uCD9C \uBB38\uAD6C = %q, \uAE30\uB300 = \uBE48 \uBB38\uC790\uC5F4", msg)
	}
}
