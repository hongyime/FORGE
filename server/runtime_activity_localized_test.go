package server

import (
	"fmt"
	"strings"
	"testing"
)

func TestRuntimeActivitySummariesLocalized(t *testing.T) {

	plain := map[string]string{
		"goalless_task_done": goallessTaskDoneSummary,
		"goal_breakdown_r0":  goalBreakdownRound0Summary,
		"queued_no_llm":      queuedNoLLMSummary,
		"queued_fifo":        queuedFIFOSummary,
	}
	for label, msg := range plain {
		assertEnglishOutput(t, label, msg)
	}

	fmtCases := map[string]string{
		"planner_round":       plannerRoundSummaryFmt,
		"timeout_final_round": timeoutFinalRoundSummaryFmt,
		"queued_conc_limit":   queuedConcurrencyLimitSummaryFmt,
	}
	for label, f := range fmtCases {
		if !strings.Contains(f, "%d") {
			t.Fatalf("%s: \uD3EC\uB9F7 \uC778\uC790 %%d \uAC00 \uC0AC\uB77C\uC84C\uC2B5\uB2C8\uB2E4: %q", label, f)
		}
		got := fmt.Sprintf(f, 7)
		assertEnglishOutput(t, label, got)
		if !strings.Contains(got, "7") {
			t.Fatalf("%s: \uD3EC\uB9F7 \uC778\uC790\uAC00 \uACB0\uACFC\uC5D0 \uBC18\uC601\uB418\uC9C0 \uC54A\uC558\uC2B5\uB2C8\uB2E4: %q", label, got)
		}
	}
}
