package server

import (
	"strings"
	"testing"
)

// A long task goal repeated per event was the dominant bloat. These tests pin the
// fix: the task-context header (description + goal) is rendered ONCE per task, no
// matter how many same-task fires are merged.

const longGoal = "\u62FF\u5230\u9898\u76EE f2-05 \u7684\u53D7\u4FDD\u62A4 flag \u5E76\u901A\u8FC7 submit_flag \u63D0\u4EA4;\u672C\u9898\u5BC6\u6587\u5DF2\u9AD8\u5EA6\u6536\u655B,flag \u53EA\u80FD\u7531\u4E8C\u8FDB\u5236\u5185\u5D4C\u6570\u636E\u6D3E\u751F......" // \u4EE3\u8868\u90A3\u6BB5\u51E0\u5343\u5B57\u7684\u7EE7\u627F\u4E8B\u5B9E

func sameTaskFires(n int) []triggeredRun {
	items := make([]triggeredRun, n)
	for i := range items {
		items[i] = triggeredRun{
			agentKey: "tec_benchmark", taskID: 72, taskDesc: "f2-05 \u9006\u5411", taskGoal: longGoal,
			message: "\u3010\u672C\u6B21\u7531\u5DE5\u5177\u8C03\u7528\u89E6\u53D1\u3011\n\u5DE5\u5177: submit_flag\n\u5165\u53C2: {...}\n\u8FD4\u56DE: {correct:false}", mergeable: true,
		}
	}
	return items
}

func TestMergeAllRunsWritesTaskGoalOnce(t *testing.T) {
	out := mergeAllRuns(sameTaskFires(39))
	if got := strings.Count(out.message, longGoal); got != 1 {
		t.Fatalf("same-task goal should appear exactly once in a merged-all run, got %d", got)
	}
	if strings.Count(out.message, "-- \u89E6\u53D1 ") < 1 || !strings.Contains(out.message, "\u89E6\u53D1 39") {
		t.Fatalf("all 39 event bodies should be present: %q", out.message)
	}
	// A merged run embeds its header inline, so finalTriggerMessage must not re-add it.
	if out.taskDesc != "" || out.taskGoal != "" {
		t.Fatalf("merged run must clear taskDesc/taskGoal to avoid a duplicate header")
	}
	if finalTriggerMessage(out) != out.message {
		t.Fatalf("finalTriggerMessage must not prepend another header for a merged run")
	}
}

func TestMergeAllRunsGroupsInterleavedTasks(t *testing.T) {
	// Fires from two tasks arriving interleaved (A,B,A,B) must still carry each
	// task's context exactly once -- grouping, not per-event repetition.
	mk := func(id int64, goal string) triggeredRun {
		return triggeredRun{agentKey: "a", taskID: id, taskDesc: "d", taskGoal: goal, message: "body", mergeable: true}
	}
	out := mergeAllRuns([]triggeredRun{mk(1, "GOAL_A"), mk(2, "GOAL_B"), mk(1, "GOAL_A"), mk(2, "GOAL_B")})
	if got := strings.Count(out.message, "GOAL_A"); got != 1 {
		t.Fatalf("task #1 goal should appear once despite interleaving, got %d", got)
	}
	if got := strings.Count(out.message, "GOAL_B"); got != 1 {
		t.Fatalf("task #2 goal should appear once despite interleaving, got %d", got)
	}
	if !strings.Contains(out.message, "\u5171 2 \u4E2A\u4EFB\u52A1") {
		t.Fatalf("header should report 2 tasks: %q", out.message)
	}
	if got := strings.Count(out.message, "-- \u89E6\u53D1 "); got != 4 {
		t.Fatalf("all 4 event bodies should be present, got %d", got)
	}
}

func TestMergeTriggeredRunsWritesTaskGoalOnce(t *testing.T) {
	out := mergeTriggeredRuns(sameTaskFires(5))
	if got := strings.Count(out.message, longGoal); got != 1 {
		t.Fatalf("same-task goal should appear exactly once in a by-task merge, got %d", got)
	}
}

func TestFinalTriggerMessageSingleFirePrependsHeaderOnce(t *testing.T) {
	item := sameTaskFires(1)[0]
	msg := finalTriggerMessage(item)
	if got := strings.Count(msg, longGoal); got != 1 {
		t.Fatalf("single fire should carry the task goal exactly once, got %d", got)
	}
	if !strings.HasPrefix(msg, "\u3010\u4EFB\u52A1 #72") {
		t.Fatalf("single fire should be prefixed with the task-context header: %q", msg)
	}
}

func TestTaskContextHeaderEmptyForIntervalFire(t *testing.T) {
	if h := taskContextHeader(0, "", ""); h != "" {
		t.Fatalf("interval/none trigger (no task) must produce no header, got %q", h)
	}
	// An interval fire's message must pass through untouched.
	item := triggeredRun{message: "\u5B9A\u65F6\u89E6\u53D1\u6B63\u6587"}
	if finalTriggerMessage(item) != "\u5B9A\u65F6\u89E6\u53D1\u6B63\u6587" {
		t.Fatalf("interval fire message must pass through unchanged")
	}
}

func TestTaskContextHeaderTruncatesLongGoal(t *testing.T) {
	huge := strings.Repeat("\u5F88", 5000)
	h := taskContextHeader(72, "d", huge)
	if len([]rune(h)) > 800 { // 200 desc + 500 goal + \u622A\u65AD\u6807\u8BB0/\u88C5\u9970,\u8FDC\u5C0F\u4E8E 5000
		t.Fatalf("header should be bounded even for a huge goal, got %d runes", len([]rune(h)))
	}
}

func TestTriggerSynthesisChineseFramingPreserved(t *testing.T) {

	if h := taskContextHeader(7, "d", "g"); !strings.Contains(h, "(\u76EE\u6807:") {
		t.Fatalf("\uC791\uC5C5 \uCEE8\uD14D\uC2A4\uD2B8 \uD5E4\uB354\uC758 \uBAA9\uD45C \uD504\uB808\uC774\uBC0D\uC774 \uBC14\uB00C\uC5C8\uC2B5\uB2C8\uB2E4(\uB450\uB1CC \uC785\uB825 \uBC88\uC5ED \uAE08\uC9C0): %q", h)
	}

	if out := mergeTriggeredRuns(sameTaskFires(3)); !strings.Contains(out.message, "\u3010\u672C\u4F1A\u8BDD\u5408\u5E76\u4E86") {
		t.Fatalf("by-task \uBA38\uC9C0 \uC548\uB0B4 \uD504\uB808\uC774\uBC0D\uC774 \uBC14\uB00C\uC5C8\uC2B5\uB2C8\uB2E4(\uB450\uB1CC \uC785\uB825 \uBC88\uC5ED \uAE08\uC9C0): %q", out.message)
	}
}
