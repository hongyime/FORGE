package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"forge/db"
)

//

// These tests cover the endpoint restored from upstream FORGE: judge token totals
// and the per-day series, plus the no-database graceful path.
const judgeFixtureModel = "judge-usage-test-fixture"

// judgeUsageRig opens the shared test database and registers fixture cleanup.
func judgeUsageRig(t *testing.T) (*Server, *db.DB) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) -- skipping", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("EnsureLLMUsageTable \uC2E4\uD328: %v", err)
	}
	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE model = $1`, judgeFixtureModel)
	}
	cleanup()
	t.Cleanup(cleanup)
	return &Server{m: &Manager{pg: d}}, d
}

// callJudgeUsage invokes the handler directly (auth is covered by auth tests).
func callJudgeUsage(t *testing.T, s *Server, query string) (int, db.JudgeUsage) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/intercept/judge/usage"+query, nil)
	s.interceptJudgeUsage(rec, req)
	var out db.JudgeUsage
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("\uC751\uB2F5 JSON \uD30C\uC2F1 \uC2E4\uD328: %v (body=%s)", err, rec.Body.String())
		}
	}
	return rec.Code, out
}

// insertUsage writes one ledger row. tsShiftDays > 0 backdates it for the window test.
func insertUsage(t *testing.T, d *db.DB, worker string, in, out, cacheRead, cacheWrite int, tsShiftDays int) {
	t.Helper()
	_, err := d.Exec(`
INSERT INTO llm_usage(worker, model, profile_name, input_tokens, output_tokens, cache_read, cache_write, status, ts)
VALUES ($1,$2,'fixture',$3,$4,$5,$6,'ok', now() - ($7 * interval '1 day'))`,
		worker, judgeFixtureModel, in, out, cacheRead, cacheWrite, tsShiftDays)
	if err != nil {
		t.Fatalf("fixture insert \uC2E4\uD328: %v", err)
	}
}

func TestInterceptJudgeUsageAggregates(t *testing.T) {
	s, d := judgeUsageRig(t)

	base, err := d.JudgeUsageStats(30)
	if err != nil {
		t.Fatalf("baseline JudgeUsageStats \uC2E4\uD328: %v", err)
	}

	insertUsage(t, d, "judge", 100, 20, 7, 3, 0)
	insertUsage(t, d, "judge", 50, 10, 0, 0, 0)
	insertUsage(t, d, "worker", 999, 999, 999, 999, 0) // \uC9D1\uACC4\uC5D0\uC11C \uC81C\uC678\uB418\uC5B4\uC57C \uD568

	code, got := callJudgeUsage(t, s, "")
	if code != http.StatusOK {
		t.Fatalf("status=%d want 200 (body=%s)", code, "")
	}
	if got.Calls-base.Calls != 2 {
		t.Errorf("calls delta=%d want 2", got.Calls-base.Calls)
	}
	if got.InputTokens-base.InputTokens != 150 {
		t.Errorf("input delta=%d want 150 (judge \uC544\uB2CC \uD589\uC774 \uC11E\uC600\uC744 \uAC00\uB2A5\uC131)", got.InputTokens-base.InputTokens)
	}
	if got.OutputTokens-base.OutputTokens != 30 {
		t.Errorf("output delta=%d want 30", got.OutputTokens-base.OutputTokens)
	}
	if got.CacheReadTokens-base.CacheReadTokens != 7 {
		t.Errorf("cache_read delta=%d want 7", got.CacheReadTokens-base.CacheReadTokens)
	}
	if got.CacheWriteTokens-base.CacheWriteTokens != 3 {
		t.Errorf("cache_write delta=%d want 3", got.CacheWriteTokens-base.CacheWriteTokens)
	}

	today := time.Now().UTC().Format("2006-01-02")
	var found bool
	for _, day := range got.Daily {
		if day.Date == today {
			found = true
			if day.Calls < 2 {
				t.Errorf("\uC624\uB298 \uBC84\uD0B7 calls=%d want >=2", day.Calls)
			}
			if day.InputTokens < 150 {
				t.Errorf("\uC624\uB298 \uBC84\uD0B7 input=%d want >=150", day.InputTokens)
			}
		}
	}
	if !found {
		t.Errorf("\uC77C\uC790 \uACC4\uC5F4\uC5D0 \uC624\uB298(%s) \uBC84\uD0B7\uC774 \uC5C6\uC74C: %+v", today, got.Daily)
	}
}

func TestInterceptJudgeUsageDaysWindow(t *testing.T) {
	s, d := judgeUsageRig(t)

	insertUsage(t, d, "judge", 11, 1, 0, 0, 3) // \uCC3D \uBC16(3\uC77C \uC804)
	insertUsage(t, d, "judge", 22, 2, 0, 0, 0) // \uCC3D \uC548

	_, recent := callJudgeUsage(t, s, "?days=1")
	cutoff := time.Now().UTC().AddDate(0, 0, -1).Format("2006-01-02")
	for _, day := range recent.Daily {
		if day.Date < cutoff {
			t.Errorf("days=1 \uC778\uB370 \uCC3D \uBC16 \uBC84\uD0B7(%s)\uC774 \uBC18\uD658\uB428 (cutoff=%s)", day.Date, cutoff)
		}
	}
	if recent.Calls < 2 {
		t.Errorf("\uB204\uACC4 calls=%d want >=2 (\uCC3D\uACFC \uBB34\uAD00\uD558\uAC8C \uC804\uCCB4 \uAE30\uAC04\uC744 \uC138\uC57C \uD568)", recent.Calls)
	}

	_, all := callJudgeUsage(t, s, "?days=0") // 0 = \uAE30\uBCF8 30\uC77C\uB85C \uBCF4\uC815
	if len(all.Daily) > 31 {
		t.Errorf("days=0 \uBCF4\uC815 \uD6C4 \uBC84\uD0B7 \uC218\uAC00 \uBE44\uC815\uC0C1\uC801\uC73C\uB85C \uB9CE\uC74C: %d", len(all.Daily))
	}
}

func TestInterceptJudgeUsageWithoutDatabase(t *testing.T) {
	s := &Server{m: &Manager{}}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/intercept/judge/usage", nil)
	s.interceptJudgeUsage(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want 200", rec.Code)
	}
	var out db.JudgeUsage
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("\uC751\uB2F5 JSON \uD30C\uC2F1 \uC2E4\uD328: %v", err)
	}
	if out.Calls != 0 || len(out.Daily) != 0 {
		t.Errorf("DB \uC5C6\uC744 \uB54C\uB294 \uBE48 \uACC4\uC5F4\uC774\uC5B4\uC57C \uD568: %+v", out)
	}
}
