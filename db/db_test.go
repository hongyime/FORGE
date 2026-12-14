package db

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

type schemaExecFunc func(context.Context, string, ...any) (sql.Result, error)

func (f schemaExecFunc) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return f(ctx, query, args...)
}

func TestApplySchemaRetriesOnlyDeadlocks(t *testing.T) {
	deadlockAttempts := 0
	delays := []time.Duration{}
	err := applySchemaWithRetry(t.Context(), schemaExecFunc(func(context.Context, string, ...any) (sql.Result, error) {
		deadlockAttempts++
		if deadlockAttempts < 3 {
			return nil, &pgconn.PgError{Code: "40P01", Message: "deadlock detected"}
		}
		return nil, nil
	}), "CREATE TABLE t (id int)", func(delay time.Duration) {
		delays = append(delays, delay)
	})
	if err != nil {
		t.Fatal(err)
	}
	if deadlockAttempts != 3 {
		t.Fatalf("schema attempts=%d, want 3", deadlockAttempts)
	}
	if len(delays) != 2 || delays[0] != schemaDeadlockRetryDelays[0] || delays[1] != schemaDeadlockRetryDelays[1] {
		t.Fatalf("schema retry delays=%v", delays)
	}

	nonRetryable := errors.New("permission denied")
	nonRetryableAttempts := 0
	err = applySchemaWithRetry(t.Context(), schemaExecFunc(func(context.Context, string, ...any) (sql.Result, error) {
		nonRetryableAttempts++
		return nil, nonRetryable
	}), "CREATE TABLE t (id int)", func(time.Duration) {
		t.Fatal("non-deadlock error must not be retried")
	})
	if !errors.Is(err, nonRetryable) || nonRetryableAttempts != 1 {
		t.Fatalf("non-retryable result: attempts=%d err=%v", nonRetryableAttempts, err)
	}
}

// testDSN returns the dedicated test DSN, skipping the test when no test
// database is configured and rejecting any non-test database name.
func testDSN(t *testing.T) string {
	t.Helper()
	return TestDSN(t)
}

// TestOpenSeed opens the live dev PG, applies schema, seeds, and verifies the
// builtin agents + their variable catalog exist. Skips if PG is unreachable.
func TestOpenSeed(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer d.Close()

	wantAgents := len(builtinAgents)
	var agents int
	if err := d.QueryRow(`SELECT count(*) FROM agents WHERE builtin`).Scan(&agents); err != nil {
		t.Fatal(err)
	}
	if agents != wantAgents {
		t.Fatalf("want %d builtin agents, got %d", wantAgents, agents)
	}

	// planner should have at least its seeded catalog vars
	wantPlannerVars := 0
	for _, a := range builtinAgents {
		if a.key == "planner" {
			wantPlannerVars = len(a.vars)
			break
		}
	}
	var plannerVars int
	if err := d.QueryRow(`
SELECT count(*) FROM agent_prompt_vars v
JOIN agents a ON a.id = v.agent_id
WHERE a.key = 'planner'`).Scan(&plannerVars); err != nil {
		t.Fatal(err)
	}
	if plannerVars < wantPlannerVars {
		t.Fatalf("want at least %d planner vars, got %d", wantPlannerVars, plannerVars)
	}

	// re-open must be idempotent (no duplicate agents)
	d2, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	if err := d2.QueryRow(`SELECT count(*) FROM agents WHERE builtin`).Scan(&agents); err != nil {
		t.Fatal(err)
	}
	if agents != wantAgents {
		t.Fatalf("after re-open want %d agents, got %d", wantAgents, agents)
	}
}

// TestSeedRefreshesEnglishLabelsOnlyForBuiltins simulates an old localized seed,
// re-opens the DB, and checks the builtin row + prompt vars become English while
// a user-created agent keeps its own labels.
func TestSeedRefreshesEnglishLabelsOnlyForBuiltins(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer d.Close()

	if _, err := d.Exec(`UPDATE agents SET name='\u89C4\u5212', description='\u65E7\u4E2D\u6587\u63CF\u8FF0' WHERE key='planner'`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE agent_prompt_vars SET description='\u4EFB\u52A1\u603B\u76EE\u6807' WHERE var_name='Goal' AND agent_id=(SELECT id FROM agents WHERE key='planner')`); err != nil {
		t.Fatal(err)
	}
	_ = d.DeleteAgent("test_seed_user_agent")
	user, err := d.CreateAgent("test_seed_user_agent", "\uC0AC\uC6A9\uC790 \uC5D0\uC774\uC804\uD2B8", "\uC0AC\uC6A9\uC790 \uC124\uBA85")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteAgent(user.Key) }()

	d2, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()

	var wantPlanner builtinAgent
	for _, a := range builtinAgents {
		if a.key == "planner" {
			wantPlanner = a
		}
	}
	var name, desc string
	if err := d2.QueryRow(`SELECT name, COALESCE(description,'') FROM agents WHERE key='planner'`).Scan(&name, &desc); err != nil {
		t.Fatal(err)
	}
	if name != wantPlanner.name || desc != wantPlanner.desc {
		t.Fatalf("planner labels after reseed = %q / %q, want %q / %q", name, desc, wantPlanner.name, wantPlanner.desc)
	}
	var varDesc string
	if err := d2.QueryRow(`SELECT v.description FROM agent_prompt_vars v JOIN agents a ON a.id=v.agent_id WHERE a.key='planner' AND v.var_name='Goal'`).Scan(&varDesc); err != nil {
		t.Fatal(err)
	}
	if varDesc != wantPlanner.vars[0].desc {
		t.Fatalf("planner Goal label after reseed = %q, want %q", varDesc, wantPlanner.vars[0].desc)
	}

	var userName, userDesc string
	if err := d2.QueryRow(`SELECT name, COALESCE(description,'') FROM agents WHERE key=$1`, user.Key).Scan(&userName, &userDesc); err != nil {
		t.Fatal(err)
	}
	if userName != "\uC0AC\uC6A9\uC790 \uC5D0\uC774\uC804\uD2B8" || userDesc != "\uC0AC\uC6A9\uC790 \uC124\uBA85" {
		t.Fatalf("user agent labels changed: %q / %q", userName, userDesc)
	}
}
