package db

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"forge/agent/cli"
)

func modelPoolKey(t *testing.T, d *DB) string {
	t.Helper()
	key := fmt.Sprintf("pool-test-%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM provider_model_pool WHERE instance_key=$1`, key) })
	return key
}

func openPoolTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func TestModelPoolLeaseLifecycle(t *testing.T) {
	d := openPoolTestDB(t)
	ctx := context.Background()
	key := modelPoolKey(t, d)
	models := []string{"provider/a-free", "provider/b-free"}
	for i := 0; i < 2; i++ {
		if err := d.SeedModelPool(ctx, key, models); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}

	first, ok, err := d.AcquireModel(ctx, key, "w1", time.Minute)
	if err != nil || !ok || first.Model != "provider/a-free" || first.Token != 1 {
		t.Fatalf("first acquire = %+v ok=%v err=%v", first, ok, err)
	}
	second, ok, err := d.AcquireModel(ctx, key, "w2", time.Minute)
	if err != nil || !ok || second.Model != "provider/b-free" {
		t.Fatalf("second acquire = %+v ok=%v err=%v", second, ok, err)
	}
	if _, ok, _ := d.AcquireModel(ctx, key, "w3", time.Minute); ok {
		t.Fatal("both models are leased; no third acquire may succeed")
	}

	if err := d.ReleaseModel(ctx, first, "", 0); err != nil {
		t.Fatalf("release: %v", err)
	}
	again, ok, _ := d.AcquireModel(ctx, key, "w4", time.Minute)
	if !ok || again.Model != "provider/a-free" || again.Token != 2 {
		t.Fatalf("acquire after release = %+v ok=%v", again, ok)
	}
	_ = d.ReleaseModel(ctx, again, "", 0)
	_ = d.ReleaseModel(ctx, second, "", 0)
}

func TestModelPoolCooldownAndFencedStaleLease(t *testing.T) {
	d := openPoolTestDB(t)
	ctx := context.Background()
	key := modelPoolKey(t, d)
	if err := d.SeedModelPool(ctx, key, []string{"provider/a-free"}); err != nil {
		t.Fatal(err)
	}
	first, ok, _ := d.AcquireModel(ctx, key, "w1", 60*time.Millisecond)
	if !ok {
		t.Fatal("first acquire failed")
	}
	if err := d.ReleaseModel(ctx, first, "quota", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := d.AcquireModel(ctx, key, "w2", time.Minute); ok {
		t.Fatal("a cooling model must not be acquired")
	}
	if _, err := d.Exec(`UPDATE provider_model_pool SET cooldown_until = now() - interval '1 second' WHERE instance_key=$1`, key); err != nil {
		t.Fatal(err)
	}

	stale, ok, _ := d.AcquireModel(ctx, key, "w3", 60*time.Millisecond)
	if !ok || stale.Failures != 1 {
		t.Fatalf("acquire after cooldown = %+v ok=%v", stale, ok)
	}
	time.Sleep(80 * time.Millisecond)
	fresh, ok, _ := d.AcquireModel(ctx, key, "w4", time.Minute)
	if !ok || fresh.Model != stale.Model || fresh.Token != stale.Token+1 {
		t.Fatalf("stale lease was not recovered: stale=%+v fresh=%+v ok=%v", stale, fresh, ok)
	}
	if err := d.ReleaseModel(ctx, stale, "quota", time.Hour); err != nil {
		t.Fatalf("stale release: %v", err)
	}
	entries, err := d.ModelPool(ctx, key)
	if err != nil || len(entries) != 1 {
		t.Fatalf("pool = %v err=%v", entries, err)
	}
	if !entries[0].Leased || entries[0].CooldownUntil.After(time.Now()) || entries[0].ConsecutiveFailures != 1 {
		t.Fatalf("stale release clobbered the fresh lease: %+v", entries[0])
	}
	_ = d.ReleaseModel(ctx, fresh, "", 0)
}

func TestModelPoolSurvivesRestart(t *testing.T) {
	dsn := testDSN(t)
	key := fmt.Sprintf("pool-restart-%d", time.Now().UnixNano())
	d1, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := d1.SeedModelPool(ctx, key, []string{"provider/a-free"}); err != nil {
		t.Fatal(err)
	}
	lease, ok, _ := d1.AcquireModel(ctx, key, "w1", time.Minute)
	if !ok {
		t.Fatal("acquire failed")
	}
	if err := d1.ReleaseModel(ctx, lease, "quota", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := d1.Close(); err != nil {
		t.Fatal(err)
	}
	d2, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	defer func() { _, _ = d2.Exec(`DELETE FROM provider_model_pool WHERE instance_key=$1`, key) }()
	entries, err := d2.ModelPool(ctx, key)
	if err != nil || len(entries) != 1 {
		t.Fatalf("pool after restart = %v err=%v", entries, err)
	}
	if entries[0].LastErrorClass != "quota" || entries[0].ConsecutiveFailures != 1 || entries[0].CooldownUntil.IsZero() {
		t.Fatalf("pool state lost across restart: %+v", entries[0])
	}
}

func TestModelPoolConcurrentAcquiresAreExclusive(t *testing.T) {
	dsn := testDSN(t)
	key := fmt.Sprintf("pool-conc-%d", time.Now().UnixNano())
	setup, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	models := []string{"provider/a-free", "provider/b-free", "provider/c-free"}
	if err := setup.SeedModelPool(ctx, key, models); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = setup.Exec(`DELETE FROM provider_model_pool WHERE instance_key=$1`, key) }()

	const workers = 6
	results := make(chan string, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			d, err := Open(dsn)
			if err != nil {
				results <- "open-error"
				return
			}
			defer d.Close()
			lease, ok, err := d.AcquireModel(ctx, key, fmt.Sprintf("w%d", i), time.Minute)
			switch {
			case errors.Is(err, cli.ErrModelPoolExhausted):
				results <- ""
			case err != nil:
				results <- "acquire-error"
			case ok:
				results <- lease.Model
			default:
				results <- "unexpected-empty"
			}
		}(i)
	}
	close(start)
	wg.Wait()
	seen := map[string]int{}
	for i := 0; i < workers; i++ {
		seen[<-results]++
	}
	if seen["open-error"] > 0 || seen["acquire-error"] > 0 {
		t.Fatalf("concurrent acquire errors: %v", seen)
	}
	for _, m := range models {
		if seen[m] != 1 {
			t.Fatalf("model %s leased %d times, want exactly 1 (all: %v)", m, seen[m], seen)
		}
	}
	if seen[""] != workers-len(models) {
		t.Fatalf("expected %d empty results, got %v", workers-len(models), seen)
	}
}

func TestModelPoolRecoversCrashedLeaseAfterRestart(t *testing.T) {
	dsn := testDSN(t)
	key := fmt.Sprintf("pool-crash-%d", time.Now().UnixNano())
	ctx := context.Background()
	d1, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := d1.SeedModelPool(ctx, key, []string{"provider/a-free"}); err != nil {
		t.Fatal(err)
	}
	crashed, ok, err := d1.AcquireModel(ctx, key, "crashed-worker", 80*time.Millisecond)
	if err != nil || !ok {
		t.Fatalf("acquire = %+v ok=%v err=%v", crashed, ok, err)
	}
	if err := d1.Close(); err != nil { // no release: simulates a killed worker
		t.Fatal(err)
	}
	d2, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	defer func() { _, _ = d2.Exec(`DELETE FROM provider_model_pool WHERE instance_key=$1`, key) }()
	time.Sleep(100 * time.Millisecond)
	fresh, ok, err := d2.AcquireModel(ctx, key, "new-worker", time.Minute)
	if err != nil || !ok || fresh.Model != crashed.Model || fresh.Token != crashed.Token+1 {
		t.Fatalf("stale lease not recovered after restart: crashed=%+v fresh=%+v ok=%v err=%v", crashed, fresh, ok, err)
	}
	if err := d2.ReleaseModel(ctx, crashed, "quota", time.Hour); err != nil {
		t.Fatal(err)
	}
	entries, err := d2.ModelPool(ctx, key)
	if err != nil || len(entries) != 1 || !entries[0].Leased || entries[0].CooldownUntil.After(time.Now()) {
		t.Fatalf("stale release after restart clobbered the lease: %+v err=%v", entries, err)
	}
	_ = d2.ReleaseModel(ctx, fresh, "", 0)
}
