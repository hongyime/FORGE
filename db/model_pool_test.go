package db

import (
	"context"
	"fmt"
	"testing"
	"time"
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
