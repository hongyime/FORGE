package agent

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestIntentCacheSameCredentialLoadsOnce(t *testing.T) {
	cache := NewTaskCache()
	var calls int

	load := func() (any, error) {
		calls++
		return "arn:aws:iam::123456789012:user/alice", nil
	}
	key := CredentialKey{Credential: "cred-1", Provider: "aws"}

	first, err := cache.Get(key, load)
	if err != nil {
		t.Fatalf("first get: %v", err)
	}
	second, err := cache.Get(key, load)
	if err != nil {
		t.Fatalf("second get: %v", err)
	}
	if calls != 1 {
		t.Fatalf("loader calls = %d, want 1 (one identity call per credential)", calls)
	}
	if first != second || first != "arn:aws:iam::123456789012:user/alice" {
		t.Fatalf("values = %v,%v", first, second)
	}
}

func TestIntentCacheNewCredentialOrProviderLoadsAgain(t *testing.T) {
	cache := NewTaskCache()
	var calls int
	load := func() (any, error) {
		calls++
		return calls, nil
	}

	base := CredentialKey{Credential: "cred-1", Provider: "aws"}
	if _, err := cache.Get(base, load); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Get(CredentialKey{Credential: "cred-2", Provider: "aws"}, load); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Get(CredentialKey{Credential: "cred-1", Provider: "gcp"}, load); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatalf("loader calls = %d, want 3 for three distinct keys", calls)
	}
}

func TestIntentCacheInvalidateForcesReload(t *testing.T) {
	cache := NewTaskCache()
	var calls int
	load := func() (any, error) {
		calls++
		return calls, nil
	}
	key := CredentialKey{Credential: "cred-1", Provider: "aws"}

	_, _ = cache.Get(key, load)
	cache.Invalidate(key)
	got, err := cache.Get(key, load)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 || got != 2 {
		t.Fatalf("after invalidate: calls=%d value=%v, want 2,2", calls, got)
	}
}

func TestIntentCacheCachesErrors(t *testing.T) {
	cache := NewTaskCache()
	wantErr := errors.New("sts unavailable")
	var calls int
	load := func() (any, error) {
		calls++
		return nil, wantErr
	}
	key := CredentialKey{Credential: "cred-1", Provider: "aws"}

	for i := 0; i < 2; i++ {
		if _, err := cache.Get(key, load); !errors.Is(err, wantErr) {
			t.Fatalf("get %d: err = %v, want %v", i, err, wantErr)
		}
	}
	if calls != 1 {
		t.Fatalf("loader calls = %d, want 1 (a failed identity call is not retried every round)", calls)
	}
}

func TestIntentCacheIsolatedPerTask(t *testing.T) {
	first := NewTaskCache()
	second := NewTaskCache()
	var calls int
	load := func() (any, error) {
		calls++
		return calls, nil
	}
	key := CredentialKey{Credential: "cred-1", Provider: "aws"}

	if _, err := first.Get(key, load); err != nil {
		t.Fatal(err)
	}
	if _, err := second.Get(key, load); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("loader calls = %d, want 2 (caches are per task)", calls)
	}
}

func TestIntentCacheConcurrentLoadCollapsesToOneCall(t *testing.T) {
	cache := NewTaskCache()
	var calls int32
	load := func() (any, error) {
		atomic.AddInt32(&calls, 1)
		time.Sleep(20 * time.Millisecond)
		return "identity", nil
	}
	key := CredentialKey{Credential: "cred-1", Provider: "aws"}

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := cache.Get(key, load)
			if err != nil {
				errs <- err
				return
			}
			if v != "identity" {
				errs <- errors.New("unexpected value")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("loader calls = %d, want 1 under concurrency", got)
	}
}
