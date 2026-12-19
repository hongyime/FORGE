package agent

import (
	"context"
	"errors"
	"iter"
	"sync"
	"testing"
	"time"

	"forge/internal/norma/llm"
)

type admissionTestProvider struct {
	started chan int
	release chan struct{}
}

func (p admissionTestProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		select {
		case p.started <- 1:
		case <-ctx.Done():
			yield(llm.StreamEvent{}, ctx.Err())
			return
		}
		select {
		case <-p.release:
		case <-ctx.Done():
			yield(llm.StreamEvent{}, ctx.Err())
		}
	}
}

func (p admissionTestProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	for _, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
	}
	return llm.Message{}, "", llm.Usage{}, nil
}

func TestRoleOverrideNormalizesAndInherits(t *testing.T) {
	base := Config{Format: llm.FormatOpenAI, BaseURL: "https://base.example/v1", APIKey: "base-key"}
	got := base.WithRoleOverride(RoleOverride{BaseURL: "https://worker.example/v1/chat/completions"})
	if got.BaseURL != "https://worker.example/v1" || got.APIKey != "base-key" {
		t.Fatalf("override=%+v, want normalized endpoint with inherited key", got)
	}
}

func TestProviderAdmissionsShareFIFOAcrossRoleProviders(t *testing.T) {
	registry := NewProviderAdmissions()
	started := make(chan int, 3)
	release := make(chan struct{}, 3)
	first := registry.Wrap("profile-instance", 1, admissionTestProvider{started: started, release: release})
	second := registry.Wrap("profile-instance", 1, admissionTestProvider{started: started, release: release})

	var wg sync.WaitGroup
	run := func(p llm.Provider) {
		defer wg.Done()
		_, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
		if err != nil {
			t.Errorf("complete: %v", err)
		}
	}
	wg.Add(1)
	go run(first)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first role did not start")
	}
	wg.Add(1)
	go run(second)
	select {
	case <-started:
		t.Fatal("second role bypassed the shared admission gate")
	case <-time.After(50 * time.Millisecond):
	}
	release <- struct{}{}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("queued role did not receive the released slot")
	}
	release <- struct{}{}
	wg.Wait()
}

func TestProviderAdmissionsRemoveCanceledWaiter(t *testing.T) {
	registry := NewProviderAdmissions()
	started := make(chan int, 3)
	release := make(chan struct{}, 3)
	p := registry.Wrap("profile-instance", 1, admissionTestProvider{started: started, release: release})
	firstDone := make(chan error, 1)
	go func() { _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{}); firstDone <- err }()
	<-started
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, _, err := p.Complete(ctx, llm.CompletionRequest{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled waiter error=%v", err)
	}
	release <- struct{}{}
	if err := <-firstDone; err != nil {
		t.Fatalf("first completion: %v", err)
	}
	thirdDone := make(chan error, 1)
	go func() { _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{}); thirdDone <- err }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("canceled waiter leaked the provider slot")
	}
	release <- struct{}{}
	if err := <-thirdDone; err != nil {
		t.Fatalf("third completion: %v", err)
	}
}
