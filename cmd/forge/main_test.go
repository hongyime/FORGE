package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"unicode"

	"forge/agent"
)

func TestShutdownContextPreservesNamedCause(t *testing.T) {
	signalCtx, signalCancel := context.WithCancel(context.Background())
	ctx, shutdown := shutdownContext(signalCtx)
	defer shutdown(nil)
	signalCancel()
	<-ctx.Done()
	if code, _, _, ok := agent.AbortReason(ctx); !ok || code != "shutdown" {
		t.Fatalf("code=%q ok=%v, want shutdown", code, ok)
	}
}

// TestPrintBannerEnglish verifies the startup banner follows the English
// default and carries no Hangul or Han characters. This is the first thing a
// user sees when running FORGE.
func TestPrintBannerEnglish(t *testing.T) {
	out := captureStdout(t, func() { printBanner(":8787") })

	for _, want := range []string{"AI autonomous penetration testing system", "version", "listening on", ":8787"} {
		if !strings.Contains(out, want) {
			t.Errorf("banner is missing %q: %q", want, out)
		}
	}

	for _, r := range out {
		if unicode.Is(unicode.Hangul, r) || unicode.Is(unicode.Han, r) {
			t.Errorf("banner still contains CJK %q: %q", r, out)
		}
	}
}

// captureStdout redirects os.Stdout for the duration of fn and returns whatever
// fn wrote. printBanner uses fmt.Print*, which resolves os.Stdout at call time,
// so swapping it here captures the banner.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w

	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()

	fn()
	_ = w.Close()
	os.Stdout = orig
	return <-done
}
