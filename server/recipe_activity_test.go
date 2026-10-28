package server

import (
	"strings"
	"testing"
)

func TestRedactRecipeOutput(t *testing.T) {
	in := "HTTP/1.1 200 OK\nAuthorization: Bearer super-secret\nSet-Cookie: sid=session-value; HttpOnly\nContent-Type: text/html\n"
	out := redactRecipeOutput(in)
	if strings.Contains(out, "super-secret") || strings.Contains(out, "session-value") {
		t.Fatalf("secret leaked: %q", out)
	}
	if !strings.Contains(out, "Content-Type: text/html") {
		t.Fatalf("benign header was rewritten: %q", out)
	}
	if got := strings.Count(out, "[redacted]"); got != 2 {
		t.Fatalf("redacted headers=%d, want 2: %q", got, out)
	}
	if plain := "hello\nworld"; redactRecipeOutput(plain) != plain {
		t.Fatal("clean output was modified")
	}
}
