package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestKiroCLIAdapterArgv(t *testing.T) {
	spec, ok := LookupAdapter("kiro-cli")
	if !ok {
		t.Fatal("kiro-cli adapter is not registered")
	}
	got := turnArgv(spec, nil, "", "hello")
	want := []string{"chat", "--no-interactive", "--trust-tools=", "hello"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("argv = %v, want %v", got, want)
	}
}

func TestLookupUserLocalBin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("exec-bit semantics are Unix-only; Windows uses extension")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	binDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// A non-executable file must NOT be returned (exec.LookPath would skip it).
	plain := filepath.Join(binDir, "toolplain")
	if err := os.WriteFile(plain, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := lookupUserLocalBin("toolplain"); got != "" {
		t.Fatalf("lookupUserLocalBin returned non-executable file %q, want \"\"", got)
	}

	// The same file with the exec bit set must be found.
	if err := os.Chmod(plain, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := lookupUserLocalBin("toolplain"); got != plain {
		t.Fatalf("lookupUserLocalBin = %q, want %q", got, plain)
	}

	// A name that does not exist anywhere returns empty.
	if got := lookupUserLocalBin("definitely-absent-xyz"); got != "" {
		t.Fatalf("lookupUserLocalBin(absent) = %q, want \"\"", got)
	}
}

func TestExecutableFile(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "f")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	wantPlain := runtime.GOOS == "windows" // Windows ignores the exec bit
	if got := executableFile(f); got != wantPlain {
		t.Fatalf("executableFile(non-exec) = %v, want %v", got, wantPlain)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(f, 0o755); err != nil {
			t.Fatal(err)
		}
		if !executableFile(f) {
			t.Fatal("executableFile(exec) = false, want true")
		}
	}
	if executableFile(dir) {
		t.Fatal("executableFile(dir) = true, want false")
	}
}
