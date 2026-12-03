package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/db"
)

func TestPackNotifySkippedWhenNoChannel(t *testing.T) {
	if got := operatorPackNotice("/data/tasks/7/pack", nil); got != nil {
		t.Fatalf("notice = %q, want nil with no channel", *got)
	}
	disabled := false
	chs := []*db.NotificationChannel{{Name: "email", Enabled: &disabled}}
	if got := operatorPackNotice("/data/tasks/7/pack", chs); got != nil {
		t.Fatalf("notice = %q, want nil with only a disabled channel", *got)
	}
}

func TestPackNotifyIncludesPath(t *testing.T) {
	dir := "/data/tasks/7/pack"
	enabled := true
	chs := []*db.NotificationChannel{{Name: "email", Enabled: &enabled}}
	got := operatorPackNotice(dir, chs)
	if got == nil {
		t.Fatalf("notice = nil, want a message with one enabled channel")
	}
	if !strings.Contains(*got, dir) {
		t.Fatalf("notice = %q, want it to contain %q", *got, dir)
	}
}

func TestWriteOperatorPack(t *testing.T) {
	root := t.TempDir()
	realFile := filepath.Join(root, "shadow.copy")
	if err := os.WriteFile(realFile, []byte("root:$6$loot"), 0o644); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(root, "never-written.txt")

	dir := filepath.Join(root, "tasks", "42", "pack")
	commands := []string{
		"scp root@10.0.0.1:/etc/shadow shadow.copy",
		"hydra -l root -p s3cret ssh://10.0.0.1",
	}
	creds := [][4]string{{"ssh", "root", "s3cret", "10.0.0.1:22"}}
	files := []string{realFile, missing}

	got, err := writeOperatorPack(dir, "credential", commands, creds, files)
	if err != nil {
		t.Fatalf("writeOperatorPack: %v", err)
	}
	if got != dir {
		t.Fatalf("returned dir = %q, want %q", got, dir)
	}

	for _, name := range []string{"README.txt", "retrace.md", "credentials.txt"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("pack is missing %s: %v", name, err)
		}
	}

	info, err := os.Stat(filepath.Join(dir, "credentials.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("credentials.txt mode = %04o, want 0600", perm)
	}

	retrace, err := os.ReadFile(filepath.Join(dir, "retrace.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(retrace), "{cred-1}") {
		t.Fatalf("retrace.md must mask the secret as {cred-1}:\n%s", retrace)
	}
	if strings.Contains(string(retrace), "s3cret") {
		t.Fatalf("retrace.md must not contain the raw secret s3cret:\n%s", retrace)
	}

	readme, err := os.ReadFile(filepath.Join(dir, "README.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(readme), "foothold=present kind=credential") {
		t.Fatalf("README.txt first line wrong:\n%s", readme)
	}
	if !strings.Contains(string(readme), "missing: "+missing) {
		t.Fatalf("README.txt must list the missing file path:\n%s", readme)
	}

	// The real artifact was copied into pack/files/ and the raw secret lives
	// only in credentials.txt.
	if _, err := os.Stat(filepath.Join(dir, "files", "shadow.copy")); err != nil {
		t.Fatalf("real artifact not copied into pack/files/: %v", err)
	}
	credsRaw, err := os.ReadFile(filepath.Join(dir, "credentials.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(credsRaw), "ssh\troot\ts3cret\t10.0.0.1:22") {
		t.Fatalf("credentials.txt must hold the tab-separated row:\n%s", credsRaw)
	}
}
