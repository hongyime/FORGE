package server

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func quoteArgv(argv []string) string {
	quoted := make([]string, len(argv))
	for i, a := range argv {
		quoted[i] = strconv.Quote(a)
	}
	return strings.Join(quoted, " ")
}

func TestRockyouPath(t *testing.T) {
	orig := rockyouSystemPath
	t.Cleanup(func() { rockyouSystemPath = orig })

	// Plaintext list present: returned as-is.
	dir := t.TempDir()
	plain := filepath.Join(dir, "rockyou.txt")
	if err := os.WriteFile(plain, []byte("password\n123456\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rockyouSystemPath = plain
	got, err := rockyouPath(t.TempDir())
	if err != nil || got != plain {
		t.Fatalf("plaintext rockyouPath = %q, %v; want %q", got, err, plain)
	}

	// Only the gzip present: unpacked into tempDir.
	gzBase := t.TempDir()
	rockyouSystemPath = filepath.Join(gzBase, "rockyou.txt") // absent plaintext
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte("hunter2\nletmein\n")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rockyouSystemPath+".gz", buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	got, err = rockyouPath(tmp)
	if err != nil {
		t.Fatalf("gzip rockyouPath error: %v", err)
	}
	if want := filepath.Join(tmp, "rockyou.txt"); got != want {
		t.Fatalf("gzip rockyouPath = %q, want %q", got, want)
	}
	if b, _ := os.ReadFile(got); !strings.Contains(string(b), "hunter2") {
		t.Fatalf("unpacked rockyou missing content: %q", b)
	}
}

func TestMissingWordlistDoesNotExec(t *testing.T) {
	orig := rockyouSystemPath
	t.Cleanup(func() { rockyouSystemPath = orig })
	rockyouSystemPath = filepath.Join(t.TempDir(), "absent-rockyou.txt")
	if _, err := rockyouPath(t.TempDir()); err == nil || !strings.Contains(err.Error(), "wordlist-missing") {
		t.Fatalf("missing wordlist error = %v, want to contain wordlist-missing", err)
	}
}

func TestBuildHydraArgsUsesWordlist(t *testing.T) {
	const wl = "/usr/share/wordlists/rockyou.txt"
	args, err := buildHydraArgs(sshBruteSpec{Host: "10.0.0.5", UserList: "/tmp/users.txt", PassList: wl})
	if err != nil {
		t.Fatalf("buildHydraArgs: %v", err)
	}
	foundPass, foundF := false, false
	for i, a := range args {
		if a == "-P" && i+1 < len(args) && args[i+1] == wl {
			foundPass = true
		}
		if a == "-f" {
			foundF = true
		}
	}
	if !foundPass {
		t.Fatalf("hydra args do not pass the wordlist as -P: %v", args)
	}
	if !foundF {
		t.Fatalf("hydra args missing -f: %v", args)
	}
}

func TestBuildHydraArgsLockoutSafeDefaults(t *testing.T) {
	got, err := buildHydraArgs(sshBruteSpec{Host: "10.0.0.5", UserList: "/tmp/users", PassList: "/tmp/pass"})
	if err != nil {
		t.Fatalf("buildHydraArgs: %v", err)
	}
	want := []string{
		"-L", "/tmp/users",
		"-P", "/tmp/pass",
		"-s", "22",
		"-t", "2",
		"-W", "2",
		"-f",
		"ssh://10.0.0.5",
	}
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("argv = %q, want %q", got, want)
	}
	t.Logf("hydra argv: hydra %s", quoteArgv(got))
	for _, a := range got {
		if strings.ContainsAny(a, ";|&$`") {
			t.Fatalf("argv element %q contains shell metacharacters", a)
		}
	}
}

func TestBuildHydraArgsExplicitPortAndThreadCap(t *testing.T) {
	got, err := buildHydraArgs(sshBruteSpec{
		Host: "ssh.example.test", Port: 2222, Threads: 99,
		UserList: "users.txt", PassList: "pass.txt",
	})
	if err != nil {
		t.Fatalf("buildHydraArgs: %v", err)
	}
	joined := strings.Join(got, " ")
	if !strings.Contains(joined, "-s 2222") {
		t.Fatalf("argv = %v, want the explicit port", got)
	}
	if !strings.Contains(joined, "-t 4") {
		t.Fatalf("argv = %v, want threads capped at %d", got, sshBruteMaxThreads)
	}
	if got[len(got)-1] != "ssh://ssh.example.test" {
		t.Fatalf("last argv = %q, want the ssh target", got[len(got)-1])
	}
}

func TestBuildHydraArgsRejectsUnsafeInput(t *testing.T) {
	cases := []struct {
		name string
		spec sshBruteSpec
	}{
		{"shell metacharacter in host", sshBruteSpec{Host: "10.0.0.5; id", UserList: "u", PassList: "p"}},
		{"option-like host", sshBruteSpec{Host: "-oProxyCommand", UserList: "u", PassList: "p"}},
		{"missing lists", sshBruteSpec{Host: "10.0.0.5"}},
		{"port out of range", sshBruteSpec{Host: "10.0.0.5", Port: 70000, UserList: "u", PassList: "p"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := buildHydraArgs(tc.spec); err == nil {
				t.Fatal("want an error")
			}
		})
	}
}

func TestBuildJohnAndRainbowArgs(t *testing.T) {
	jargs, err := buildJohnArgs("hashes.txt", "rockyou.txt", "best64")
	if err != nil {
		t.Fatalf("buildJohnArgs: %v", err)
	}
	if strings.Join(jargs, " ") != "--wordlist=rockyou.txt --rules=best64 hashes.txt" {
		t.Fatalf("john argv = %v", jargs)
	}
	if _, err := buildJohnArgs("", "rockyou.txt", ""); err == nil {
		t.Fatal("john without a hash file must error")
	}

	rargs, err := buildRainbowArgs("hashes.txt", []string{"a.rt", "b.rt"})
	if err != nil {
		t.Fatalf("buildRainbowArgs: %v", err)
	}
	if strings.Join(rargs, " ") != "a.rt b.rt -l hashes.txt" {
		t.Fatalf("rcrack argv = %v", rargs)
	}
	if _, err := buildRainbowArgs("hashes.txt", nil); err == nil {
		t.Fatal("rainbow without operator tables must error")
	}
}

func TestParseHydraCredentialsMasksPasswords(t *testing.T) {
	out := "[22][ssh] host: 10.0.0.5   login: root   password: toor\n"
	creds := parseHydraCredentials(out)
	if len(creds) != 1 {
		t.Fatalf("creds = %+v, want one", creds)
	}
	if creds[0].User != "root" || creds[0].Source != "hydra" {
		t.Fatalf("cred = %+v", creds[0])
	}
	if creds[0].Password == "toor" || creds[0].Password != "****" {
		t.Fatalf("password = %q, want fully masked", creds[0].Password)
	}

	john := parseJohnCracked("root:secret\nLoaded 1 password hash\n")
	if len(john) != 1 || john[0].Password == "secret" || john[0].Password != "******" {
		t.Fatalf("john creds = %+v, want one masked password", john)
	}
}
