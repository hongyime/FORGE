package server

import (
	"strings"
	"testing"
)

func TestCredentialServiceForPorts(t *testing.T) {
	tests := []struct {
		name    string
		ports   []int
		want    string
		wantOK  bool
	}{
		{"none", []int{80, 443, 53}, "", false},
		{"ssh only", []int{22}, "ssh", true},
		{"postgres", []int{5432}, "postgres", true},
		{"mysql", []int{3306}, "mysql", true},
		{"redis", []int{6379}, "redis", true},
		{"mongodb", []int{27017}, "mongodb", true},
		{"ssh outranks db", []int{5432, 22, 6379}, "ssh", true},
		{"db outranks ftp", []int{21, 3306}, "mysql", true},
		{"rdp outranks postgres", []int{5432, 3389}, "rdp", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, ok := credentialServiceForPorts(tt.ports)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
			}
			if ok && svc.Name != tt.want {
				t.Fatalf("service = %q, want %q", svc.Name, tt.want)
			}
		})
	}
}

func TestBuildHydraServiceArgs(t *testing.T) {
	pg := credentialService{Name: "postgres", Port: 5432, Scheme: "postgres", NeedsLogin: true}
	args, err := buildHydraServiceArgs(pg, "10.0.0.5", 0, "/u.txt", "/p.txt", 99)
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-L /u.txt") || !strings.Contains(joined, "-P /p.txt") {
		t.Fatalf("missing user/pass lists: %v", args)
	}
	if !strings.Contains(joined, "-s 5432") {
		t.Fatalf("missing default port: %v", args)
	}
	if args[len(args)-1] != "postgres://10.0.0.5" {
		t.Fatalf("last arg = %q, want postgres://10.0.0.5", args[len(args)-1])
	}
	// threads must be capped at the lockout-safe ceiling.
	for i, a := range args {
		if a == "-t" && args[i+1] != "4" {
			t.Fatalf("threads = %q, want capped at 4", args[i+1])
		}
	}
}

func TestBuildHydraServiceArgsRedisOmitsLogin(t *testing.T) {
	redis := credentialService{Name: "redis", Port: 6379, Scheme: "redis", NeedsLogin: false}
	// A password-only service does not require a userlist and must not pass -L.
	args, err := buildHydraServiceArgs(redis, "10.0.0.9", 6379, "", "/p.txt", 2)
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	for _, a := range args {
		if a == "-L" {
			t.Fatalf("redis argv must not include -L: %v", args)
		}
	}
	if args[len(args)-1] != "redis://10.0.0.9" {
		t.Fatalf("last arg = %q, want redis://10.0.0.9", args[len(args)-1])
	}
}

func TestBuildHydraServiceArgsValidation(t *testing.T) {
	ssh := credentialService{Name: "ssh", Port: 22, Scheme: "ssh", NeedsLogin: true}
	if _, err := buildHydraServiceArgs(ssh, "bad host!", 22, "/u", "/p", 2); err == nil {
		t.Fatal("want error for invalid host")
	}
	if _, err := buildHydraServiceArgs(ssh, "h", 22, "", "/p", 2); err == nil {
		t.Fatal("want error when a login service has no userlist")
	}
	if _, err := buildHydraServiceArgs(ssh, "h", 22, "/u", "", 2); err == nil {
		t.Fatal("want error with no passlist")
	}
}

func TestParseHydraCredentialsMultiService(t *testing.T) {
	// redis success lines carry no login field; postgres carries one.
	out := "[6379][redis] host: 10.0.0.9   password: foobared\n" +
		"[5432][postgres] host: 10.0.0.5   login: postgres   password: postgres\n"
	creds := parseHydraCredentials(out)
	if len(creds) != 2 {
		t.Fatalf("creds = %+v, want 2", creds)
	}
	if creds[1].User != "postgres" {
		t.Fatalf("postgres user = %q, want postgres", creds[1].User)
	}
	// password must be masked, never returned verbatim.
	if strings.Contains(creds[1].Password, "postgres") && len(creds[1].Password) > 0 && creds[1].Password == "postgres" {
		t.Fatalf("password not masked: %q", creds[1].Password)
	}
}
