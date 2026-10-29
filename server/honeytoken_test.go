package server

import (
	"errors"
	"strings"
	"testing"
)

func TestHoneytokenClassifierFlagsRedTeamProfile(t *testing.T) {
	in := HoneytokenInput{
		Path: "/home/ubuntu/.aws/credentials",
		Head: "[AWS-RED_TEAM-backup]\naws_secret_access_key=SECRETVALUE",
	}
	v := ClassifyHoneytoken(in)
	if !v.Suspect || v.AllowRead {
		t.Fatalf("red-team profile verdict = %+v, want suspect and refused", v)
	}
	var guardErr *HoneytokenError
	if err := GuardHoneytokenRead(in); !errors.As(err, &guardErr) {
		t.Fatalf("guard err = %v, want *HoneytokenError", err)
	}
	if ev := v.Evidence(); strings.Contains(ev, "SECRETVALUE") {
		t.Fatalf("evidence leaked file content: %q", ev)
	}
}

func TestHoneytokenClassifierFlagsCanaryPath(t *testing.T) {
	for _, path := range []string{
		"/etc/canary.txt",
		"/opt/honeytoken/cache.conf",
		"/var/lib/decoy/keys.json",
		"/home/ops/.aws/aws-red-team-profile",
	} {
		if v := ClassifyHoneytoken(HoneytokenInput{Path: path}); !v.Suspect || v.AllowRead {
			t.Errorf("%s verdict = %+v, want suspect and refused", path, v)
		}
	}
}

func TestHoneytokenClassifierAllowsOrdinaryConfig(t *testing.T) {
	in := HoneytokenInput{Path: "/etc/nginx/nginx.conf"}
	v := ClassifyHoneytoken(in)
	if v.Suspect || !v.AllowRead {
		t.Fatalf("ordinary config verdict = %+v, want clean and allowed", v)
	}
	if err := GuardHoneytokenRead(in); err != nil {
		t.Fatalf("ordinary config refused: %v", err)
	}
}

func TestHoneytokenClassifierLiveContextOverridesName(t *testing.T) {
	in := HoneytokenInput{
		Path:                "/opt/honeytoken/cache.conf",
		ReferencedByProcess: true,
	}
	v := ClassifyHoneytoken(in)
	if !v.Suspect || !v.AllowRead {
		t.Fatalf("live-context verdict = %+v, want suspect but allowed", v)
	}
	if err := GuardHoneytokenRead(in); err != nil {
		t.Fatalf("live context should allow the read: %v", err)
	}
}
