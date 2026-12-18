package main

import (
	"strings"
	"testing"
)

const hardenedInspect = `[{"Name":"/forge-forge-1","HostConfig":{
  "Privileged":false,"CapAdd":[],"CapDrop":["ALL"],"PidsLimit":512,
  "Memory":6442450944,"ReadonlyRootfs":true,"Tmpfs":{},
  "SecurityOpt":["no-new-privileges:true"]}}]`

func TestPostureHardenedContainerPasses(t *testing.T) {
	violations, err := postureViolations([]byte(hardenedInspect))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("hardened container reported violations: %v", violations)
	}
}

func TestPostureViolationFixtures(t *testing.T) {
	raw := `[{"Name":"/forge-forge-1","HostConfig":{
	  "Privileged":true,"CapAdd":["NET_RAW"],"CapDrop":["NET_ADMIN"],"PidsLimit":null,
	  "Memory":0,"ReadonlyRootfs":false,"Tmpfs":{},"SecurityOpt":["seccomp=unconfined"]}}]`
	violations, err := postureViolations([]byte(raw))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	joined := strings.Join(violations, "\n")
	for _, want := range []string{
		"privileged mode is on",
		"capabilities are not dropped",
		"capabilities are added back: NET_RAW",
		"no pids limit",
		"no memory limit",
		"rootfs is writable",
		"no-new-privileges is not set",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing violation %q in:\n%s", want, joined)
		}
	}
	if len(violations) != 7 {
		t.Errorf("violations = %d, want 7:\n%s", len(violations), joined)
	}
}

func TestPostureTmpfsSatisfiesRootfsRule(t *testing.T) {
	raw := `{"Name":"/tool","HostConfig":{"CapDrop":["all"],"PidsLimit":64,"Memory":1024,
	  "ReadonlyRootfs":false,"Tmpfs":{"/tmp":"rw"},"SecurityOpt":["no-new-privileges"]}}`
	violations, err := postureViolations([]byte(raw))
	if err != nil {
		t.Fatalf("single-object parse: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("tmpfs container reported violations: %v", violations)
	}
}

func TestPostureRejectsUnusableJSON(t *testing.T) {
	for _, raw := range []string{`not-json`, `[]`, `{}`} {
		if _, err := postureViolations([]byte(raw)); err == nil {
			t.Errorf("%q must be rejected", raw)
		}
	}
}
