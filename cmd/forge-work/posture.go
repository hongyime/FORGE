package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"strings"
)

// inspectedContainer is the subset of `docker inspect` that decides whether a
// tool container is safe to run in.
type inspectedContainer struct {
	Name       string `json:"Name"`
	HostConfig struct {
		Privileged     bool              `json:"Privileged"`
		CapAdd         []string          `json:"CapAdd"`
		CapDrop        []string          `json:"CapDrop"`
		PidsLimit      *int64            `json:"PidsLimit"`
		Memory         int64             `json:"Memory"`
		ReadonlyRootfs bool              `json:"ReadonlyRootfs"`
		Tmpfs          map[string]string `json:"Tmpfs"`
		SecurityOpt    []string          `json:"SecurityOpt"`
	} `json:"HostConfig"`
}

// postureViolations reports every way a container's inspect JSON falls short of
// the tool-container posture: non-privileged, all capabilities dropped, pids
// and memory bounded, read-only rootfs (or explicit tmpfs), no privilege gain
// through setuid binaries.
func postureViolations(raw []byte) ([]string, error) {
	var containers []inspectedContainer
	if err := json.Unmarshal(raw, &containers); err != nil {
		var single inspectedContainer
		if err2 := json.Unmarshal(raw, &single); err2 != nil {
			return nil, fmt.Errorf("inspect JSON is neither a container nor a container list")
		}
		containers = []inspectedContainer{single}
	}
	if len(containers) == 0 {
		return nil, fmt.Errorf("inspect JSON lists no containers")
	}
	var out []string
	for _, c := range containers {
		hc := c.HostConfig
		name := strings.TrimPrefix(c.Name, "/")
		if name == "" {
			return nil, fmt.Errorf("inspect JSON has a container without a name")
		}
		add := func(format string, args ...any) {
			out = append(out, name+": "+fmt.Sprintf(format, args...))
		}
		if hc.Privileged {
			add("privileged mode is on")
		}
		if !hasFold(hc.CapDrop, "ALL") {
			add("capabilities are not dropped (cap_drop must include ALL)")
		}
		if len(hc.CapAdd) > 0 {
			add("capabilities are added back: %s", strings.Join(hc.CapAdd, ","))
		}
		if hc.PidsLimit == nil || *hc.PidsLimit <= 0 {
			add("no pids limit")
		}
		if hc.Memory <= 0 {
			add("no memory limit")
		}
		if !hc.ReadonlyRootfs && len(hc.Tmpfs) == 0 {
			add("rootfs is writable and no tmpfs is declared")
		}
		if !hasSecurityNoNewPrivs(hc.SecurityOpt) {
			add("no-new-privileges is not set")
		}
	}
	return out, nil
}

func hasFold(values []string, want string) bool {
	for _, v := range values {
		if strings.EqualFold(strings.TrimSpace(v), want) {
			return true
		}
	}
	return false
}

func hasSecurityNoNewPrivs(opts []string) bool {
	for _, o := range opts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(o)), "no-new-privileges") {
			return true
		}
	}
	return false
}

// runPosture inspects the named containers (default forge-forge-1) and fails
// closed on any violation. It only reads: docker inspect changes nothing.
func runPosture(args []string, out, errw io.Writer) int {
	names := args
	if len(names) == 0 {
		names = []string{"forge-forge-1"}
	}
	failed := false
	for _, name := range names {
		raw, err := exec.Command("docker", "inspect", name).Output()
		if err != nil {
			fmt.Fprintf(errw, "posture: docker inspect %s failed: %v\n", name, err)
			failed = true
			continue
		}
		violations, err := postureViolations(raw)
		if err != nil {
			fmt.Fprintf(errw, "posture: %s: %v\n", name, err)
			failed = true
			continue
		}
		if len(violations) == 0 {
			fmt.Fprintf(out, "posture: %s OK\n", name)
			continue
		}
		failed = true
		for _, v := range violations {
			fmt.Fprintf(out, "posture: VIOLATION %s\n", v)
		}
	}
	if failed {
		fmt.Fprintln(out, "posture: FAIL (harden the container before running tools in it)")
		return 1
	}
	fmt.Fprintln(out, "posture: PASS")
	return 0
}
