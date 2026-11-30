package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeDockerRunner struct {
	responses map[string]fakeDockerResponse
	calls     []string
}

type fakeDockerResponse struct {
	output string
	err    error
}

func (r *fakeDockerRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	key := strings.Join(args, " ")
	r.calls = append(r.calls, key)
	response := r.responses[key]
	return []byte(response.output), response.err
}

func (r *fakeDockerRunner) called(command string) bool {
	for _, call := range r.calls {
		if call == command {
			return true
		}
	}
	return false
}

func managedDockerInspect(labels map[string]string) string {
	record := dockerInspectRecord{}
	record.Config.Labels = labels
	payload, _ := json.Marshal([]dockerInspectRecord{record})
	return string(payload)
}

func managedDockerNetworkInspect(labels map[string]string) string {
	payload, _ := json.Marshal([]dockerInspectRecord{{Labels: labels}})
	return string(payload)
}

func forgeResourceLabels(taskID string, lease time.Time) map[string]string {
	return map[string]string{
		forgeManagedLabel:    "true",
		forgeRoleLabel:       "worker",
		forgeTaskIDLabel:     taskID,
		forgeRunRefLabel:     "run-" + taskID,
		forgeLeaseUntilLabel: lease.UTC().Format(time.RFC3339),
	}
}

func TestReapDockerResourcesRemovesTerminalAndExpiredForgeResources(t *testing.T) {
	now := time.Date(2026, time.November, 28, 12, 0, 0, 0, time.UTC)
	terminal := forgeResourceLabels("7", now.Add(time.Hour))
	expired := forgeResourceLabels("8", now.Add(-time.Minute))
	runner := &fakeDockerRunner{responses: map[string]fakeDockerResponse{
		"ps -aq --filter label=forge.managed=true":        {output: "container-terminal\ncontainer-active\n"},
		"inspect container-terminal":                      {output: managedDockerInspect(terminal)},
		"inspect container-active":                        {output: managedDockerInspect(forgeResourceLabels("9", now.Add(time.Hour)))},
		"image ls -q --filter label=forge.managed=true":   {output: "image-expired\n"},
		"image inspect image-expired":                     {output: managedDockerInspect(expired)},
		"network ls -q --filter label=forge.managed=true": {output: "network-expired\n"},
		"network inspect network-expired":                 {output: managedDockerNetworkInspect(expired)},
		"rm -f container-terminal":                        {},
		"image rm image-expired":                          {},
		"network rm network-expired":                      {},
	}}
	reaper := newDockerReaper(runner, func(taskID int64) (string, bool) {
		if taskID == 7 {
			return "done", true
		}
		return "running", true
	}, func() time.Time { return now })

	result := reaper.Reap(context.Background())
	if len(result.Failures) != 0 {
		t.Fatalf("reap failures: %v", result.Failures)
	}
	for _, command := range []string{"rm -f container-terminal", "image rm image-expired", "network rm network-expired"} {
		if !runner.called(command) {
			t.Errorf("missing removal command %q; calls: %v", command, runner.calls)
		}
	}
	if runner.called("rm -f container-active") {
		t.Fatalf("active container was removed; calls: %v", runner.calls)
	}
}

func TestReapDockerResourcesNeverTouchesUnmanagedOrActiveResources(t *testing.T) {
	now := time.Date(2026, time.November, 28, 12, 0, 0, 0, time.UTC)
	foreign := map[string]string{"com.docker.compose.service": "postgres"}
	active := forgeResourceLabels("42", now.Add(time.Hour))
	runner := &fakeDockerRunner{responses: map[string]fakeDockerResponse{
		"ps -aq --filter label=forge.managed=true":        {output: "postgres\nunlabeled\nactive\n"},
		"inspect postgres":                                {output: managedDockerInspect(foreign)},
		"inspect unlabeled":                               {output: managedDockerInspect(nil)},
		"inspect active":                                  {output: managedDockerInspect(active)},
		"image ls -q --filter label=forge.managed=true":   {output: "user-image\n"},
		"image inspect user-image":                        {output: managedDockerInspect(foreign)},
		"network ls -q --filter label=forge.managed=true": {output: "user-network\n"},
		"network inspect user-network":                    {output: managedDockerNetworkInspect(foreign)},
	}}
	reaper := newDockerReaper(runner, func(int64) (string, bool) { return "running", true }, func() time.Time { return now })

	result := reaper.Reap(context.Background())
	if len(result.Removed) != 0 || len(result.Failures) != 0 {
		t.Fatalf("result = %+v, want no changes or failures", result)
	}
	for _, prefix := range []string{"rm -f ", "image rm ", "network rm "} {
		for _, call := range runner.calls {
			if strings.HasPrefix(call, prefix) {
				t.Fatalf("unmanaged or active resource removal %q", call)
			}
		}
	}
}

func TestReapDockerResourcesStopsOnUnavailableDaemon(t *testing.T) {
	runner := &fakeDockerRunner{responses: map[string]fakeDockerResponse{
		"ps -aq --filter label=forge.managed=true": {
			output: "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
			err:    errors.New("exit status 1"),
		},
	}}
	result := newDockerReaper(runner, nil, time.Now).Reap(context.Background())
	if !result.DaemonUnavailable {
		t.Fatalf("unavailable daemon not detected: %+v", result)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("reaper kept probing after daemon failure: %v", runner.calls)
	}
	if len(result.Removed) != 0 {
		t.Fatalf("removed resources with no daemon: %v", result.Removed)
	}
}

func TestReapDockerResourcesDegradesWhenUnavailableOrInspectFails(t *testing.T) {
	if result := newDockerReaper(nil, nil, time.Now).Reap(context.Background()); len(result.Removed) != 0 || len(result.Failures) != 0 {
		t.Fatalf("unavailable docker result = %+v", result)
	}
	runner := &fakeDockerRunner{responses: map[string]fakeDockerResponse{
		"ps -aq --filter label=forge.managed=true": {output: "broken\n"},
		"inspect broken": {err: errors.New("docker inspect unavailable")},
	}}
	result := newDockerReaper(runner, func(int64) (string, bool) { return "done", true }, time.Now).Reap(context.Background())
	if len(result.Failures) != 1 || !strings.Contains(result.Failures[0].Error(), "inspect broken") {
		t.Fatalf("inspect error result = %+v", result)
	}
	if runner.called("rm -f broken") {
		t.Fatal("inspect failure removed a resource")
	}
}
