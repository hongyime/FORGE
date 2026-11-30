package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os/exec"
	"strconv"
	"strings"
	"time"

	pgdb "forge/db"
)

const (
	forgeManagedLabel    = "forge.managed"
	forgeRoleLabel       = "forge.role"
	forgeTaskIDLabel     = "forge.task_id"
	forgeRunRefLabel     = "forge.run_ref"
	forgeLeaseUntilLabel = "forge.lease_until"

	dockerReapInterval = 5 * time.Minute
)

// dockerRunner keeps Docker outside reaper tests and makes a missing binary a
// no-op instead of a manager-startup failure.
type dockerRunner interface {
	Run(context.Context, ...string) ([]byte, error)
}

type commandDockerRunner struct{ path string }

func (r commandDockerRunner) Run(ctx context.Context, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, r.path, args...).CombinedOutput()
}

type dockerReapResult struct {
	Removed           []string
	Failures          []error
	DaemonUnavailable bool
}

type dockerReaper struct {
	runner     dockerRunner
	taskStatus func(int64) (string, bool)
	now        func() time.Time
}

func newDockerReaper(runner dockerRunner, taskStatus func(int64) (string, bool), now func() time.Time) *dockerReaper {
	if now == nil {
		now = time.Now
	}
	return &dockerReaper{runner: runner, taskStatus: taskStatus, now: now}
}

func (r *dockerReaper) Reap(ctx context.Context) dockerReapResult {
	if r == nil || r.runner == nil {
		return dockerReapResult{}
	}
	result := dockerReapResult{}
	kinds := []struct {
		kind                              string
		listArgs, inspectArgs, removeArgs []string
	}{
		{"container", []string{"ps", "-aq", "--filter", "label=" + forgeManagedLabel + "=true"}, []string{"inspect"}, []string{"rm", "-f"}},
		{"image", []string{"image", "ls", "-q", "--filter", "label=" + forgeManagedLabel + "=true"}, []string{"image", "inspect"}, []string{"image", "rm"}},
		{"network", []string{"network", "ls", "-q", "--filter", "label=" + forgeManagedLabel + "=true"}, []string{"network", "inspect"}, []string{"network", "rm"}},
	}
	for _, entry := range kinds {
		r.reapKind(ctx, &result, entry.kind, entry.listArgs, entry.inspectArgs, entry.removeArgs)
		if result.DaemonUnavailable {
			return result
		}
	}
	return result
}

func (r *dockerReaper) reapKind(ctx context.Context, result *dockerReapResult, kind string, listArgs, inspectArgs, removeArgs []string) {
	listed, err := r.runner.Run(ctx, listArgs...)
	if err != nil {
		result.Failures = append(result.Failures, dockerCommandError(listArgs, listed, err))
		if strings.Contains(string(listed), "Cannot connect to the Docker daemon") {
			result.DaemonUnavailable = true
		}
		return
	}
	for _, id := range strings.Fields(string(listed)) {
		args := append(append([]string{}, inspectArgs...), id)
		inspected, err := r.runner.Run(ctx, args...)
		if err != nil {
			result.Failures = append(result.Failures, dockerCommandError(args, inspected, err))
			continue
		}
		labels, err := dockerLabels(inspected)
		if err != nil {
			result.Failures = append(result.Failures, fmt.Errorf("docker %s %s: %w", strings.Join(inspectArgs, " "), id, err))
			continue
		}
		if !r.shouldReap(labels) {
			continue
		}
		args = append(append([]string{}, removeArgs...), id)
		removed, err := r.runner.Run(ctx, args...)
		if err != nil {
			result.Failures = append(result.Failures, dockerCommandError(args, removed, err))
			continue
		}
		result.Removed = append(result.Removed, kind+":"+id)
	}
}

func (r *dockerReaper) shouldReap(labels map[string]string) bool {
	if labels[forgeManagedLabel] != "true" || strings.TrimSpace(labels[forgeRoleLabel]) == "" || strings.TrimSpace(labels[forgeRunRefLabel]) == "" {
		return false
	}
	taskID, err := strconv.ParseInt(labels[forgeTaskIDLabel], 10, 64)
	if err != nil || taskID <= 0 || strings.TrimSpace(labels[forgeLeaseUntilLabel]) == "" {
		return false
	}
	if r.taskStatus != nil {
		if status, known := r.taskStatus(taskID); known && pgdb.IsTerminal(status) {
			return true
		}
	}
	leaseUntil, err := time.Parse(time.RFC3339, labels[forgeLeaseUntilLabel])
	return err == nil && !leaseUntil.After(r.now())
}

type dockerInspectRecord struct {
	Config struct {
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	Labels map[string]string `json:"Labels"`
}

func dockerLabels(inspected []byte) (map[string]string, error) {
	var records []dockerInspectRecord
	if err := json.Unmarshal(inspected, &records); err != nil {
		return nil, fmt.Errorf("invalid inspect response: %w", err)
	}
	if len(records) != 1 {
		return nil, fmt.Errorf("expected one inspect record, got %d", len(records))
	}
	if records[0].Config.Labels != nil {
		return records[0].Config.Labels, nil
	}
	return records[0].Labels, nil
}

func dockerCommandError(args []string, output []byte, err error) error {
	message := strings.TrimSpace(string(output))
	if message == "" {
		return fmt.Errorf("docker %s: %w", strings.Join(args, " "), err)
	}
	return fmt.Errorf("docker %s: %w: %s", strings.Join(args, " "), err, message)
}

func newManagerDockerReaper(m *Manager) *dockerReaper {
	path, err := exec.LookPath("docker")
	if err != nil {
		return newDockerReaper(nil, nil, time.Now)
	}
	return newDockerReaper(commandDockerRunner{path: path}, func(taskID int64) (string, bool) {
		if m == nil || m.pg == nil {
			return "", false
		}
		task, err := m.pg.GetTask(taskID)
		if err != nil || task == nil {
			return "", false
		}
		return task.Status, true
	}, time.Now)
}

func (m *Manager) startDockerReaper() {
	if m == nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.reaperStop = cancel
	m.reaperWG.Add(1)
	go func() {
		defer m.reaperWG.Done()
		ticker := time.NewTicker(dockerReapInterval)
		defer ticker.Stop()
		unavailableLogged := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				result := m.dockerReaper.Reap(ctx)
				if result.DaemonUnavailable {
					if !unavailableLogged {
						log.Printf("[docker-reaper] Docker daemon unavailable; reaping paused until reachable")
						unavailableLogged = true
					}
					continue
				}
				unavailableLogged = false
				for _, err := range result.Failures {
					log.Printf("[docker-reaper] %v", err)
				}
			}
		}
	}()
}
