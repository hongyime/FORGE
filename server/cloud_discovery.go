package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"
	"time"

	"forge/db"
)

const (
	cloudDiscoveryIntervalEnv    = "FORGE_CLOUD_DISCOVERY_INTERVAL_MINUTES"
	cloudDiscoveryDefaultMinutes = 1440
	cloudDiscoveryMinMinutes     = 60
	cloudDiscoveryBatchSize      = 10
)

var cloudAccountIDPattern = map[string]*regexp.Regexp{
	"aws":   regexp.MustCompile(`^[0-9]{12}$`),
	"gcp":   regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`),
	"azure": regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`),
}

// cloudProbeResult is one read-only account-identity probe outcome.
type cloudProbeResult struct {
	Provider  string
	AccountID string
	Evidence  string
	Confirmed bool
}

// cloudDiscoveryLoop runs once at startup, then repeats the bounded pass daily.
func (s *Server) cloudDiscoveryLoop(ctx context.Context) {
	ticker := time.NewTicker(cloudDiscoveryInterval())
	defer ticker.Stop()
	if s.campaignEnabled() {
		if _, err := s.cloudDiscoveryTick(ctx); err != nil {
			log.Printf("[cloud-discovery] initial cycle failed: %v", err)
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !s.campaignEnabled() {
				continue
			}
			if _, err := s.cloudDiscoveryTick(ctx); err != nil {
				log.Printf("[cloud-discovery] cycle failed: %v", err)
			}
		}
	}
}

func cloudDiscoveryInterval() time.Duration {
	minutes := campaignCfg().CloudDiscoveryIntervalMinutes
	if minutes <= 0 {
		minutes = cloudDiscoveryDefaultMinutes
	}
	if minutes < cloudDiscoveryMinMinutes {
		minutes = cloudDiscoveryMinMinutes
	}
	return time.Duration(minutes) * time.Minute
}

// cloudDiscoveryTick probes account identity for finished tasks that hold cloud
// credential facts. Confirmed accounts become read-only cloud enumeration tasks;
// account IDs never enter the domain/IP feed.
func (s *Server) cloudDiscoveryTick(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if !s.campaignEnabled() {
		return 0, nil
	}
	tasks, err := s.cloudDiscoveryTasks()
	if err != nil {
		return 0, err
	}
	added := 0
	probed := 0
	for _, task := range tasks {
		if probed >= cloudDiscoveryBatchSize {
			break
		}
		if task == nil || !isTerminalStatus(task.Status) {
			continue
		}
		providers := s.cloudProvidersForTask(task)
		for _, provider := range providers {
			if probed >= cloudDiscoveryBatchSize {
				break
			}
			probed++
			res, err := s.probeCloudAccount(ctx, task.ID, provider)
			if err != nil || !res.Confirmed || strings.TrimSpace(res.AccountID) == "" {
				s.recordCloudDiscoveryStep(task, provider, "unconfirmed", "", err)
				continue
			}
			queued, err := s.enqueueCloudAccountTask(provider, res.AccountID)
			if err != nil {
				s.recordCloudDiscoveryStep(task, provider, "enqueue_failed", res.AccountID, err)
				continue
			}
			status := "already_queued"
			if queued {
				added++
				status = "queued"
			}
			s.recordCloudDiscoveryStep(task, provider, status, res.AccountID, nil)
		}
	}
	return added, nil
}

func (s *Server) enqueueCloudAccountTask(provider, accountID string) (bool, error) {
	if s == nil || s.m == nil || s.m.pg == nil || strings.TrimSpace(accountID) == "" {
		return false, fmt.Errorf("cloud discovery: missing task manager or account id")
	}
	pattern := cloudAccountIDPattern[provider]
	if pattern == nil || !pattern.MatchString(accountID) {
		return false, fmt.Errorf("cloud discovery: invalid %s account id", provider)
	}
	key := "cloud-account-task:" + hashFeedTarget(provider+"\x00"+accountID)
	if taskID, err := s.m.pg.GetSchedState(key); err != nil {
		return false, err
	} else if taskID != "" {
		return false, nil
	}
	description := fmt.Sprintf("Cloud account %s %s", provider, accountID)
	goal := fmt.Sprintf("Perform bounded, read-only cloud enumeration of the confirmed %s account %s using the configured %s enumeration credentials. Record permissions and identity facts; do not modify resources.", provider, accountID, provider)
	task, err := s.m.CreateTask(description, goal, nil, 0, 0)
	if err != nil {
		return false, err
	}
	cleanup := func() { _, _ = s.m.DeleteTask(task.ID, DeleteTaskOptions{}) }
	if task.Store == nil {
		cleanup()
		return false, fmt.Errorf("cloud discovery: queued task %s has no exploration store", task.ID)
	}
	if _, err := task.Store.AddNode(db.KindFact, map[string]any{
		"kind": "cloud_account_scope", "source": "cloud-discovery", "provider": provider, "account_id": accountID,
	}, 4, "confirmed", "cloud-discovery", nil); err != nil {
		cleanup()
		return false, err
	}
	if err := s.m.pg.SetSchedState(key, task.ID); err != nil {
		cleanup()
		return false, err
	}
	s.launchTask(task, description+" "+goal, false)
	return true, nil
}

func (s *Server) cloudDiscoveryTasks() ([]*db.Task, error) {
	if s.cloudDiscoveryTasksFn != nil {
		return s.cloudDiscoveryTasksFn()
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, nil
	}
	return s.m.pg.ListTasks()
}

func (s *Server) probeCloudAccount(ctx context.Context, taskID int64, provider string) (cloudProbeResult, error) {
	if s.cloudDiscoveryProbeFn != nil {
		return s.cloudDiscoveryProbeFn(ctx, taskID, provider)
	}
	return s.defaultCloudAccountProbe(taskID, provider)
}

// defaultCloudAccountProbe reads the account id already confirmed by a
// capability adapter and recorded as a task fact. It never calls a provider
// itself, so no credential or network access is involved.
func (s *Server) defaultCloudAccountProbe(taskID int64, provider string) (cloudProbeResult, error) {
	if s == nil || s.m == nil {
		return cloudProbeResult{Provider: provider}, nil
	}
	task, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok || task.Store == nil {
		return cloudProbeResult{Provider: provider}, nil
	}
	facts, err := task.Store.ListByKind(db.KindFact, 500)
	if err != nil {
		return cloudProbeResult{Provider: provider}, err
	}
	for _, node := range facts {
		if node == nil || len(node.Payload) == 0 {
			continue
		}
		var payload map[string]any
		if json.Unmarshal(node.Payload, &payload) != nil {
			continue
		}
		source, _ := payload["source"].(string)
		account, _ := payload["account_id"].(string)
		if strings.TrimSpace(account) == "" {
			continue
		}
		if !strings.Contains(strings.ToLower(source), provider) {
			continue
		}
		return cloudProbeResult{
			Provider: provider, AccountID: account, Confirmed: true,
			Evidence: fmt.Sprintf("capability fact #%d (%s)", node.ID, source),
		}, nil
	}
	return cloudProbeResult{Provider: provider}, nil
}

// cloudProvidersForTask derives the cloud providers a task already worked on
// from its fact metadata; no credentials are read.
func (s *Server) cloudProvidersForTask(task *db.Task) []string {
	if s == nil || s.m == nil || task == nil {
		return nil
	}
	loaded, ok := s.m.Task(strconv.FormatInt(task.ID, 10))
	if !ok || loaded.Store == nil {
		return nil
	}
	facts, err := loaded.Store.ListByKind(db.KindFact, 500)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var providers []string
	add := func(text string) {
		lower := strings.ToLower(text)
		for _, provider := range []string{"aws", "gcp", "azure"} {
			if strings.Contains(lower, provider) && !seen[provider] {
				seen[provider] = true
				providers = append(providers, provider)
			}
		}
	}
	for _, node := range facts {
		if node == nil || len(node.Payload) == 0 {
			continue
		}
		var payload map[string]any
		if json.Unmarshal(node.Payload, &payload) != nil {
			continue
		}
		for _, key := range []string{"source", "cred_kind", "provider", "kind"} {
			if value, ok := payload[key].(string); ok {
				add(value)
			}
		}
	}
	return providers
}

func (s *Server) recordCloudDiscoveryStep(task *db.Task, provider, status, accountID string, err error) {
	if s == nil || s.engine == nil || task == nil {
		return
	}
	loaded, ok := s.m.Task(strconv.FormatInt(task.ID, 10))
	if !ok {
		return
	}
	meta := map[string]any{
		"decision_source": "cloud-discovery",
		"provider":        provider,
		"status":          status,
		"account_hash":    hashFeedTarget(accountID),
		"llm_calls":       0,
	}
	if err != nil {
		meta["error"] = boundRecipeText(err.Error(), 200)
	}
	raw, _ := json.Marshal(meta)
	s.engine.emitActivity(loaded, db.Activity{
		Worker: "recipe", Kind: "cloud_discovery",
		Summary:  fmt.Sprintf("Cloud discovery %s: %s, llm_calls=0", provider, status),
		Metadata: raw,
	})
}
