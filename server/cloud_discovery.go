package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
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
	cloudDiscoveryKind           = "cloud_ref"
)

// cloudProbeResult is one read-only account-identity probe outcome. Only a
// Confirmed result may become a feed target.
type cloudProbeResult struct {
	Provider  string
	AccountID string
	Evidence  string
	Confirmed bool
}

// cloudDiscoveryLoop runs the bounded cloud-account discovery pass daily.
func (s *Server) cloudDiscoveryLoop(ctx context.Context) {
	ticker := time.NewTicker(cloudDiscoveryInterval())
	defer ticker.Stop()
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
	raw := strings.TrimSpace(os.Getenv(cloudDiscoveryIntervalEnv))
	minutes := cloudDiscoveryDefaultMinutes
	if raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			minutes = n
		}
	}
	if minutes < cloudDiscoveryMinMinutes {
		minutes = cloudDiscoveryMinMinutes
	}
	return time.Duration(minutes) * time.Minute
}

// cloudDiscoveryTick probes account identity for finished tasks that hold cloud
// credential facts. Confirmed accounts enqueue a cloud_ref feed target; an
// unconfirmed probe is recorded and dropped.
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
			provenance, _ := json.Marshal(map[string]string{
				"discoverer": "cloud-discovery",
				"source":     strconv.FormatInt(task.ID, 10),
				"evidence":   res.Evidence,
				"provider":   provider,
			})
			ok, enqErr := s.enqueueFeedItem(task.ID, feedItem{
				Target: res.AccountID, Kind: cloudDiscoveryKind, Class: feedClassAssetInventory,
				Source: "cloud-discovery", Provenance: string(provenance),
			})
			if enqErr != nil {
				s.recordCloudDiscoveryStep(task, provider, "enqueue_failed", res.AccountID, enqErr)
				continue
			}
			status := "unconfirmed"
			if ok {
				status = "enqueued"
				added++
			}
			s.recordCloudDiscoveryStep(task, provider, status, res.AccountID, nil)
		}
	}
	return added, nil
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
