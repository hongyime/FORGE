package server

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"forge/agent"
	"forge/db"
)

const (
	// campaignEnabledEnv is the operator override for the durable campaign switch.
	campaignEnabledEnv = "FORGE_CAMPAIGN_ENABLED"
	// settingCampaignEnabled is the persisted campaign switch (default on).
	settingCampaignEnabled = "campaign_enabled"
	// campaignKillKind is the activity kind recorded when the switch is engaged.
	campaignKillKind = "campaign_kill"
)

// campaignEnabled reports whether automatic campaign admission is on: the
// FORGE_CAMPAIGN_ENABLED override wins, then the durable setting (default on).
// Every campaign loop consults this helper; todo 23's scheduler must too.
func campaignEnabled(pg *db.DB) bool {
	if raw, ok := os.LookupEnv(campaignEnabledEnv); ok {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "0", "false", "no", "off":
			return false
		case "1", "true", "yes", "on":
			return true
		}
	}
	if pg == nil {
		return false
	}
	return pg.GetBool(settingCampaignEnabled, true)
}

func (s *Server) campaignEnabled() bool {
	if s == nil || s.m == nil {
		return campaignEnabled(nil)
	}
	return campaignEnabled(s.m.pg)
}

// stopCampaignAdmissions flips the durable switch off and records the
// campaign_kill activity row. Running tasks keep running.
func (s *Server) stopCampaignAdmissions(reason string) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return fmt.Errorf("campaign: no database")
	}
	if err := s.m.pg.SetBool(settingCampaignEnabled, false); err != nil {
		return err
	}
	s.recordCampaignKill(reason)
	return nil
}

type campaignStopResult struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Status string `json:"status,omitempty"`
	Error  string `json:"error,omitempty"`
}

// emergencyStopCampaign stops new campaign admissions and pauses every live
// task. A pause retains each task's checkpoint for an explicit later resume.
func (s *Server) emergencyStopCampaign(reason string) ([]campaignStopResult, error) {
	if err := s.stopCampaignAdmissions(reason); err != nil {
		return nil, err
	}
	results := make([]campaignStopResult, 0)
	for _, task := range s.m.List() {
		if task == nil {
			continue
		}
		lifecycle := task.lifecycleSnapshot()
		if isTerminalStatus(lifecycle.Status) {
			continue
		}
		result := campaignStopResult{ID: task.ID}
		if lifecycle.Paused {
			result.OK, result.Status = true, "paused"
		} else if _, err := s.applyTaskControlWithCause(task, "pause", agent.Causef("emergency_stop", "emergency stop", "campaign emergency stop")); err != nil {
			result.Error = err.Error()
		} else {
			result.OK, result.Status = true, "paused"
		}
		results = append(results, result)
	}
	return results, nil
}

func (s *Server) recordCampaignKill(reason string) {
	if s == nil || s.m == nil {
		return
	}
	task := s.m.ActiveTask()
	if task == nil {
		for _, candidate := range s.m.List() {
			if candidate != nil && !isTerminalStatus(candidate.lifecycleSnapshot().Status) {
				task = candidate
				break
			}
		}
	}
	if task == nil || s.engine == nil {
		return
	}
	meta, _ := json.Marshal(map[string]any{
		"reason":          reason,
		"decision_source": "settings",
		"llm_calls":       0,
	})
	s.engine.emitActivity(task, db.Activity{
		Worker: "system", Kind: campaignKillKind,
		Summary:  "Campaign admissions stopped: " + reason,
		Metadata: meta,
	})
}
