package server

import (
	"encoding/json"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// Campaign scheduler coordination contract
//
// This scheduler is the admission gate for CAMPAIGN-sourced targets (feed intake
// and discovery starts). It owns two durable counters: how many campaign targets
// are active and how many worker slots they hold (active tasks x per-task worker
// factor). The existing reconcileConcurrency loop keeps governing the legacy
// task queue and its per-task worker pool; this scheduler never changes task
// status and never duplicates that governor. Actual campaign concurrency is
// admitted targets x workers, so the conservative default caps keep the product
// below the machine budget even before p95 worker memory telemetry exists.

const (
	campaignFanoutEnv           = "FORGE_AUTOPILOT_GLOBAL_FANOUT_SLOTS"
	campaignMaxActiveEnv        = "FORGE_AUTOPILOT_MAX_ACTIVE_TARGETS"
	campaignMemReserveEnv       = "FORGE_CAMPAIGN_MEMORY_RESERVE_MB"
	campaignP95MemEnv           = "FORGE_CAMPAIGN_P95_WORKER_MEMORY_MB"
	campaignSchedStateKey       = "campaign:scheduler_state"
	campaignFanoutDefault       = 4
	campaignMaxActiveDef        = 2
	campaignMemReserveDefaultMB = 4096
)

type campaignSchedulerState struct {
	Active int            `json:"active"`
	Slots  int            `json:"slots"`
	Leases map[string]int `json:"leases,omitempty"` // hashed target -> worker slots
}

var campaignStateMu sync.Mutex

func envInt(name string, def int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

func campaignMaxActiveTargets() int { return envInt(campaignMaxActiveEnv, campaignMaxActiveDef) }

// campaignFanoutSlots implements the conservative budget: configured fanout,
// 75% of the effective CPU count, and (only when p95 worker memory is measured)
// memory headroom. Without a p95 reading the result is capped at 4.
func campaignFanoutSlots() int {
	configured := envInt(campaignFanoutEnv, campaignFanoutDefault)
	cpuCap := int(math.Floor(float64(runtime.NumCPU()) * 0.75))
	if cpuCap < 1 {
		cpuCap = 1
	}
	slots := configured
	if cpuCap < slots {
		slots = cpuCap
	}
	if p95 := envInt(campaignP95MemEnv, 0); p95 > 0 {
		if availMB, ok := memAvailableMB(); ok {
			reserve := envInt(campaignMemReserveEnv, campaignMemReserveDefaultMB)
			memCap := (availMB - reserve) / p95
			if memCap < slots {
				if memCap < 1 {
					memCap = 1
				}
				slots = memCap
			}
		}
	} else if slots > campaignFanoutDefault {
		slots = campaignFanoutDefault
	}
	if slots < 1 {
		slots = 1
	}
	return slots
}

func memAvailableMB() (int, bool) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "MemAvailable:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0, false
		}
		kb, err := strconv.Atoi(fields[1])
		if err != nil {
			return 0, false
		}
		return kb / 1024, true
	}
	return 0, false
}

func (m *Manager) loadCampaignScheduler() campaignSchedulerState {
	state := campaignSchedulerState{Leases: map[string]int{}}
	if m == nil || m.pg == nil {
		return state
	}
	raw, err := m.pg.GetSchedState(campaignSchedStateKey)
	if err != nil || strings.TrimSpace(raw) == "" {
		return state
	}
	if json.Unmarshal([]byte(raw), &state) != nil {
		return campaignSchedulerState{Leases: map[string]int{}}
	}
	if state.Leases == nil {
		state.Leases = map[string]int{}
	}
	return state
}

func (m *Manager) saveCampaignScheduler(state campaignSchedulerState) error {
	if m == nil || m.pg == nil {
		return nil
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return m.pg.SetSchedState(campaignSchedStateKey, string(raw))
}

// campaignAdmitTarget reserves one active target and its worker slots. It
// refuses when the active-target limit or the slot budget is exhausted.
func (m *Manager) campaignAdmitTarget(target string, workers int) (bool, string) {
	if m == nil {
		return false, "no manager"
	}
	if workers <= 0 {
		workers = 1
	}
	if !campaignEnabled(m.pg) {
		return false, "campaign_disabled"
	}
	campaignStateMu.Lock()
	defer campaignStateMu.Unlock()
	state := m.loadCampaignScheduler()
	limit := campaignMaxActiveTargets()
	budget := campaignFanoutSlots()
	if state.Active >= limit {
		return false, "active_target_limit"
	}
	if state.Slots+workers > budget {
		return false, "slot_budget"
	}
	key := discoveryMetricKey(strings.ToLower(strings.TrimSpace(target)))
	state.Leases[key] = workers
	state.Active++
	state.Slots += workers
	if err := m.saveCampaignScheduler(state); err != nil {
		return false, "persist_failed"
	}
	return true, ""
}

// campaignReleaseTarget releases a target's admission reservation. Releasing an
// unknown target is a no-op, so it is safe on the terminal hook.
func (m *Manager) campaignReleaseTarget(target string) {
	if m == nil || m.pg == nil {
		return
	}
	campaignStateMu.Lock()
	defer campaignStateMu.Unlock()
	state := m.loadCampaignScheduler()
	key := discoveryMetricKey(strings.ToLower(strings.TrimSpace(target)))
	workers, ok := state.Leases[key]
	if !ok {
		return
	}
	delete(state.Leases, key)
	state.Active--
	if state.Active < 0 {
		state.Active = 0
	}
	state.Slots -= workers
	if state.Slots < 0 {
		state.Slots = 0
	}
	_ = m.saveCampaignScheduler(state)
}

func (m *Manager) campaignSchedulerSnapshot() (active, slots, limit, budget int) {
	campaignStateMu.Lock()
	defer campaignStateMu.Unlock()
	state := m.loadCampaignScheduler()
	return state.Active, state.Slots, campaignMaxActiveTargets(), campaignFanoutSlots()
}

// campaignHasCapacity reports whether at least one more target fits. It is the
// cheap gate the feed/rediscovery loops call before starting campaign work.
func (s *Server) campaignHasCapacity() bool {
	if s == nil || s.m == nil {
		return false
	}
	active, slots, limit, budget := s.m.campaignSchedulerSnapshot()
	return active < limit && slots < budget
}
