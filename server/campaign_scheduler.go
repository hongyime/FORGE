package server

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"forge/config"
	"forge/db"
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
	campaignFanoutEnv     = "FORGE_AUTOPILOT_GLOBAL_FANOUT_SLOTS"
	campaignMaxActiveEnv  = "FORGE_AUTOPILOT_MAX_ACTIVE_TARGETS"
	campaignMemReserveEnv = "FORGE_CAMPAIGN_MEMORY_RESERVE_MB"
	campaignP95MemEnv     = "FORGE_CAMPAIGN_P95_WORKER_MEMORY_MB"
	// campaignSchedStateKey is retained only for cleanup of old installations;
	// campaign scheduling no longer reads or writes this scheduler_state blob.
	campaignSchedStateKey       = "campaign:scheduler_state"
	campaignFanoutDefault       = 4
	campaignMaxActiveDef        = 2
	campaignMemReserveDefaultMB = 4096
	campaignLeaseReapInterval   = time.Minute
	campaignLeaseMaxAttempts    = 3
)

var campaignCPUCount = runtime.NumCPU

func campaignCfg() config.CampaignConfig {
	cfg, err := config.LoadCampaign()
	if err != nil {
		return config.DefaultCampaignConfig()
	}
	return cfg
}

func (m *Manager) campaignLeaseReaperLoop(ctx context.Context) {
	if m == nil || m.pg == nil {
		return
	}
	reap := func() {
		if n, err := m.pg.RequeueStaleUnownedTargetLeases(db.StaleUnownedTargetLeaseAge); err != nil {
			log.Printf("[campaign] requeue stale target leases: %v", err)
		} else if n > 0 {
			log.Printf("[campaign] requeued %d stale target lease(s)", n)
		}
		if n, err := m.reapExpiredCampaignWork(ctx, campaignLeaseMaxAttempts); err != nil {
			log.Printf("[campaign] reap abandoned reservations: %v", err)
		} else if n > 0 {
			log.Printf("[campaign] requeued %d abandoned reservation(s)", n)
		}
	}
	reap()
	ticker := time.NewTicker(campaignLeaseReapInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			reap()
		}
	}
}

func campaignMaxActiveTargets() int { return campaignCfg().MaxActiveTargets }

// campaignFanoutSlots implements the conservative budget: configured fanout,
// 75% of the effective CPU count, and (only when p95 worker memory is measured)
// memory headroom. Without a p95 reading the result is capped at 4.
func campaignFanoutSlots() int {
	cfg := campaignCfg()
	configured := cfg.GlobalFanoutSlots
	cpuCap := int(math.Floor(float64(campaignCPUCount()) * 0.75))
	if cpuCap < 1 {
		cpuCap = 1
	}
	slots := configured
	if cpuCap < slots {
		slots = cpuCap
	}
	if p95 := cfg.P95WorkerMemoryMB; p95 > 0 {
		if availMB, ok := memAvailableMB(); ok {
			reserve := cfg.MemoryReserveMB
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

// campaignAdmitTarget creates a durable pending reservation. Pending work keeps
// target deduplication but does not consume active campaign worker capacity.
func (m *Manager) campaignAdmitTarget(target string, workers int) (bool, string) {
	if m == nil || m.pg == nil {
		return false, "no manager"
	}
	target = strings.ToLower(strings.TrimSpace(target))
	if target == "" {
		return false, "empty_target"
	}
	if workers <= 0 {
		workers = 1
	}
	if !campaignEnabled(m.pg) {
		return false, "campaign_disabled"
	}
	tx, err := m.pg.BeginTx(context.Background(), nil)
	if err != nil {
		return false, "persist_failed"
	}
	defer tx.Rollback() //nolint:errcheck
	// Serialize the aggregate budget check, including the empty-table case.
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, campaignAdmissionLock); err != nil {
		return false, "persist_failed"
	}
	// Re-check after the common lock: an emergency stop may have completed while
	// this admission was waiting for the aggregate-budget transaction.
	if !campaignEnabled(m.pg) {
		return false, "campaign_disabled"
	}
	var pending int
	err = tx.QueryRow(`SELECT count(*) FROM campaign_work_items
WHERE kind='campaign' AND status IN ('pending','leased')`).Scan(&pending)
	if err != nil {
		return false, "persist_failed"
	}
	limit := campaignMaxActiveTargets()
	if pending >= limit {
		return false, "active_target_limit"
	}
	var id int64
	err = tx.QueryRow(`INSERT INTO campaign_work_items
(target,kind,status,organization,lease_owner,leased_until,payload)
VALUES ($1,'campaign','pending',$2,'',NULL,jsonb_build_object('workers',$3::int))
ON CONFLICT (target,kind) DO UPDATE SET
 status='pending', organization=EXCLUDED.organization, lease_owner='',
 leased_until=NULL, payload=EXCLUDED.payload
WHERE campaign_work_items.status <> 'leased'
RETURNING id`, target, campaignOrganization(target), workers).Scan(&id)
	if err == sql.ErrNoRows {
		return false, "already_admitted"
	}
	if err != nil || tx.Commit() != nil {
		return false, "persist_failed"
	}
	return true, ""
}

func (m *Manager) campaignAttachTask(target string, taskID int64) error {
	if m == nil || m.pg == nil || taskID <= 0 {
		return fmt.Errorf("campaign reservation: task id is required")
	}
	res, err := m.pg.Exec(`UPDATE campaign_work_items SET task_id=$2
WHERE target=$1 AND kind='campaign' AND status='pending'`, strings.ToLower(strings.TrimSpace(target)), taskID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("campaign reservation for %q is unavailable", target)
	}
	return nil
}

// campaignActivateTarget converts a pending reservation into a leased worker
// allocation only after the outer task scheduler grants a real start.
func (m *Manager) campaignActivateTarget(target string, workers int) (bool, string) {
	if m == nil || m.pg == nil {
		return false, "no_manager"
	}
	if workers <= 0 {
		workers = 1
	}
	target = strings.ToLower(strings.TrimSpace(target))
	tx, err := m.pg.BeginTx(context.Background(), nil)
	if err != nil {
		return false, "persist_failed"
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, campaignAdmissionLock); err != nil {
		return false, "persist_failed"
	}
	var active, slots int
	if err := tx.QueryRow(`SELECT count(*), COALESCE(sum(CASE
WHEN payload->>'workers' ~ '^[1-9][0-9]*$' THEN (payload->>'workers')::int ELSE 1 END), 0)
FROM campaign_work_items WHERE kind='campaign' AND status='leased'`).Scan(&active, &slots); err != nil {
		return false, "persist_failed"
	}
	if active >= campaignMaxActiveTargets() {
		return false, "active_target_limit"
	}
	if slots+workers > campaignFanoutSlots() {
		return false, "slot_budget"
	}
	res, err := tx.Exec(`UPDATE campaign_work_items SET status='leased', lease_owner='admission',
leased_until=now()+interval '24 hours', payload=jsonb_set(payload, '{workers}', to_jsonb($2::int))
WHERE target=$1 AND kind='campaign' AND status='pending'`, target, workers)
	if err != nil {
		return false, "persist_failed"
	}
	n, err := res.RowsAffected()
	if err != nil || n != 1 {
		return false, "reservation_unavailable"
	}
	if err := tx.Commit(); err != nil {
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
	_, _ = m.pg.Exec(`UPDATE campaign_work_items
SET status='done', lease_owner='', leased_until=NULL
WHERE target=$1 AND kind='campaign' AND status IN ('pending','leased')`, strings.ToLower(strings.TrimSpace(target)))
}

func (m *Manager) campaignSchedulerSnapshot() (active, slots, limit, budget int) {
	limit, budget = campaignMaxActiveTargets(), campaignFanoutSlots()
	if m == nil || m.pg == nil {
		return 0, 0, limit, budget
	}
	_ = m.pg.QueryRow(`SELECT count(*), COALESCE(sum(CASE
WHEN payload->>'workers' ~ '^[1-9][0-9]*$' THEN (payload->>'workers')::int ELSE 1 END), 0)
FROM campaign_work_items WHERE kind='campaign' AND status='leased'`).Scan(&active, &slots)
	return active, slots, limit, budget
}

func (m *Manager) campaignPendingReservations() int {
	if m == nil || m.pg == nil {
		return 0
	}
	var pending int
	_ = m.pg.QueryRow(`SELECT count(*) FROM campaign_work_items WHERE kind='campaign' AND status='pending'`).Scan(&pending)
	return pending
}

func campaignOrganization(target string) string {
	if root := db.DomainKey(target); root != "" {
		return root
	}
	return strings.ToLower(strings.TrimSpace(target))
}

type campaignWorkItem struct {
	ID           int64
	Target       string
	Kind         string
	Class        string
	Status       string
	Organization string
	LeaseOwner   string
	LeasedUntil  sql.NullTime
	Attempts     int
	PriorityTier int
	Priority     int
	Payload      []byte
}

func scanCampaignWork(row interface{ Scan(...any) error }) (*campaignWorkItem, error) {
	item := &campaignWorkItem{}
	err := row.Scan(&item.ID, &item.Target, &item.Kind, &item.Class, &item.Status,
		&item.Organization, &item.LeaseOwner, &item.LeasedUntil, &item.Attempts,
		&item.PriorityTier, &item.Priority, &item.Payload)
	return item, err
}

const campaignWorkColumns = `c.id,c.target,c.kind,c.class,c.status,c.organization,c.lease_owner,c.leased_until,c.attempts,c.priority_tier,c.priority,c.payload`

// claimCampaignWork leases one pending item in a short transaction. Tool work
// happens after this function returns, so the row lock is never held for it.
func (m *Manager) claimCampaignWork(ctx context.Context, owner string, lease time.Duration, perOrgCap int) (*campaignWorkItem, error) {
	if m == nil || m.pg == nil {
		return nil, nil
	}
	if lease <= 0 {
		lease = time.Minute
	}
	tx, err := m.pg.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	row := tx.QueryRowContext(ctx, `WITH candidate AS (
 SELECT c.id FROM campaign_work_items c
 WHERE c.status='pending' AND ($3 <= 0 OR c.organization='' OR
   (SELECT count(*) FROM campaign_work_items held
    WHERE held.status='leased' AND held.organization=c.organization) < $3)
 ORDER BY c.priority_tier ASC, c.priority DESC, c.id ASC
 FOR UPDATE SKIP LOCKED LIMIT 1
)
UPDATE campaign_work_items c SET status='leased', lease_owner=$1,
 leased_until=now()+$2::interval FROM candidate WHERE c.id=candidate.id
RETURNING `+campaignWorkColumns, owner, lease.String(), perOrgCap)
	item, err := scanCampaignWork(row)
	if err == sql.ErrNoRows {
		return nil, tx.Commit()
	}
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return item, nil
}

func (m *Manager) campaignLeaseHeartbeat(ctx context.Context, id int64, owner string, lease, every time.Duration) func() {
	if every <= 0 || every >= lease {
		every = lease / 3
	}
	if every <= 0 {
		every = time.Second
	}
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case <-ticker.C:
				_, _ = m.pg.ExecContext(ctx, `UPDATE campaign_work_items SET leased_until=now()+$3::interval
WHERE id=$1 AND status='leased' AND lease_owner=$2`, id, owner, lease.String())
			}
		}
	}()
	return func() { close(done) }
}

// reapExpiredCampaignWork returns abandoned items to pending and accounts for
// each lease attempt; the final allowed attempt becomes failed.
func (m *Manager) reapExpiredCampaignWork(ctx context.Context, maxAttempts int) (int, error) {
	if m == nil || m.pg == nil || maxAttempts <= 0 {
		return 0, nil
	}
	rows, err := m.pg.QueryContext(ctx, `UPDATE campaign_work_items
SET attempts=attempts+1, status=CASE WHEN attempts+1 >= $1 THEN 'failed' ELSE 'pending' END,
 lease_owner='', leased_until=NULL
WHERE status='leased' AND (
  leased_until < now()
  OR EXISTS (
    SELECT 1 FROM tasks task
    WHERE task.id=campaign_work_items.task_id
      AND task.deleted_at IS NULL
      AND task.status='created' AND task.queued=true AND task.first_run_at IS NULL
      AND task.queued_at < now()-interval '30 minutes'
  )
) RETURNING id`, maxAttempts)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		n++
	}
	return n, rows.Err()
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
