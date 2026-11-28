package server

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"

	"forge/agent"
	"forge/db"
	"forge/server/distributed"
)

// admitPausedTask 재개 경로(requirePaused)의 사전 조건 검증 오류 문구다. 두 문구는
// 단건(server.go:1194 -> writeErr 409).배치(task_control.go:298 -> items[].error) 작업 제어
// 응답으로만 사용자에게 노출된다. 오케스트레이터 경로(orchestration.go:343)는 action="pause"
// 로 고정이라 재개 검증에 닿지 않으므로 두뇌 입력이 아니다. 용어는 task_control.go 의
// 종료 상태.일시정지 문구와 맞춘다(resume=재개).
const (
	errGoalResumeTerminal  = "A finished task cannot be resumed"
	errGoalResumeNotPaused = "Only a paused task can be resumed"
)

const (
	priorityAdmissionSlots = 5
	endpointAdmissionSlots = 1
)

func taskAdmissionLane(task *Task) string {
	if task != nil && task.AdmissionSource == db.TaskAdmissionEndpoint {
		return db.TaskAdmissionEndpoint
	}
	return "priority"
}

// taskAdmissionOrder keeps FIFO order inside each source lane. At the planned
// six-task cap it reserves five slots for manual/feed work and one endpoint
// slot, while letting either lane borrow unused capacity.
func taskAdmissionOrder(queued []*Task, limit, runningPriority, runningEndpoint int) []*Task {
	if limit <= 0 {
		return nil
	}
	priority, endpoint := make([]*Task, 0, len(queued)), make([]*Task, 0, len(queued))
	for _, task := range queued {
		if taskAdmissionLane(task) == db.TaskAdmissionEndpoint {
			endpoint = append(endpoint, task)
		} else {
			priority = append(priority, task)
		}
	}
	priorityCap, endpointCap := priorityAdmissionSlots, endpointAdmissionSlots
	if limit != defaultConcurrencyLimit {
		endpointCap = 1
		priorityCap = limit - endpointCap
		if priorityCap < 0 {
			priorityCap = 0
		}
	}
	available := limit - runningPriority - runningEndpoint
	ordered := make([]*Task, 0, max(available, 0))
	for available > 0 && (len(priority) > 0 || len(endpoint) > 0) {
		switch {
		case len(priority) > 0 && (runningPriority < priorityCap || len(endpoint) == 0):
			ordered, priority = append(ordered, priority[0]), priority[1:]
			runningPriority++
		case len(endpoint) > 0 && (runningEndpoint < endpointCap || len(priority) == 0):
			ordered, endpoint = append(ordered, endpoint[0]), endpoint[1:]
			runningEndpoint++
		case len(priority) > 0:
			ordered, priority = append(ordered, priority[0]), priority[1:]
			runningPriority++
		default:
			ordered, endpoint = append(ordered, endpoint[0]), endpoint[1:]
			runningEndpoint++
		}
		available--
	}
	return ordered
}

type goalSpec struct {
	Text      string
	VulnClass string
}

// launchTask runs the shared post-creation sequence for a task created via ANY
// path (HTTP createTask 或 orchestration spawn_task),避免两处复制粘贴:
//  1. seed 根资产,喂给事件驱动 loop;
//  2. 可选种子意图,worker 免等首轮 planner 直接开跑;
//  3. 后台异步做目标分解(发「Goal breakdown round 0」round + LLM 分解步骤 + 逐条 goal,页面可见),
//     分解完再 engine.Run ---- 引擎在 goal 节点就绪后才启动,避免 planner 抢在 goal 之前跑的竞态.
//
// 异步(goroutine)所以调用方立即返回,两条路径行为一致:秒建任务,后台拆目标.
// 표시 전용 활동 요약(작업 단위.node_id 없음.전사에만 노출.되먹임 경로 미접촉).
// 초기 목표 분해 라운드와 동시 실행 대기열 상태 안내다. 영어 기본화해도 두뇌 입력
// (BRIEF 경계 #1)을 건드리지 않는다. 포맷 인자(%d)는 원형 보존. [[G132]]
const (
	goalBreakdownRound0Summary       = "Goal breakdown round 0"
	queuedConcurrencyLimitSummaryFmt = "Queued: the concurrency limit of %d is reached; it starts automatically when a slot frees up"
	queuedNoLLMSummary               = "Queued: no usable LLM configuration right now; it starts automatically once one is available"
	queuedFIFOSummary                = "Queued: earlier tasks are waiting; it starts automatically in FIFO order"
)

func (s *Server) launchTask(t *Task, seedText string, seedFirstIntent bool) {
	s.launchTaskWithMode(t, seedText, seedFirstIntent, "bootstrap")
}

// launchCampaignTask keeps delayed campaign starts behind their own admission
// guard so an emergency-stop pause cannot be revived by bootstrap admission.
func (s *Server) launchCampaignTask(t *Task, seedText string) {
	s.launchTaskWithMode(t, seedText, false, "campaign")
}

func (s *Server) launchTaskWithMode(t *Task, seedText string, seedFirstIntent bool, mode string) {
	if !s.engine.beginTaskOperation(t.ID) {
		return
	}
	s.seed(t, seedText)
	if seedFirstIntent {
		s.seedFirstIntent(t)
	}
	s.engine.decInflight(t.ID)
	if _, err := s.admitTask(t, mode); err != nil {
		log.Printf("[concurrency] task %s start failed: %v", t.ID, err)
	}
}

func (s *Server) startTaskEngine(t *Task) {
	ctx := s.engine.execContextFor(s.ctx, t.ID)
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	if s.runTypedGoalEngine(ctx, t) {
		return
	}
	if s.legacyEngineStart != nil {
		s.legacyEngineStart(t)
		return
	}
	s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: goalBreakdownRound0Summary})
	goals := s.createGoals(ctx, t, func(r db.Activity) {
		s.engine.emitActivity(t, r)
	})
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	for _, g := range goals {
		summary := g.Text
		if g.VulnClass != "" {
			summary = fmt.Sprintf("[%s] %s", g.VulnClass, g.Text)
		}
		s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "text", Summary: summary})
	}
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	s.engine.Run(s.ctx, t)
}

func (s *Server) occupiesConcurrencySlot(t *Task) bool {
	if t == nil {
		return false
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.Queued || lifecycle.Paused || isTerminalStatus(lifecycle.Status) {
		return false
	}
	// Deletion temporarily pauses the Engine but has not committed yet. Preserve
	// the task's slot until PostgreSQL deletion succeeds; otherwise FIFO promotion
	// during the drain window could over-admit if deletion later aborts and the
	// persisted running task is restored.
	if s.engine.IsDeleting(t.ID) {
		return true
	}
	return !s.engine.IsPaused(t.ID) && (s.engine.ReadyFor(t) || s.engine.ActiveLLMCalls(t.ID) > 0)
}

func (s *Server) runningTaskCount(excludeID string) int {
	count := 0
	for _, task := range s.m.List() {
		if task.ID != excludeID && s.occupiesConcurrencySlot(task) {
			count++
		}
	}
	return count
}

// admitTask is the single admission path for new, resumed, rerun and follow-up
// work. It atomically either starts the task or appends it to the persistent FIFO
// queue. mode is bootstrap for a freshly-created task and resume otherwise.
func (s *Server) admitTask(t *Task, mode string) (queued bool, err error) {
	return s.admitTaskWhen(t, mode, false)
}

// admitPausedTask is the task-control resume path. The paused precondition is
// checked under the same scheduler lock as admission so a concurrent pause,
// dequeue or FIFO promotion cannot leave database and Engine state divergent.
func (s *Server) admitPausedTask(t *Task) (queued bool, err error) {
	return s.admitTaskWhen(t, "resume", true)
}

func (s *Server) admitTaskWhen(t *Task, mode string, requirePaused bool) (queued bool, err error) {
	if t == nil {
		return false, fmt.Errorf("task not found")
	}
	campaign := mode == "campaign"
	if mode != "bootstrap" && !campaign {
		mode = "resume"
	}
	if campaign {
		mode = "bootstrap"
	}
	// A control node never owns task execution: hand the work to a worker
	// instead of claiming the owner or starting local engine loops.
	if s.role == string(distributed.RoleControl) && !campaign {
		if coord, _ := s.distributedProducer(); coord == nil {
			log.Printf("[distributed] control node has no producer; task %s not admitted locally", t.ID)
			return false, nil
		}
		if err := s.enqueueTaskJob(s.ctx, t.ID, mode); err != nil {
			log.Printf("[distributed] control enqueue for task %s failed: %v", t.ID, err)
			return false, err
		}
		return true, nil
	}
	s.concMu.Lock()
	defer s.concMu.Unlock()
	// Delete installs its barrier under concMu as well. Re-resolve after acquiring
	// the lock so a request that captured a task pointer before successful deletion
	// cannot revive that stale handle after StopTask clears its Engine maps.
	current, exists := s.m.Task(t.ID)
	if !exists || current != t || s.engine.IsDeleting(t.ID) {
		return false, fmt.Errorf("task is being deleted")
	}
	if !s.engine.beginTaskOperation(t.ID) {
		return false, fmt.Errorf("task is being deleted")
	}
	defer s.engine.decInflight(t.ID)
	lifecycle := t.lifecycleSnapshot()
	if campaign && (!s.campaignEnabled() || lifecycle.Paused || s.engine.IsPaused(t.ID)) {
		return false, fmt.Errorf("campaign task is no longer admissible")
	}
	if s.role == string(distributed.RoleControl) {
		if coord, _ := s.distributedProducer(); coord == nil {
			log.Printf("[distributed] control node has no producer; task %s not admitted locally", t.ID)
			return false, nil
		}
		if err := s.enqueueTaskJob(s.ctx, t.ID, mode); err != nil {
			log.Printf("[distributed] control enqueue for task %s failed: %v", t.ID, err)
			return false, err
		}
		return true, nil
	}
	if requirePaused {
		if isTerminalStatus(lifecycle.Status) {
			return false, fmt.Errorf(errGoalResumeTerminal)
		}
		if !lifecycle.Paused {
			return false, fmt.Errorf(errGoalResumeNotPaused)
		}
		mode = s.resumeAdmissionMode(t)
	}
	wasTerminal := isTerminalStatus(lifecycle.Status)
	wasPaused := lifecycle.Paused || s.engine.IsPaused(t.ID)
	wasQueued := lifecycle.Queued
	engineWasPaused := s.engine.IsPaused(t.ID)
	enabled, limit := s.m.ConcurrencyLimit()
	ready := s.engine.ReadyFor(t)

	// Work added to a task that is already admitted only needs a wake-up. This
	// matters when the configured limit was lowered below the current running
	// count: an existing task must not suddenly mark itself queued while its
	// planner/workers are still live. Still compare-and-commit the persisted
	// status: a concurrent terminal transition must win instead of being silently
	// reported as a successful follow-up admission.
	if !wasTerminal && !wasPaused && !wasQueued && s.engine.Started(t.ID) && (!enabled || ready) {
		if err := s.m.ApplyTaskAdmission(t.ID, lifecycle.Status, lifecycle.Status, false, "resume", false); err != nil {
			return false, err
		}
		s.startAdmittedTask(t, "resume")
		return false, nil
	}

	// Preserve the original first-run mode across repeated admissions. Legacy
	// queued rows have an empty queue_mode, so infer bootstrap from their graph.
	if wasQueued {
		switch lifecycle.QueueMode {
		case "bootstrap":
			mode = "bootstrap"
		case "":
			mode = s.resumeAdmissionMode(t)
		}
	}

	readyBacklog := enabled && s.hasReadyQueuedTask(t.ID)
	atCapacity := enabled && s.runningTaskCount(t.ID) >= limit
	shouldQueue := enabled && (!ready || readyBacklog || atCapacity)

	// Install the execution barrier before reviving a terminal/paused task. Without
	// this ordering, its already-running worker loops can claim the newly-opened
	// intent in the gap between status=running and queued=true.
	if shouldQueue || wasTerminal || wasPaused || wasQueued {
		s.engine.Pause(t.ID, agent.Causef("queued_for_admission", "Task waiting for run admission",
			"The task is waiting for a concurrency queue slot or an admission state commit; this run has stopped and intents will be re-claimed only after a run slot is granted"))
	}

	status := lifecycle.Status
	if wasTerminal {
		status = "running"
	}
	if err := s.m.ApplyTaskAdmission(t.ID, lifecycle.Status, status, shouldQueue, mode, wasQueued); err != nil {
		if !engineWasPaused && !wasPaused && !wasQueued {
			s.engine.Resume(t)
		}
		return false, err
	}
	if lifecycle.Status == "timeout" && status == "running" {
		// ApplyTaskAdmission reset this timed-out run's persisted clock. Clear the
		// matching Engine gates before either parking it in FIFO or starting work;
		// otherwise the old settling flag would make every worker skip forever.
		s.engine.resetTimeoutRevival(t.ID)
	}
	if shouldQueue {
		if !wasQueued {
			summary := fmt.Sprintf(queuedConcurrencyLimitSummaryFmt, limit)
			switch {
			case !ready:
				summary = queuedNoLLMSummary
			case readyBacklog:
				summary = queuedFIFOSummary
			}
			s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
		}
		return true, nil
	}
	s.startAdmittedTask(t, mode)
	return false, nil
}

func (s *Server) hasReadyQueuedTask(excludeID string) bool {
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		if task.ID != excludeID && lifecycle.Queued && !lifecycle.Paused && !isTerminalStatus(lifecycle.Status) && s.engine.ReadyFor(task) {
			return true
		}
	}
	return false
}

func (s *Server) startAdmittedTask(t *Task, mode string) {
	probeCtx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
	err := s.preflightTaskLLM(probeCtx, t)
	cancel()
	if err != nil {
		s.engine.Pause(t.ID, agent.Causef("llm_health_probe_failed", "LLM health probe failed", "The selected LLM profile did not pass its live health probe; the task remains queued until it recovers."))
		if queueErr := s.m.EnqueueTask(t.ID, mode); queueErr != nil {
			log.Printf("[llm] task %s health probe failed and could not queue: %v", t.ID, queueErr)
		}
		s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", IsError: true, Summary: "Queued: selected LLM profile did not pass its health probe"})
		return
	}
	if t.AdmissionSource == db.TaskAdmissionFeed {
		target, _, err := normalizeIntakeTarget(t.Goal)
		if err != nil {
			log.Printf("[campaign] task %s has invalid reserved target: %v", t.ID, err)
			return
		}
		if ok, reason := s.m.campaignActivateTarget(target, s.m.Workers()); !ok {
			// Keep the durable reservation pending and retry through normal FIFO
			// reconciliation when active campaign capacity becomes available.
			s.engine.Pause(t.ID, agent.Causef("campaign_capacity_queued", "Campaign capacity reached", "The task is waiting for a campaign worker allocation."))
			if err := s.m.EnqueueTask(t.ID, "bootstrap"); err != nil {
				log.Printf("[campaign] task %s queue after %s: %v", t.ID, reason, err)
				s.engine.Resume(t)
			}
			return
		}
	}
	if mode == "bootstrap" {
		if !s.engine.beginTaskOperation(t.ID) {
			return
		}
		// A first-run task may have kept the Engine pause barrier while waiting
		// in the concurrency queue. Clear it only after operation admission, or
		// startTaskEngine's first execContextFor call would return a cancelled
		// context and silently strand the dequeued task.
		if s.engine.IsPaused(t.ID) {
			s.engine.Resume(t)
		}
		go func() {
			defer s.engine.decInflight(t.ID)
			s.startTaskEngine(t)
		}()
		return
	}
	if _, ok := classifyTypedGoal(t.Goal); ok {
		s.engine.Resume(t)
		s.launchTypedGoalLadder(t)
		s.engine.startDeadlineCoordinator(s.ctx, t)
		return
	}
	s.engine.Run(s.ctx, t)
	s.engine.Resume(t)
	// Run returns early for an already-started task. Explicitly ensure a timeout
	// coordinator exists after resume; resetTimeoutRevival cleared the completed
	// coordinator's marker and the next real call will stamp a fresh deadline.
	s.engine.startDeadlineCoordinator(s.ctx, t)
}

func (s *Server) reconcileConcurrency() {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	enabled, limit := s.m.ConcurrencyLimit()

	// A task whose provider chain becomes unavailable cannot do useful work and
	// must not reserve a limited running slot forever. Park it persistently so a
	// later profile edit/recovery can re-enter through the same FIFO path.
	if enabled {
		for _, task := range s.m.List() {
			lifecycle := task.lifecycleSnapshot()
			if lifecycle.Queued || lifecycle.Paused || s.engine.IsPaused(task.ID) || s.engine.IsDeleting(task.ID) ||
				isTerminalStatus(lifecycle.Status) || s.engine.ReadyFor(task) || s.engine.ActiveLLMCalls(task.ID) > 0 {
				continue
			}
			mode := s.resumeAdmissionMode(task)
			s.engine.Pause(task.ID, agent.Causef("llm_unavailable_queued", "LLM unavailable; task queued",
				"The task cannot currently resolve a runnable Planner/Worker LLM and has released its concurrency slot; it will continue in queue order once configuration recovers"))
			if err := s.m.EnqueueTask(task.ID, mode); err != nil {
				s.engine.Resume(task)
				log.Printf("[concurrency] task %s failed to enqueue because LLM unavailable: %v", task.ID, err)
				continue
			}
			s.engine.emitActivity(task, db.Activity{Worker: "system", Kind: "text",
				Summary: queuedNoLLMSummary})
		}
	}

	// Only a standalone node admits locally queued tasks. Control and worker
	// nodes get their work from the distributed queue; admitting here would run
	// every queued task locally, which is the silent-local-fallback this gate
	// exists to prevent. The LLM-unavailable parking above stays active.
	if !s.isStandalone() {
		return
	}

	type queuedTask struct {
		task      *Task
		lifecycle taskLifecycleState
	}
	queued := []queuedTask{}
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		if lifecycle.Queued && !isTerminalStatus(lifecycle.Status) {
			queued = append(queued, queuedTask{task: task, lifecycle: lifecycle})
		}
	}
	sort.SliceStable(queued, func(i, j int) bool {
		left, right := queued[i].lifecycle.QueuedAt, queued[j].lifecycle.QueuedAt
		if left == 0 {
			left = queued[i].task.CreatedAt * int64(1e9)
		}
		if right == 0 {
			right = queued[j].task.CreatedAt * int64(1e9)
		}
		if left != right {
			return left < right
		}
		// Old rows may not have queued_at and task creation timestamps are only
		// kept to second precision in memory. Task ids are monotonic, providing a
		// deterministic oldest-first fallback for those ties.
		leftID, leftErr := strconv.ParseInt(queued[i].task.ID, 10, 64)
		rightID, rightErr := strconv.ParseInt(queued[j].task.ID, 10, 64)
		if leftErr == nil && rightErr == nil {
			return leftID < rightID
		}
		return queued[i].task.ID < queued[j].task.ID
	})
	ready := make([]*Task, 0, len(queued))
	for _, entry := range queued {
		if lifecycle := entry.task.lifecycleSnapshot(); !lifecycle.Paused && (!enabled || s.engine.ReadyFor(entry.task)) {
			ready = append(ready, entry.task)
		}
	}
	runningPriority, runningEndpoint := 0, 0
	for _, task := range s.m.List() {
		if !s.occupiesConcurrencySlot(task) {
			continue
		}
		if taskAdmissionLane(task) == db.TaskAdmissionEndpoint {
			runningEndpoint++
		} else {
			runningPriority++
		}
	}
	ordered := ready
	if enabled {
		ordered = taskAdmissionOrder(ready, limit, runningPriority, runningEndpoint)
	}
	for _, task := range ordered {
		lifecycle := task.lifecycleSnapshot()
		mode := lifecycle.QueueMode
		if mode != "bootstrap" && mode != "resume" {
			mode = s.resumeAdmissionMode(task)
		}
		if mode != "bootstrap" {
			mode = "resume"
		}
		if !s.engine.beginTaskOperation(task.ID) {
			continue
		}
		if err := s.m.ApplyTaskAdmission(task.ID, lifecycle.Status, lifecycle.Status, false, mode, false); err != nil {
			s.engine.decInflight(task.ID)
			continue
		}
		s.startAdmittedTask(task, mode)
		s.engine.decInflight(task.ID)
	}
}

// reviveTask 让一个已停下的任务重新跑起来:把终态(done/failed/timeout)拉回 running,
// 解除暂停,并(重)启动引擎循环 + 唤醒.已在 running 且未暂停的任务:只剩 Run 里的一次
// Notify,近乎无副作用.用于「主 agent set_goals 新增目标」和「重跑 blocked 意图」两处.
//
// 为什么必须显式复活:planner/worker 循环的终态门(engine.go)会吞掉普通 notify----光改
// 图 + Notify 唤不醒已判完成的任务;重启后终态任务的 goroutine 也可能已不在,故还要 Run.
func (s *Server) reviveTask(t *Task) {
	if t == nil {
		return
	}
	if _, err := s.admitTask(t, "resume"); err != nil {
		log.Printf("[revive] task %s recovery failed: %v", t.ID, err)
	}
}

// createGoals materializes the goal node(s) under the task root (rel objective).
// Decomposition is done ENTIRELY by the LLM (the project requires an LLM). There is
// no rule-based fallback splitter -- it only ever produced garbage (shredded URLs,
// meaningless 2-way splits). If the LLM yields nothing (an error), the raw task goal
// is used verbatim as a single goal so the task still has something to judge against.
// Returns the seeded specs so callers can emit activity records for them.
// emit, when non-nil, is forwarded to DecomposeGoals so LLM steps are visible in the UI.
func (s *Server) createGoals(ctx context.Context, t *Task, emit func(db.Activity)) []goalSpec {
	if t == nil {
		return nil
	}
	// Use the SAME LLM the task runs on (its pinned profile, else the active profile),
	// NOT agent.FromEnv() -- the LLM is configured via the UI (DB profile), not env vars,
	// so FromEnv returned empty and every task silently fell back to the crude rule
	// splitter (which shredded URLs / made meaningless 2-way splits).
	var specs []goalSpec
	var as *db.AssetStore
	if s.m != nil {
		as = s.m.Assets()
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	s.engine.BeginLLMCall(t.ID)
	goalRuntime := s.agentsForTask(t).runtime
	decomposed := agent.DecomposeGoalsWithProvider(ctx, goalRuntime, s.m.dir, t.Goal, t.Description, as, t.Store, taskID, goalRuntime.nonStreaming(), goalRuntime.maxTokens(), emit)
	s.engine.EndLLMCall(t.ID)
	for _, g := range decomposed {
		if strings.TrimSpace(g.Text) != "" {
			specs = append(specs, goalSpec{Text: g.Text, VulnClass: g.VulnClass})
		}
	}
	if len(specs) == 0 {
		// No decomposed goals (LLM error / no provider): use the raw task goal verbatim
		// as a single goal so the task still has something to judge against. This is the
		// only path that writes here -- decomposed goals are already persisted by the tool.
		if g := strings.TrimSpace(t.Goal); g != "" {
			log.Printf("[goals] task %s: LLM goal decomposition produced nothing, falling back to \"original goal as a single goal\"", t.ID)
			origin, _ := t.Store.OriginFactID()
			id, _ := t.Store.AddNode(db.KindGoal, map[string]any{"text": g}, 0, "open", "system", nil)
			if origin > 0 && id > 0 {
				_ = t.Store.Link(origin, db.RelSpawns, id) // goal descends from the task root (origin fact)
			}
			specs = []goalSpec{{Text: g}}
		}
	}
	return specs
}
