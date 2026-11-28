// Package agent implements the deterministic-first phase state machine.
//
// The phase state machine orchestrates task execution through defined phases,
// running recipes deterministically and only invoking the LLM at checkpoints
// or when a recipe explicitly requests it (needs_llm: true).
//
// Phase progression:
//
//	InitialRecon -> Enum -> Exploit -> Post -> Report
//	    v            v        v       v       v
//	 [det. recipes] [det.]   [LLM]   [det.]  [LLM]
//	    v            v        v       v       v
//	 checkpoint   checkpoint  ...   checkpoint  final
//
// Auto-looping: After each phase completes, the machine evaluates findings
// and either advances to the next phase or re-runs the current phase with
// new recipes matched against the updated state.
package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"forge/agent/recipes"
)

// anyFieldMatches is OR semantics with wildcard support.
func anyFieldMatches(patterns []string, values []string) bool {
	for _, p := range patterns {
		if p == "*" {
			return true
		}
	}
	if len(patterns) == 0 {
		return true
	}
	for _, p := range patterns {
		for _, v := range values {
			if strings.EqualFold(strings.TrimSpace(p), strings.TrimSpace(v)) {
				return true
			}
		}
	}
	return false
}

// allFieldsMatch is AND semantics; a wildcard entry is satisfied by definition.
func allFieldsMatch(patterns, values []string) bool {
	for _, p := range patterns {
		if p == "*" {
			continue
		}
		found := false
		for _, v := range values {
			if strings.EqualFold(strings.TrimSpace(p), strings.TrimSpace(v)) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// TaskPhase represents the current execution phase of a task.
type TaskPhase int

const (
	// PhaseInitialRecon runs all matching recon recipes with zero LLM calls.
	// Recipes with goal_type: recon are matched and executed in order.
	// Auto-loops until no new recon recipes match the current state.
	PhaseInitialRecon TaskPhase = iota

	// PhaseEnum runs enumeration recipes after recon completes.
	// Recipes with goal_type: enum are matched and executed.
	// May loop multiple times based on findings from each pass.
	PhaseEnum

	// PhaseExploit is the first LLM-required phase.
	// The planner decides which exploit to run based on enum findings.
	// Exploit recipes are selected by the LLM, not auto-matched.
	PhaseExploit

	// PhasePost runs post-exploitation recipes after a successful exploit.
	// Recipes with goal_type: post are matched and executed.
	PhasePost

	// PhaseReport generates the final report with one LLM call.
	PhaseReport

	// PhaseComplete means the task is finished.
	PhaseComplete
)

// String returns the human-readable phase name.
func (p TaskPhase) String() string {
	switch p {
	case PhaseInitialRecon:
		return "initial-recon"
	case PhaseEnum:
		return "enum"
	case PhaseExploit:
		return "exploit"
	case PhasePost:
		return "post"
	case PhaseReport:
		return "report"
	case PhaseComplete:
		return "complete"
	default:
		return fmt.Sprintf("unknown(%d)", p)
	}
}

// MarshalJSON implements json.Marshaler for TaskPhase.
func (p TaskPhase) MarshalJSON() ([]byte, error) {
	return json.Marshal(p.String())
}

// MITRETacticForPhase maps a TaskPhase to its canonical MITRE ATT&CK tactical category.
func MITRETacticForPhase(p TaskPhase) string {
	switch p {
	case PhaseInitialRecon:
		return "reconnaissance"
	case PhaseEnum:
		return "discovery"
	case PhaseExploit:
		return "initial-access"
	case PhasePost:
		return "privilege-escalation"
	case PhaseReport:
		return "collection"
	case PhaseComplete:
		return "impact"
	default:
		return "general"
	}
}

// PhaseConfig configures phase behavior.
type PhaseConfig struct {
	// MaxLoops is the maximum number of auto-loops per phase (0 = unlimited, default 5).
	MaxLoops int

	// MaxPivots is the maximum number of times exploit phase can pivot back to enum (default 2).
	MaxPivots int

	// CheckpointEveryNRecipes forces an LLM checkpoint after N recipes (0 = only on needs_llm).
	CheckpointEveryN int

	// MinFindingsForCheckpoint is the minimum findings before checkpointing (0 = immediate).
	MinFindingsForCheckpoint int

	// LLMEnabled controls whether LLM checkpoints are allowed.
	LLMEnabled bool
}

// DefaultPhaseConfig returns the default configuration.
func DefaultPhaseConfig() PhaseConfig {
	return PhaseConfig{
		MaxLoops:                  5,
		MaxPivots:                 2,
		CheckpointEveryN:          0, // Only on needs_llm
		MinFindingsForCheckpoint:  0,
		LLMEnabled:                true,
	}
}

// PhaseState tracks the execution state within a phase.
type PhaseState struct {
	Phase         TaskPhase   `json:"phase"`
	LoopCount     int         `json:"loop_count"`
	PivotCount    int         `json:"pivot_count"`
	RecipesRun    []string    `json:"recipes_run"`
	FindingsCount int         `json:"findings_count"`
	LLMCalls      int         `json:"llm_calls"`
	LastRecipeID  string      `json:"last_recipe_id"`
	LastHandoff   bool        `json:"last_handoff"`
	StartedAt     time.Time   `json:"started_at"`
	UpdatedAt     time.Time   `json:"updated_at"`
}

// StateSnapshot is the complete state for recipe matching.
type StateSnapshot struct {
	GoalType   string   `json:"goal_type"`
	AssetTypes []string `json:"asset_types"`
	PriorState []string `json:"prior_state"`
	Findings   []string `json:"findings"`
}

// PhaseMachine orchestrates deterministic-first task execution.
type PhaseMachine struct {
	mu sync.RWMutex

	state    PhaseState
	config   PhaseConfig
	vars     map[string]any
	findings []Finding

	// recipeSet is the loaded recipe collection.
	recipeSet *recipes.Set

	// invoker executes tool calls.
	invoker recipes.ToolInvoker

	// transport executes commands on the target.
	transport recipes.TargetTransport

	// onCheckpoint is called when an LLM checkpoint is reached.
	// It returns the planner's decision: continue, change phase, or stop.
	onCheckpoint func(ctx context.Context, state PhaseState, findings []Finding) (CheckpointDecision, error)

	// onRecipeComplete is called after each recipe completes.
	onRecipeComplete func(recipeID string, result recipes.Result)

	// onTargetDiscovered is called when a recipe yields new target observables.
	onTargetDiscovered func(target, kind string)
}

// Finding represents a discovered fact from recipe execution.
type Finding struct {
	Type        string    `json:"type"`
	Subject     string    `json:"subject"`
	Evidence    string    `json:"evidence"`
	Confidence  string    `json:"confidence"` // observed, inferred
	Source      string    `json:"source"`     // recipe_id
	DiscoveredAt time.Time `json:"discovered_at"`
}

// CheckpointDecision is the planner's response at an LLM checkpoint.
type CheckpointDecision struct {
	Action      string     `json:"action"`       // continue, advance, stop
	NextPhase   TaskPhase  `json:"next_phase"`   // if advance
	NextRecipe  string     `json:"next_recipe"`  // if continue with specific recipe
	Objective   string     `json:"objective"`    // for the next phase/recipe
	SkipToPhase TaskPhase  `json:"skip_to_phase"` // jump directly to this phase
}

// NewPhaseMachine creates a new phase machine.
func NewPhaseMachine(recipeSet *recipes.Set, invoker recipes.ToolInvoker, transport recipes.TargetTransport, config PhaseConfig) *PhaseMachine {
	return &PhaseMachine{
		state: PhaseState{
			Phase:     PhaseInitialRecon,
			StartedAt: time.Now(),
			UpdatedAt: time.Now(),
		},
		config:    config,
		recipeSet: recipeSet,
		invoker:   invoker,
		transport: transport,
		vars:      make(map[string]any),
		findings:  make([]Finding, 0),
	}
}

// SetVars sets the substitution variables for recipe execution.
func (m *PhaseMachine) SetVars(vars map[string]any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.vars = vars
}

// SetOnCheckpoint sets the checkpoint callback.
func (m *PhaseMachine) SetOnCheckpoint(fn func(ctx context.Context, state PhaseState, findings []Finding) (CheckpointDecision, error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onCheckpoint = fn
}

// SetOnRecipeComplete sets the per-recipe completion callback.
func (m *PhaseMachine) SetOnRecipeComplete(fn func(recipeID string, result recipes.Result)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onRecipeComplete = fn
}

// SetOnTargetDiscovered sets the callback for newly discovered targets.
func (m *PhaseMachine) SetOnTargetDiscovered(fn func(target, kind string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onTargetDiscovered = fn
}

// hasFootholdOrCredentials checks if findings contain an established foothold or credentials.
func (m *PhaseMachine) hasFootholdOrCredentials() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, f := range m.findings {
		t := strings.ToLower(f.Type)
		if t == "foothold" || t == "credential" || t == "shell" || t == "vulnerability" || t == "exploit" {
			return true
		}
	}
	return false
}

// State returns the current phase state (thread-safe).
func (m *PhaseMachine) State() PhaseState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.state
}

// Findings returns all discovered findings (thread-safe).
func (m *PhaseMachine) Findings() []Finding {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]Finding(nil), m.findings...)
}

// Run executes the phase machine until completion or error.
// It auto-loops through phases, running recipes deterministically
// and only invoking the LLM at checkpoints.
func (m *PhaseMachine) Run(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		done, err := m.runPhase(ctx)
		if err != nil {
			return err
		}
		if done {
			return nil
		}
	}
}

// runPhase executes one phase iteration, returns (done, error).
func (m *PhaseMachine) runPhase(ctx context.Context) (bool, error) {
	m.mu.Lock()
	phase := m.state.Phase
	m.mu.Unlock()

	switch phase {
	case PhaseInitialRecon, PhaseEnum, PhasePost:
		return m.runDeterministicPhase(ctx, phase)
	case PhaseExploit:
		return m.runExploitPhase(ctx)
	case PhaseReport:
		return m.runReportPhase(ctx)
	case PhaseComplete:
		return true, nil
	default:
		return false, fmt.Errorf("unknown phase: %d", phase)
	}
}

// runDeterministicPhase runs a fully deterministic phase (recon, enum, post).
// It auto-loops until no new recipes match or max loops is reached.
func (m *PhaseMachine) runDeterministicPhase(ctx context.Context, phase TaskPhase) (bool, error) {
	goalType := phaseToGoalType(phase)

	for {
		m.mu.Lock()
		loopCount := m.state.LoopCount
		if m.config.MaxLoops > 0 && loopCount >= m.config.MaxLoops {
			m.mu.Unlock()
			// Advance to next phase
			return m.advancePhase(ctx)
		}
		m.mu.Unlock()

		// Match recipes for current state
		recipes := m.matchRecipes(goalType)
		if len(recipes) == 0 {
			// No more recipes match, advance phase
			return m.advancePhase(ctx)
		}

		// Run all matched recipes
		anyRan := false
		for _, r := range recipes {
			select {
			case <-ctx.Done():
				return false, ctx.Err()
			default:
			}

			// Skip already-run recipes in this phase
			if m.recipeAlreadyRun(r.ID) {
				continue
			}

			anyRan = true
			result, err := m.runRecipe(ctx, r)
			if err != nil {
				return false, err
			}

			// Check for handoff
			if result.Handoff {
				decision, err := m.handleCheckpoint(ctx, result)
				if err != nil {
					return false, err
				}
				if decision.Action == "stop" {
					return true, nil
				}
				if decision.Action == "advance" {
					if decision.SkipToPhase > 0 {
						return m.advanceToPhase(ctx, decision.SkipToPhase)
					}
					return m.advancePhase(ctx)
				}
				// Continue with next recipe
			}
		}

		// No recipes ran this loop, advance
		if !anyRan {
			return m.advancePhase(ctx)
		}

		// Increment loop counter
		m.mu.Lock()
		m.state.LoopCount++
		m.state.UpdatedAt = time.Now()
		m.mu.Unlock()
	}
}

// runExploitPhase runs the exploit phase with LLM decision-making.
func (m *PhaseMachine) runExploitPhase(ctx context.Context) (bool, error) {
	if !m.config.LLMEnabled {
		// Skip exploit phase if LLM is disabled
		return m.advancePhase(ctx)
	}

	// This is the first LLM-required checkpoint
	decision, err := m.handleCheckpoint(ctx, recipes.Result{Handoff: true, HandoffReason: "exploit-phase-start"})
	if err != nil {
		return false, err
	}

	switch decision.Action {
	case "stop":
		return true, nil
	case "advance":
		// Guard against empty fallthrough: if we have zero footholds or credentials,
		// do not blindly advance to Post (which would do nothing). Hill-climb fallbacks or pivot.
		if !m.hasFootholdOrCredentials() {
			// Tier 1-3 Hill-Climbing Fallback: Try next un-run exploit recipe
			exploitRecipes := m.matchRecipes("exploit")
			for _, r := range exploitRecipes {
				if !m.recipeAlreadyRun(r.ID) {
					_, err := m.runRecipe(ctx, r)
					return false, err
				}
			}

			// Staged Pivots before giving up:
			m.mu.Lock()
			pivots := m.state.PivotCount
			if pivots < m.config.MaxPivots {
				m.state.PivotCount++
				pivotNum := m.state.PivotCount
				if m.vars == nil {
					m.vars = make(map[string]any)
				}
				if pivotNum == 1 {
					// Pivot 1: Deep Web & API Fuzzing
					m.vars["enum_scope"] = "deep_web_api_fuzzing"
				} else if pivotNum == 2 {
					// Pivot 2: Full TCP 1-65535 & UDP Discovery
					m.vars["enum_scope"] = "full_port_range"
				}
				m.mu.Unlock()
				return m.advanceToPhase(ctx, PhaseEnum)
			}
			m.mu.Unlock()
		}

		if decision.SkipToPhase > 0 {
			return m.advanceToPhase(ctx, decision.SkipToPhase)
		}
		return m.advancePhase(ctx)
	case "continue":
		// Run the specified recipe
		if decision.NextRecipe != "" {
			r := m.getRecipe(decision.NextRecipe)
			if r == nil {
				return false, fmt.Errorf("recipe not found: %s", decision.NextRecipe)
			}
			_, err := m.runRecipe(ctx, *r)
			return false, err
		}
		if decision.SkipToPhase > 0 {
			return m.advanceToPhase(ctx, decision.SkipToPhase)
		}
		return m.advancePhase(ctx)
	default:
		if decision.SkipToPhase > 0 {
			return m.advanceToPhase(ctx, decision.SkipToPhase)
		}
		return m.advancePhase(ctx)
	}
}

// runReportPhase generates the final report.
func (m *PhaseMachine) runReportPhase(ctx context.Context) (bool, error) {
	if m.onCheckpoint != nil {
		_, err := m.onCheckpoint(ctx, m.state, m.findings)
		if err != nil {
			return false, err
		}
	}

	m.mu.Lock()
	m.state.Phase = PhaseComplete
	m.state.UpdatedAt = time.Now()
	m.mu.Unlock()

	return true, nil
}

// advancePhase moves to the next phase.
func (m *PhaseMachine) advancePhase(ctx context.Context) (bool, error) {
	m.mu.Lock()
	next := m.state.Phase + 1
	m.mu.Unlock()
	return m.advanceToPhase(ctx, next)
}

// advanceToPhase moves directly to the target phase.
func (m *PhaseMachine) advanceToPhase(ctx context.Context, target TaskPhase) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if target > PhaseReport {
		target = PhaseReport
	}

	m.state.Phase = target
	m.state.LoopCount = 0
	m.state.RecipesRun = nil // Reset for new phase
	m.state.UpdatedAt = time.Now()

	return false, nil
}

// matchRecipes returns all recipes matching the current state.
func (m *PhaseMachine) matchRecipes(goalType string) []recipes.Recipe {
	if m.recipeSet == nil {
		return nil
	}

	m.mu.RLock()
	state := recipes.State{
		GoalType:   goalType,
		AssetTypes: getStringSlice(m.vars, "asset_types"),
		PriorState: m.buildPriorStateLocked(),
	}
	m.mu.RUnlock()

	var matched []recipes.Recipe
	for _, r := range m.recipeSet.Recipes() {
		// Use recipeMatches logic inline
		goalMatch := anyFieldMatches(r.Match.GoalType, []string{state.GoalType})
		assetMatch := anyFieldMatches(r.Match.AssetType, state.AssetTypes)
		priorMatch := allFieldsMatch(r.Match.PriorState, state.PriorState)
		if goalMatch && assetMatch && priorMatch {
			matched = append(matched, r)
		}
	}

	// Sort by ID for deterministic ordering
	sort.Slice(matched, func(i, j int) bool {
		return matched[i].ID < matched[j].ID
	})

	return matched
}

// buildPriorStateLocked constructs the prior_state list from current findings.
// Caller must hold m.mu RLock or Lock.
func (m *PhaseMachine) buildPriorStateLocked() []string {
	state := []string{"target-authorization-confirmed"}

	// Add OS state
	for _, f := range m.findings {
		if f.Type == "os" {
			if strings.Contains(strings.ToLower(f.Subject), "windows") {
				state = append(state, "os-windows")
			} else if strings.Contains(strings.ToLower(f.Subject), "linux") {
				state = append(state, "os-linux")
			}
		}
		if f.Type == "foothold" {
			state = append(state, "foothold-established")
		}
		if f.Type == "credential" {
			state = append(state, "credentials-obtained")
		}
	}

	return state
}

// recipeAlreadyRun checks if a recipe has been run in the current phase.
func (m *PhaseMachine) recipeAlreadyRun(id string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, rid := range m.state.RecipesRun {
		if rid == id {
			return true
		}
	}
	return false
}

// runRecipe executes a single recipe.
func (m *PhaseMachine) runRecipe(ctx context.Context, r recipes.Recipe) (recipes.Result, error) {
	m.mu.Lock()
	vars := make(map[string]any)
	for k, v := range m.vars {
		vars[k] = v
	}
	m.mu.Unlock()

	result, err := recipes.RunWithTransport(ctx, m.invoker, m.transport, r, vars)

	m.mu.Lock()
	m.state.RecipesRun = append(m.state.RecipesRun, r.ID)
	m.state.LastRecipeID = r.ID
	m.state.LastHandoff = result.Handoff
	m.state.LLMCalls += result.LLMCalls
	m.state.UpdatedAt = time.Now()

	// Extract findings from result
	for _, step := range result.Steps {
		if step.OK && step.Output != "" {
			// Parse output for findings (simplified - real impl would be smarter)
			f := Finding{
				Type:         "observation",
				Subject:      r.ID,
				Evidence:     truncate(step.Output, 500),
				Confidence:   "observed",
				Source:       r.ID,
				DiscoveredAt: time.Now(),
			}
			m.findings = append(m.findings, f)
			m.state.FindingsCount++
		}
	}
	targetCb := m.onTargetDiscovered
	m.mu.Unlock()

	if targetCb != nil {
		for _, step := range result.Steps {
			if step.OK && step.Output != "" {
				for _, line := range strings.Split(step.Output, "\n") {
					line = strings.TrimSpace(line)
					if strings.Contains(line, ".") && !strings.Contains(line, " ") {
						targetCb(line, "domain")
					}
				}
			}
		}
	}

	if m.onRecipeComplete != nil {
		m.onRecipeComplete(r.ID, result)
	}

	return result, err
}

// handleCheckpoint processes an LLM checkpoint.
func (m *PhaseMachine) handleCheckpoint(ctx context.Context, result recipes.Result) (CheckpointDecision, error) {
	if m.onCheckpoint == nil {
		// No checkpoint handler, advance phase
		return CheckpointDecision{Action: "advance"}, nil
	}

	m.mu.RLock()
	state := m.state
	findings := m.findings
	m.mu.RUnlock()

	m.mu.Lock()
	m.state.LLMCalls++
	m.mu.Unlock()

	return m.onCheckpoint(ctx, state, findings)
}

// getRecipe retrieves a recipe by ID.
func (m *PhaseMachine) getRecipe(id string) *recipes.Recipe {
	if m.recipeSet == nil {
		return nil
	}
	for _, r := range m.recipeSet.Recipes() {
		if r.ID == id {
			return &r
		}
	}
	return nil
}

// phaseToGoalType maps a phase to its matching goal_type.
func phaseToGoalType(phase TaskPhase) string {
	switch phase {
	case PhaseInitialRecon:
		return "recon"
	case PhaseEnum:
		return "enum"
	case PhaseExploit:
		return "exploit"
	case PhasePost:
		return "post"
	default:
		return ""
	}
}

// getStringSlice extracts a string slice from vars.
func getStringSlice(vars map[string]any, key string) []string {
	v, ok := vars[key]
	if !ok {
		return nil
	}
	switch val := v.(type) {
	case []string:
		return val
	case string:
		return []string{val}
	default:
		return nil
	}
}

// truncate truncates a string to maxLen.
func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
