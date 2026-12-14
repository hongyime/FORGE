package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"forge/agent"
	"forge/agent/recipes"
	"forge/agent/rules"
	"forge/config"
	"forge/db"
	actool "forge/internal/norma/tool"
)

// skillsDirEnv overrides the seeded skills root (tests and packaged installs).
const skillsDirEnv = "FORGE_SKILLS_DIR"

// recipeStepOutputCap is the per-step output budget recorded on an activity row.
// The recipes runner already bounds its Result; this is the same bound for the
// activity detail copy.
const recipeStepOutputCap = recipes.MaxOutputBytes

// skillsDir resolves the repository/packaged skills root. Precedence:
//
//	FORGE_SKILLS_DIR (tests / explicit operator override)
//	<executable dir>/skills                (packaged install)
//	<module root>/skills                   (repo / go test)
//	<working dir>/skills                   (go run from the repo)
func skillsDir() string {
	if d := strings.TrimSpace(os.Getenv(skillsDirEnv)); d != "" {
		return d
	}
	var candidates []string
	if base := config.BaseDir(); base != "" && base != "." {
		candidates = append(candidates, filepath.Join(base, "skills"))
	}
	if dir, err := os.Getwd(); err == nil {
		for i := 0; i < 6; i++ {
			if st, statErr := os.Stat(filepath.Join(dir, "go.mod")); statErr == nil && !st.IsDir() {
				candidates = append(candidates, filepath.Join(dir, "skills"))
				break
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	candidates = append(candidates, filepath.Join("skills"))
	for _, c := range candidates {
		if st, statErr := os.Stat(c); statErr == nil && st.IsDir() {
			return c
		}
	}
	return ""
}

// recipeSet loads one skill's recipes. Tests replace it with a fixture loader.
func (e *Engine) recipeSet(skill string) (*recipes.Set, error) {
	if e.recipeSetFn != nil {
		return e.recipeSetFn(skill)
	}
	root := skillsDir()
	if root == "" {
		return nil, fmt.Errorf("skills root not found")
	}
	return recipes.LoadSkill(root, skill)
}

// recipeInvoker builds the tool invoker for one task. Tests replace it with a
// fake; production uses the same assembly agents use, behind the task's guard.
func (e *Engine) recipeInvoker(ctx context.Context, t *Task) (recipes.ToolInvoker, func()) {
	if e.recipeInvokerFn != nil {
		return e.recipeInvokerFn(ctx, t)
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	workDir := filepath.Join(e.m.dir, "recipes", t.ID)
	if err := os.MkdirAll(workDir, workspaceDirMode); err != nil {
		log.Printf("[recipe] task %s: run dir: %v", t.ID, err)
	}
	tsx := agent.NewToolSet(t.Store, "recipe")
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(false)
	if as := e.assets(); as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	base := append(tsx.WorkerTools(), actool.DefaultTools()...)
	cfg := actool.WebFetchConfig{}
	if e.m != nil {
		cfg.Proxy = e.m.ProxyAddr()
		cfg.CACert = e.m.ProxyCACert()
	}
	base = append(base, actool.NewWebFetch(cfg))
	tools, _, cleanup := agent.AugmentTools(ctx, "worker", base)
	byName := make(map[string]actool.CoreTool, len(tools))
	for _, tool := range tools {
		byName[strings.ToLower(tool.Name())] = tool
	}
	for alias, target := range map[string]string{"http": "WebFetch", "https": "WebFetch", "bash": "Bash"} {
		if tool, ok := byName[strings.ToLower(target)]; ok {
			byName[alias] = tool
		}
	}
	// One persona per task, seeded by task id so it is stable across resume, and
	// recorded once in evidence so the run is auditable (which identity FORGE
	// wore).
	personaIdx, persona := PersonaForTaskID(taskID)
	e.recordTaskPersona(t, personaIdx, persona)
	// When traffic capture is on, route proxy-capable tools (curl/nuclei/ffuf)
	// through the recording proxy so their upstream TLS gets the persona uTLS
	// ClientHello too (L2-2). Empty proxy addr (capture off) = header-only.
	var registerHostTarget func(host, target string)
	if e.m != nil {
		if addr := e.m.ProxyAddr(); addr != "" {
			persona = persona.withProxy(addr)
		}
		// Per-host persona TLS: registered as each command runs (see
		// registerCommandHosts), so concurrent tasks with different personas each
		// get their own upstream fingerprint instead of racing a single value.
		registerHostTarget = e.m.SetImpersonateTargetForHost
		// Keep the process-wide default in sync too, as the fallback for hosts
		// not yet registered (e.g. a FORGE-origin Go client dialing before any
		// recipe command named the host).
		e.m.SetImpersonateTarget(string(persona.TLSTarget))
	}
	return &recipeToolInvoker{tools: byName, guard: t.Guard, workDir: workDir, maxOutput: recipeStepOutputCap, behavior: newBehaviorProfile(), persona: persona, registerHostTarget: registerHostTarget}, cleanup
}

// recordTaskPersona writes the persona FORGE presents for this task to the
// activity log exactly once, so an evasion run is reproducible: the operator can
// see which persona, UA and language every tool request wore. No secrets.
func (e *Engine) recordTaskPersona(t *Task, idx int, p *HTTPProfile) {
	if t == nil || p == nil {
		return
	}
	meta, _ := json.Marshal(map[string]any{
		"persona_index":   idx,
		"ua":              p.UserAgent,
		"accept_language": p.AcceptLanguage,
		"tls_target":      string(p.TLSTarget),
	})
	e.emitActivity(t, db.Activity{
		Worker:   "system",
		Kind:     "persona",
		Summary:  fmt.Sprintf("HTTP persona %d (%s)", idx, p.TLSTarget),
		Metadata: meta,
	})
	// Fingerprint ledger: one row per task in autopilot_events so a run's
	// persona rotation is reproducible and auditable (L4-1).
	if e.m != nil {
		if tid, ok := taskIDInt(t); ok {
			e.m.recordPersonaTelemetry(tid, idx, p)
		}
	}
}

// tryRuleRecipe executes a skill action's matching recipe deterministically.
func (e *Engine) tryRuleRecipe(ctx context.Context, t *Task, rule rules.Rule, st rules.State, assets []*db.Asset) (bool, error) {
	handled, _, err := e.tryRuleRecipeStatus(ctx, t, rule, st, assets)
	return handled, err
}

// tryRuleRecipeStatus executes a matching recipe and reports whether all
// matching recipes were already terminal.
// It returns handled=true when the recipe layer took ownership of the rule
// (completed, handed off, or aborted). exhausted=true means every matching
// recipe was already applied, so the caller can try its next rule. handled=false
// means the caller should fall back to the pre-existing skill-intent path.
func (e *Engine) tryRuleRecipeStatus(ctx context.Context, t *Task, rule rules.Rule, st rules.State, assets []*db.Asset) (handled, exhausted bool, err error) {
	set, err := e.recipeSet(rule.Action.Skill)
	if err != nil {
		log.Printf("[recipe] task %s skill %s: %v (falling back to intent)", t.ID, rule.Action.Skill, err)
		return false, false, nil
	}
	multi := recipeMulti(rule)
	recipeState := recipes.State{GoalType: st.GoalType, AssetTypes: st.AssetTypes, PriorState: st.PriorState}
	if multi {
		recipeState.PriorState = append(recipeState.PriorState, e.monitoringTokensForTask(t)...)
	}
	rec, score, ok := ruleRecipe(set, rule, recipeState)
	if !ok {
		return false, false, nil
	}
	if multi {
		if next, nextScore, nextOK := e.nextUnappliedRecipe(t, rule.ID, set, recipeState); nextOK {
			rec, score = next, nextScore
		}
	}
	log.Printf("[recipe] task %s: %s score=%d", t.ID, rec.ID, score)
	if e.recipeAlreadyApplied(t, rule.ID, rec.ID) {
		return true, true, nil
	}
	inv, cleanup := e.recipeInvoker(ctx, t)
	defer cleanup()
	vars := recipeVars(t, rule, assets)
	vars["allow_log_tampering"] = config.AllowLogTampering()
	if recipeDeclaresVar(rec, cleanupUndoScriptVar) {
		vars[cleanupUndoScriptVar] = e.cleanupUndoScriptFor(t)
	}
	if recipeDeclaresVar(rec, "allow_destructive_data_ops") {
		vars["allow_destructive_data_ops"] = config.AllowDestructiveDataOps()
	}
	vars["allow_blob_probe"] = config.AllowBlobProbe()
	vars["allow_takeover_actions"] = config.AllowTakeoverActions()
	if recipeDeclaresVar(rec, "cloud_tamper_command") {
		vars["cloud_tamper_command"] = CloudTamperScript(logTamperingGate())
	}
	if recipeDeclaresVar(rec, "targets_file") {
		path, terr := e.recipeTargetsFile(t, assets)
		if terr != nil {
			log.Printf("[recipe] task %s targets file: %v", t.ID, terr)
		} else if path != "" {
			vars["targets_file"] = path
		}
	}
	// L2: hash-pinned pack gate immediately before dispatch. A deny falls
	// back to the pre-existing skill-intent path (no recipe tool calls).
	if root := skillsDir(); root != "" {
		if idx, ierr := recipes.BuildPackIndex(recipes.DirForSkill(root, rule.Action.Skill), nil); ierr != nil {
			log.Printf("[recipe] task %s skill %s pack index: %v (falling back to intent)", t.ID, rule.Action.Skill, ierr)
			return false, false, nil
		} else {
			evidence := append(append([]string(nil), st.PriorState...), e.monitoringTokensForTask(t)...)
			if gerr := idx.Check(rec.ID, st.GoalType, "", evidence, packRecipeTimeout(rec)); gerr != nil {
				log.Printf("[recipe] task %s skill %s recipe %s gate denied: %v (falling back to intent)", t.ID, rule.Action.Skill, rec.ID, gerr)
				return false, false, nil
			}
		}
	}
	res, runErr := recipes.RunWithTransport(ctx, inv, recipeTargetTransport{inv: inv}, rec, vars)
	for _, step := range res.Steps {
		e.recordRecipeStep(t, rule, rec, step)
		e.recordRecipeInverses(t, rule, rec, step)
	}
	e.recordRecipeTripwire(t, rec, res, assets)
	e.recordCleanupResidual(t, rec, res)
	e.recordMonitorObservation(t, rec, res.Steps)
	status := "completed"
	var intentID int64
	if runErr != nil {
		status = "aborted"
	}
	if res.Handoff {
		status = "handoff"
		id, err := e.enqueueRecipeHandoff(t, rule, rec, res, assets)
		if err != nil {
			status, runErr = "aborted", err
		} else {
			intentID = id
		}
	}
	e.recordRecipeDecision(t, rule, rec, res, runErr, status, intentID, score)
	if runErr != nil {
		log.Printf("[recipe] task %s skill %s recipe %s aborted: %v", t.ID, rule.Action.Skill, rec.ID, runErr)
	}
	return true, false, nil
}

// ruleRecipe picks the recipe a skill rule dispatches. A rule that names a
// recipe id in params.purpose gets exactly that recipe; otherwise the recipe
// layer falls back to matching the derived state, as before.
func ruleRecipe(set *recipes.Set, rule rules.Rule, st recipes.State) (recipes.Recipe, int, bool) {
	purpose, _ := rule.Action.Params["purpose"].(string)
	if purpose = strings.TrimSpace(purpose); purpose != "" {
		for _, rec := range set.Recipes() {
			if rec.ID == purpose {
				score, _ := rec.Score(st)
				return rec, score, true
			}
		}
	}
	return set.MatchBest(st)
}

func packRecipeTimeout(r recipes.Recipe) int {
	max := 0
	for _, s := range r.Steps {
		if s.TimeoutSeconds > max {
			max = s.TimeoutSeconds
		}
	}
	return max
}

func recipeDeclaresVar(r recipes.Recipe, name string) bool {
	for _, v := range r.Vars {
		if v == name {
			return true
		}
	}
	return false
}

// recipeTargetsFile writes the task's URL-bearing assets, one per line, into the
// task's recipe working directory. Paths are absolute so the recipe step does not
// depend on the invoker's working directory.
func (e *Engine) recipeTargetsFile(t *Task, assets []*db.Asset) (string, error) {
	if e == nil || e.m == nil || t == nil {
		return "", nil
	}
	seen := map[string]bool{}
	var lines []string
	for _, a := range assets {
		if a == nil {
			continue
		}
		target := strings.TrimSpace(a.URL)
		if target == "" {
			target = recipeAssetHost(a)
		}
		if target == "" || seen[target] {
			continue
		}
		seen[target] = true
		lines = append(lines, target)
	}
	if len(lines) == 0 {
		return "", nil
	}
	dir := filepath.Join(e.m.dir, "recipes", t.ID)
	if err := os.MkdirAll(dir, workspaceDirMode); err != nil {
		return "", fmt.Errorf("targets dir: %w", err)
	}
	path := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("targets file: %w", err)
	}
	return path, nil
}

func (e *Engine) enqueueRecipeHandoff(t *Task, rule rules.Rule, rec recipes.Recipe, res recipes.Result, assets []*db.Asset) (int64, error) {
	extra := map[string]any{
		"decision_source":    "rule",
		"rule_id":            rule.ID,
		"recipe_id":          rec.ID,
		"recipe_status":      "handoff",
		"handoff":            true,
		"handoff_step_index": res.StepIndex,
		"handoff_reason":     res.HandoffReason,
		"llm_calls":          0,
		"action": map[string]any{
			"kind":   "skill",
			"name":   rule.Action.Skill,
			"params": rule.Action.Params,
		},
	}
	summary := boundRecipeText(fmt.Sprintf("Recipe %s handed off at step %d: %s", rec.ID, res.StepIndex+1, res.HandoffReason), 400)
	id, err := e.enqueueHandoffIntent(t, summary, ruleAnchors(rule, assets), extra, "rule", rec.Noise)
	if err != nil {
		return 0, err
	}
	log.Printf("[recipe] task %s rule %s recipe %s handoff -> intent #%d (LLM allowed from here)", t.ID, rule.ID, rec.ID, id)
	return id, nil
}

// enqueueHandoffIntent is the shared frontier admission for a deterministic
// handoff. Rule recipes and the typed ladder differ only in the provenance
// payload they attach.
func (e *Engine) enqueueHandoffIntent(t *Task, summary string, assetIDs []int64, extra map[string]any, origin string, noise int) (int64, error) {
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return 0, fmt.Errorf("invalid task id %q", t.ID)
	}
	if extra == nil {
		extra = map[string]any{}
	}
	extra["noise"] = clampLadderNoise(noise)
	return agent.EnqueueIntent(agent.IntentRequest{
		Store: t.Store, Assets: e.assets(), TaskID: taskID,
		Summary: summary, AssetIDs: assetIDs,
		Priority: ruleIntentPriority, Extra: extra, Origin: origin,
	})
}
