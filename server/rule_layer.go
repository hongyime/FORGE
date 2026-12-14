package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"forge/agent"
	"forge/agent/rules"
	"forge/config"
	"forge/db"
)

// rulesDirEnv overrides the seeded rule directory (tests and packaged installs).
const rulesDirEnv = "FORGE_RULES_DIR"

// ruleIntentPriority is the frontier priority of a deterministic recon intent.
// Rule priority orders rules against each other; it is not an intent priority.
const ruleIntentPriority = 8

// rulesDir resolves the seeded rule directory. Precedence:
//
//	FORGE_RULES_DIR (tests / explicit operator override)
//	<executable dir>/rules, <executable dir>/agent/rules  (packaged install)
//	<module root>/agent/rules                            (repo / go test)
//	<working dir>/agent/rules                            (go run from the repo)
func rulesDir() string {
	if d := strings.TrimSpace(os.Getenv(rulesDirEnv)); d != "" {
		return d
	}
	var candidates []string
	if base := config.BaseDir(); base != "" && base != "." {
		candidates = append(candidates,
			filepath.Join(base, "rules"),
			filepath.Join(base, "agent", "rules"))
	}
	dir, err := os.Getwd()
	if err == nil {
		for i := 0; i < 6; i++ {
			if st, statErr := os.Stat(filepath.Join(dir, "go.mod")); statErr == nil && !st.IsDir() {
				candidates = append(candidates, filepath.Join(dir, "agent", "rules"))
				break
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	candidates = append(candidates, filepath.Join("agent", "rules"))
	for _, c := range candidates {
		if st, statErr := os.Stat(c); statErr == nil && st.IsDir() {
			return c
		}
	}
	return ""
}

// tryRuleIntent evaluates the deterministic rule layer for one planner round.
// It runs on an idle frontier for an unprompted round or ordinary worker
// completion/discovery. Interactive or unknown triggers retain planner context.
// Each rule is applied at most once per task (deduped by the intent payload's
// rule_id), so a spent match never loops indefinitely.
func (e *Engine) tryRuleIntent(ctx context.Context, t *Task, triggers []agent.TriggerEvent) (bool, error) {
	if e.ruleSet == nil || t == nil || t.Store == nil || !routineRuleTriggers(triggers) {
		return false, nil
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return false, nil
	}
	active, err := t.Store.HasActiveIntent()
	if err != nil {
		return false, err
	}
	if active {
		return false, nil
	}
	assets, err := e.taskAssets(taskID)
	if err != nil {
		return false, err
	}
	authorized := false
	if e.m != nil && e.m.pg != nil {
		authorized, err = e.m.pg.HasApproval(taskID, db.ApprovalTargetAuthorization)
		if err != nil {
			return false, fmt.Errorf("rule layer: %w", err)
		}
	}
	hasFindings := false
	if findings, ferr := t.Store.ListByKind(db.KindFinding, 1); ferr == nil {
		hasFindings = len(findings) > 0
	}
	facts, ferr := t.Store.ListByKind(db.KindFact, 500)
	if ferr != nil {
		return false, fmt.Errorf("rule layer: read facts: %w", ferr)
	}
	st := ruleStateWithFacts(t.Goal, assets, authorized, hasFindings, facts)
	intents, err := t.Store.ListByKind(db.KindIntent, 1000)
	if err != nil {
		return false, err
	}
	// H2: one pinned disposition per evaluation. A precise deny beats any
	// broad allow and never falls through to the planner; only a miss may
	// reserve planner budget downstream.
	disp := DecideRules(e.ruleSet, st, t.Goal)
	incRunMetric("rule_disposition:" + disp.Disposition)
	if disp.Disposition == "denied" {
		log.Printf("[rules] task %s rule %s denied (pinned disposition); planner not consulted", t.ID, disp.RuleID)
		meta, _ := json.Marshal(map[string]any{
			"decision_source": "rule",
			"rule_id":         disp.RuleID,
			"disposition":     "denied",
			"ruleset_sha256":  disp.RulesetSHA256,
			"input_sha256":    disp.InputSHA256,
		})
		e.emitActivity(t, db.Activity{Worker: "planner", Kind: "decision",
			Summary:  fmt.Sprintf("Deterministic deny rule %s matched; no intent queued and planner not consulted", disp.RuleID),
			Metadata: meta})
		return true, nil
	}
	for _, match := range matchingRules(e.ruleSet, st) {
		rule, score := match.rule, match.score
		log.Printf("[rules] task %s matched %s score=%d", t.ID, rule.ID, score)
		if rule.Action.Kind() == "goal" {
			id, gerr := e.mintRuleGoal(t, rule)
			if gerr != nil {
				return false, gerr
			}
			if id == 0 {
				continue // this goal rule already minted its goal; try the next match
			}
			meta, _ := json.Marshal(map[string]any{
				"decision_source": "rule",
				"rule_id":         rule.ID,
				"node_kind":       db.KindGoal,
			})
			e.emitActivity(t, db.Activity{Worker: "planner", Kind: "decision", NodeID: &id,
				Summary:  fmt.Sprintf("Deterministic goal rule %s matched; goal #%d minted without an LLM call", rule.ID, id),
				Metadata: meta})
			log.Printf("[rules] task %s rule %s matched -> goal #%d (no planner LLM call)", t.ID, rule.ID, id)
			t.Notify()
			return true, nil
		}
		// A skill action is executed as a deterministic recipe when that skill
		// declares one matching the same state. No recipe match (or a load error)
		// falls through to the pre-existing intent path unchanged.
		if rule.Action.Kind() == "skill" {
			handled, exhausted, rerr := e.tryRuleRecipeStatus(ctx, t, rule, st, assets)
			if rerr != nil {
				log.Printf("[rules] task %s recipe %s: %v", t.ID, rule.Action.Skill, rerr)
			}
			if handled && !exhausted {
				return true, nil
			}
			if exhausted {
				continue // every matching recipe already reached a terminal state
			}
		}
		if ruleAlreadyApplied(intents, rule.ID) {
			continue
		}
		anchors := ruleAnchors(rule, assets)
		capability := rule.Action.Kind() + ":" + rule.Action.Name()
		env := &IntentEnvelope{
			Version:         1,
			TaskRef:         fmt.Sprintf("task:%d", taskID),
			IntentRef:       fmt.Sprintf("pending:%s:%d", rule.ID, taskID),
			Source:          "rule",
			RuleID:          rule.ID,
			TargetRefSHA256: TargetRefHash(taskID, anchors),
			Capability:      capability,
			Args:            stringifyEnvelopeParams(rule.Action.Params),
			EvidenceRefs:    []string{"rule:" + rule.ID},
			IdempotencyKey:  fmt.Sprintf("rule-intent:%d:%s", taskID, rule.ID),
		}
		decision, reason, envHash, envRaw := ValidateIntentEnvelope(env, EnvelopePolicy{
			Capabilities: map[string]bool{capability: true},
			TaskRef:      env.TaskRef,
		})
		if e.m != nil && e.m.pg != nil {
			_ = e.m.pg.RecordIntentEnvelope(ctx, "", env.IntentRef, envHash, envRaw, decision, reason)
		}
		if decision != "allow" {
			log.Printf("[rules] task %s rule %s envelope denied (%s); intent not queued", t.ID, rule.ID, reason)
			continue
		}
		extra := map[string]any{
			"decision_source":        "rule",
			"rule_id":                rule.ID,
			"intent_envelope":        json.RawMessage(envRaw),
			"intent_envelope_sha256": envHash,
			"action": map[string]any{
				"kind":   rule.Action.Kind(),
				"name":   rule.Action.Name(),
				"params": rule.Action.Params,
			},
		}
		id, err := agent.EnqueueIntent(agent.IntentRequest{
			Store: t.Store, Assets: e.assets(), TaskID: taskID,
			Summary: rule.IntentSummary(), AssetIDs: anchors,
			Priority: ruleIntentPriority, Extra: extra, Origin: "rule",
		})
		if err != nil {
			return false, err
		}
		log.Printf("[rules] task %s rule %s matched -> intent #%d (no planner LLM call)", t.ID, rule.ID, id)
		e.recordDecision(t, planDecision{Source: "rule", RuleID: rule.ID, IntentID: id, Score: score})
		return true, nil
	}
	return false, nil
}

// routineRuleTriggers keeps deterministic post-worker rounds bounded while
// preserving planner context for every interactive or unrecognized event.
func routineRuleTriggers(triggers []agent.TriggerEvent) bool {
	for _, trigger := range triggers {
		switch strings.ToLower(strings.TrimSpace(trigger.Kind)) {
		case "done", "finding":
		default:
			return false
		}
	}
	return true
}

type scoredRule struct {
	rule  rules.Rule
	score int
}

// matchingRules returns all matching rules in the same score order as
// MatchBest, allowing spent rules to yield to the next deterministic action.
func matchingRules(set *rules.Set, st rules.State) []scoredRule {
	if set == nil {
		return nil
	}
	var matches []scoredRule
	for _, rule := range set.Rules() {
		if score, ok := rule.Score(st); ok {
			matches = append(matches, scoredRule{rule: rule, score: score})
		}
	}
	sort.SliceStable(matches, func(i, j int) bool { return matches[i].score > matches[j].score })
	return matches
}

// mintRuleGoal creates the open goal a goal rule declares, linked to the task
// root. Returns 0 when this rule already minted its goal for the task, so the
// rule fires at most once per task.
func (e *Engine) mintRuleGoal(t *Task, rule rules.Rule) (int64, error) {
	text := strings.TrimSpace(rule.Action.Goal)
	if text == "" {
		return 0, fmt.Errorf("rule %s: empty goal text", rule.ID)
	}
	goals, err := t.Store.ListByKind(db.KindGoal, 1000)
	if err != nil {
		return 0, err
	}
	for _, n := range goals {
		if n == nil {
			continue
		}
		var payload struct {
			RuleID string `json:"rule_id"`
		}
		if json.Unmarshal(n.Payload, &payload) == nil && payload.RuleID == rule.ID {
			return 0, nil
		}
	}
	id, err := t.Store.AddNode(db.KindGoal, map[string]any{
		"text":            text,
		"decision_source": "rule",
		"rule_id":         rule.ID,
	}, 0, "open", "rule", nil)
	if err != nil {
		return 0, err
	}
	if origin, _ := t.Store.OriginFactID(); origin > 0 && id > 0 {
		if err := t.Store.Link(origin, db.RelSpawns, id); err != nil {
			log.Printf("[rules] task %s: link goal #%d to root: %v", t.ID, id, err)
		}
	}
	return id, nil
}

func (e *Engine) assets() *db.AssetStore {
	if e.m == nil {
		return nil
	}
	return e.m.Assets()
}

func (e *Engine) taskAssets(taskID int64) ([]*db.Asset, error) {
	as := e.assets()
	if as == nil {
		return nil, nil
	}
	return as.QueryByTask(taskID, "", 500, 0)
}

func ruleAlreadyApplied(intents []*db.Node, ruleID string) bool {
	for _, n := range intents {
		if n == nil {
			continue
		}
		var payload struct {
			RuleID string `json:"rule_id"`
		}
		if json.Unmarshal(n.Payload, &payload) == nil && payload.RuleID == ruleID {
			return true
		}
	}
	return false
}

// Egress-derived prior-state tokens. The egress_probe fact is the only source.
// "unknown" is an explicit absence token because the matcher has no negation, so
// a rule can tell "not probed yet" from "probed and filtered".
const (
	priorEgressProbed      = "egress-probed"
	priorEgressOpen        = "egress-open"
	priorEgressFiltered    = "egress-filtered"
	priorEgressUnknown     = "egress-unknown"
	priorInternalReachable = "internal-reachable"
	priorShellModeReverse  = "shell-mode-reverse"
	priorShellModeBind     = "shell-mode-bind"
	priorShellModeNone     = "shell-mode-none"
	priorShellModeActive   = "shell-mode-active"
)

// ruleState derives the machine-checkable match state for a task. Prior-state
// tokens are the observations the graph already holds, plus the authorization
// token only when the operator has explicitly granted it. goal_type comes from
// the pure keyword classifier in the rules package.
func ruleState(goal string, assets []*db.Asset, authorized, hasFindings bool) rules.State {
	return ruleStateWithFacts(goal, assets, authorized, hasFindings, nil)
}

// ruleStateWithFacts is ruleState plus the egress/shell-mode tokens derived from
// the task's recorded facts.
func ruleStateWithFacts(goal string, assets []*db.Asset, authorized, hasFindings bool, facts []*db.Node) rules.State {
	st := rules.State{GoalType: rules.ClassifyGoal(goal)}
	types := map[string]bool{}
	prior := map[string]bool{}
	services := map[string]bool{}
	ports := map[string]bool{}
	if authorized {
		prior["target-authorization-confirmed"] = true
	}
	if hasFindings {
		prior["has_findings"] = true
	}
	for _, a := range assets {
		if a == nil {
			continue
		}
		typ := strings.ToLower(strings.TrimSpace(a.Type))
		if typ != "" {
			types[typ] = true
			prior["has_"+typ] = true
		}
		for _, s := range assetServices(a) {
			services[s] = true
		}
		for _, p := range assetPorts(a) {
			ports[p] = true
		}
		switch typ {
		case "service":
			if a.URL != "" {
				prior["has_url"] = true
			}
		case "endpoint":
			prior["has_url"] = true
		case "ip":
			if len(a.BoundDomains) == 0 {
				prior["ip_without_domain"] = true
			}
		case "subdomain":
			if !assetHasAddress(a) {
				prior["domain_without_ip"] = true
			}
		}
	}
	if len(assets) > 0 {
		prior["has_assets"] = true
	}
	egressPriorState(facts, prior)
	osPriorState(facts, assets, prior)
	cloudProviderPriorState(facts, assets, authorized, prior, services)
	cloudPrivescPriorState(facts, authorized, prior)
	for typ := range types {
		st.AssetTypes = append(st.AssetTypes, typ)
	}
	for s := range services {
		st.Services = append(st.Services, s)
	}
	for p := range ports {
		st.Ports = append(st.Ports, p)
	}
	for state := range prior {
		st.PriorState = append(st.PriorState, state)
	}
	sort.Strings(st.AssetTypes)
	sort.Strings(st.Services)
	sort.Strings(st.Ports)
	sort.Strings(st.PriorState)
	return st
}

// assetServices lists the service names an asset records: a service asset names
// its service directly, an IP asset carries one service per scanned open port.
func assetServices(a *db.Asset) []string {
	var out []string
	add := func(v string) {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	switch strings.ToLower(strings.TrimSpace(a.Type)) {
	case "service":
		add(a.ServiceName)
		add(a.ServiceType)
	case "ip":
		for _, row := range a.OpenPorts {
			if name, ok := row["service"].(string); ok {
				add(name)
			}
		}
	}
	return out
}

// assetPorts lists the ports an asset records as decimal text, so a rule's
// `port` selector compares exactly and a rule for one port never fires on
// another.
func assetPorts(a *db.Asset) []string {
	var out []string
	add := func(n int) {
		if n > 0 && n <= 65535 {
			out = append(out, strconv.Itoa(n))
		}
	}
	switch strings.ToLower(strings.TrimSpace(a.Type)) {
	case "service":
		if a.Port != nil {
			add(*a.Port)
		}
	case "ip":
		for _, row := range a.OpenPorts {
			switch p := row["port"].(type) {
			case float64:
				add(int(p))
			case int:
				add(p)
			case int64:
				add(int(p))
			case string:
				if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil {
					add(n)
				}
			}
		}
	}
	return out
}

// egressPriorState derives the egress and shell-mode tokens from the newest
// recorded egress fact. With no such fact the explicit "unknown" token is set,
// so a rule can distinguish "not probed yet" from "probed and filtered" without
// negation support in the matcher.
func egressPriorState(facts []*db.Node, prior map[string]bool) {
	for _, n := range facts {
		if n == nil {
			continue
		}
		var p struct {
			Egress            string `json:"egress"`
			Mode              string `json:"mode"`
			InternalReachable bool   `json:"internal_reachable"`
		}
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		egress := strings.ToLower(strings.TrimSpace(p.Egress))
		if egress != EgressOpen && egress != EgressFiltered {
			continue
		}
		prior[priorEgressProbed] = true
		prior["egress-"+egress] = true
		if p.InternalReachable {
			prior[priorInternalReachable] = true
		}
		mode := strings.ToLower(strings.TrimSpace(p.Mode))
		if mode == "" {
			mode = SelectTunnelMode(egress, p.InternalReachable)
		}
		switch mode {
		case TunnelModeReverse:
			prior[priorShellModeReverse] = true
			prior[priorShellModeActive] = true
		case TunnelModeBind:
			prior[priorShellModeBind] = true
			prior[priorShellModeActive] = true
		default:
			prior[priorShellModeNone] = true
		}
		return // newest first: the latest verdict wins
	}
	prior[priorEgressUnknown] = true
	prior[priorShellModeNone] = true
}

// Platform tokens the privesc dispatch rule matches on. They are derived here
// (not in the rules package) so the rule schema stays unchanged.
const (
	priorOSWindows = "os-windows"
	priorOSLinux   = "os-linux"
)

// osPriorState derives the platform token from the evidence a task already
// holds. An explicit os/os_family/platform/operating_system/kernel fact or
// asset field wins; asset technologies and Windows-only service ports are the
// fallback. A Linux token is never inferred from SSH alone: port 22 does not
// identify the platform. Windows wins a conflicting signal because a
// Windows-only service (SMB/RDP/WinRM) is stronger evidence than a vendor hint.
func osPriorState(facts []*db.Node, assets []*db.Asset, prior map[string]bool) {
	windows, linux := false, false
	consider := func(text string) {
		switch osTokenFromText(text) {
		case priorOSWindows:
			windows = true
		case priorOSLinux:
			linux = true
		}
	}
	for _, n := range facts {
		if n == nil {
			continue
		}
		var p map[string]any
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		for _, key := range []string{"os", "os_family", "platform", "operating_system", "kernel"} {
			if v, ok := p[key].(string); ok {
				consider(v)
			}
		}
	}
	for _, a := range assets {
		if a == nil {
			continue
		}
		for _, key := range []string{"os", "os_family", "platform", "operating_system"} {
			if v, ok := a.Extra[key].(string); ok {
				consider(v)
			}
		}
		for _, tech := range a.Technologies {
			consider(tech)
		}
		switch strings.ToLower(strings.TrimSpace(a.Type)) {
		case "service":
			if windowsServices[strings.ToLower(strings.TrimSpace(a.ServiceName))] ||
				windowsServices[strings.ToLower(strings.TrimSpace(a.ServiceType))] {
				windows = true
			}
			if a.Port != nil && windowsPorts[strconv.Itoa(*a.Port)] {
				windows = true
			}
		case "ip":
			for _, row := range a.OpenPorts {
				if port, ok := privescAssetPort(row); ok && windowsPorts[port] {
					windows = true
				}
				if name, ok := row["service"].(string); ok && windowsServices[strings.ToLower(strings.TrimSpace(name))] {
					windows = true
				}
			}
		}
	}
	if windows {
		prior[priorOSWindows] = true
		return
	}
	if linux {
		prior[priorOSLinux] = true
	}
}

// windowsPorts are the ports that only a Windows host normally exposes.
var windowsPorts = map[string]bool{
	"135": true, "139": true, "445": true, "3389": true, "5985": true, "5986": true,
}

// windowsServices are the service names nmap records for those ports.
var windowsServices = map[string]bool{
	"smb": true, "microsoft-ds": true, "netbios-ssn": true, "msrpc": true,
	"ms-wbt-server": true, "rdp": true, "winrm": true, "wsman": true,
}

// privescAssetPort renders one open-port row's port as decimal text.
func privescAssetPort(row map[string]any) (string, bool) {
	switch p := row["port"].(type) {
	case float64:
		return strconv.Itoa(int(p)), true
	case int:
		return strconv.Itoa(p), true
	case int64:
		return strconv.Itoa(int(p)), true
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil {
			return strconv.Itoa(n), true
		}
	}
	return "", false
}

// osTokenFromText maps a platform string to the dispatch token. Unknown text
// yields "" rather than guessing.
func osTokenFromText(text string) string {
	v := strings.ToLower(strings.TrimSpace(text))
	switch {
	case v == "":
		return ""
	case strings.Contains(v, "windows"), strings.Contains(v, "win32"), strings.Contains(v, "win64"):
		return priorOSWindows
	case strings.Contains(v, "linux"), strings.Contains(v, "ubuntu"), strings.Contains(v, "debian"),
		strings.Contains(v, "centos"), strings.Contains(v, "rhel"), strings.Contains(v, "red hat"),
		strings.Contains(v, "alpine"), strings.Contains(v, "kali"):
		return priorOSLinux
	}
	return ""
}

// assetHasAddress reports whether a domain asset already carries an address: a
// populated ip field or an A/AAAA record value. Only subdomain assets are
// consulted -- a root_domain row never carries the address itself, so treating
// it as "domain without IP" would fire the correlation rule on every domain
// task even after its children resolved.
func assetHasAddress(a *db.Asset) bool {
	if a.IP != "" {
		return true
	}
	for _, v := range a.RecordValue {
		if net.ParseIP(strings.TrimSpace(v)) != nil {
			return true
		}
	}
	return false
}

// ruleAnchors limits the intent's asset anchors to the scope the rule matched
// on, so a web rule never anchors an unrelated IP and vice versa. A wildcard
// asset_type prefers URL-bearing assets when the state has any.
func ruleAnchors(rule rules.Rule, assets []*db.Asset) []int64 {
	want := strings.ToLower(strings.TrimSpace(rule.Match.AssetType))
	wildcard := want == "" || want == rules.Wildcard
	collect := func(requireURL bool) []int64 {
		var ids []int64
		for _, a := range assets {
			if a == nil || a.ID <= 0 {
				continue
			}
			if !wildcard && !strings.EqualFold(a.Type, want) {
				continue
			}
			if requireURL && a.URL == "" {
				continue
			}
			ids = append(ids, a.ID)
			if len(ids) >= 50 {
				break
			}
		}
		return ids
	}
	if ids := collect(wildcard); len(ids) > 0 {
		return ids
	}
	return collect(false)
}

// planDecision is one planner-round provenance record.
type planDecision struct {
	Source   string
	RuleID   string
	IntentID int64
	Score    int
}

// recordDecision writes one machine-readable decision row. The metadata is the
// stable contract (decision_source / rule_id); the summary is for humans.
func (e *Engine) recordDecision(t *Task, d planDecision) {
	meta := map[string]any{"decision_source": d.Source}
	summary := "No deterministic rule matched; the planner decides"
	if d.RuleID != "" {
		meta["rule_id"] = d.RuleID
		meta["decision_score"] = d.Score
		summary = fmt.Sprintf("Deterministic rule %s matched; intent #%d queued without an LLM call", d.RuleID, d.IntentID)
	}
	raw, _ := json.Marshal(meta)
	act := db.Activity{Worker: "planner", Kind: "decision", Summary: summary, Metadata: raw}
	if d.IntentID > 0 {
		act.NodeID = &d.IntentID
	}
	e.emitActivity(t, act)
}
