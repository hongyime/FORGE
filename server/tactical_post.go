package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"forge/agent/recipes"
	"forge/db"
)

// tacticalOrder is the persisted post-exploitation contract. Evidence closure
// is the exfiltrate state plus the manifest sealed after the final report.
var tacticalOrder = []string{"evade", "privesc", "persist", "pivot", "exfiltrate"}

func (s *Server) iterationNumber(t *Task) int {
	if it := s.activeIteration(t); it != nil && it.Iteration > 0 {
		return it.Iteration
	}
	return 1
}

func (s *Server) markTacticalSkipped(t *Task, taskID int64, reason string) error {
	iteration := s.iterationNumber(t)
	for _, state := range tacticalOrder {
		if err := s.saveTactical(taskID, iteration, state, "skipped", reason, nil, nil, []string{reason}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) saveTactical(taskID int64, iteration int, state, status, reason string, input, output map[string]any, evidence []string) error {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return nil
	}
	in, err := json.Marshal(input)
	if err != nil {
		return err
	}
	out, err := json.Marshal(output)
	if err != nil {
		return err
	}
	if reason != "" && output != nil {
		output["reason"] = reason
		out, err = json.Marshal(output)
		if err != nil {
			return err
		}
	}
	attempts := 0
	if status == "done" || status == "skipped" || status == "active" {
		attempts = 1
	}
	return s.m.PG().SaveTacticalState(db.TacticalState{
		TaskID: taskID, Iteration: iteration, State: state, Status: status,
		Attempts: attempts, Input: in, Output: out, Evidence: evidence,
	})
}

func (s *Server) tacticalStatus(taskID int64, iteration int, state string) string {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return ""
	}
	rows, err := s.m.PG().LoadTacticalStates(taskID, iteration)
	if err != nil {
		return ""
	}
	for _, row := range rows {
		if row.State == state {
			return row.Status
		}
	}
	return ""
}

func (s *Server) runTacticalPost(ctx context.Context, t *Task, kind string, taskID int64, facts []*db.Node, assets []*db.Asset, sat map[string]bool) ([]string, error) {
	iteration := s.iterationNumber(t)
	goal := s.ladderGoal(t)
	vars := typedPostVars(t, kind, goal, assets, facts)
	anchors := typedReconAnchors(assets)
	var evidence []string
	var discovered []string
	for _, state := range tacticalOrder {
		if err := ctx.Err(); err != nil {
			return evidence, err
		}
		status := s.tacticalStatus(taskID, iteration, state)
		if status == "done" || status == "skipped" {
			evidence = append(evidence, fmt.Sprintf("tactical %s %s", state, status))
			continue
		}
		input := map[string]any{"target": goal, "kind": kind, "os": typedHostOSFromSat(sat)}
		if err := s.saveTactical(taskID, iteration, state, "active", "", input, map[string]any{}, nil); err != nil {
			return evidence, err
		}
		ev, output, executed, err := s.runTacticalState(ctx, t, taskID, state, vars, sat, anchors, &discovered)
		evidence = append(evidence, ev...)
		if err != nil {
			return evidence, err
		}
		termStatus, termReason := tacticalTerminalStatus(state, executed, output)
		if err := s.saveTactical(taskID, iteration, state, termStatus, termReason, input, output, ev); err != nil {
			return evidence, err
		}
	}
	if len(discovered) > 0 {
		s.notePivotHosts(t, discovered)
		if err := s.enqueueHarvestedCandidates(t, taskID, goal); err != nil {
			return evidence, err
		}
		if s.tryEnumerateReentry(taskID, "pivot") {
			evidence = append(evidence, "pivot reenter enumerate")
			return evidence, reenterResult("pivot")
		}
	}
	return evidence, nil
}

// runTacticalState runs one post state and returns its evidence lines, output
// map, and executed, the number of recipe steps that actually ran "ok". Evade
// records a posture only and never runs a step, so it returns 0 and the terminal
// status is derived from proxy_active instead.
func (s *Server) runTacticalState(ctx context.Context, t *Task, taskID int64, state string, vars map[string]any, sat map[string]bool, anchors []int64, discovered *[]string) ([]string, map[string]any, int, error) {
	switch state {
	case "evade":
		out := evasionPosture(s.proxyAddr(), personaTLS(t))
		line := fmt.Sprintf("evade proxy_active=%t utls_guaranteed=%t firefox_guaranteed=%t tls_target=%s",
			out["proxy_active"], out["utls_guaranteed"], out["firefox_guaranteed"], out["tls_target"])
		return []string{line}, out, 0, nil
	case "privesc":
		ev, executed, err := s.runTypedPostPacks(ctx, t, taskID, []string{"privesc-recipes", "lolbins-recipes"}, vars, sat, anchors, discovered)
		return ev, map[string]any{"os": typedHostOSFromSat(sat)}, executed, err
	case "persist":
		ev, executed, err := s.runTypedPostPacks(ctx, t, taskID, []string{"persistence-recipes"}, vars, sat, anchors, discovered)
		if err != nil {
			return ev, nil, executed, err
		}
		samlEv, samlOut := s.maybeForgeSAML(t, taskID)
		ev = append(ev, samlEv...)
		// A forged SAML assertion counts as one executed step; not-run and
		// skipped do not.
		if v, _ := samlOut["saml"].(string); v == "forged" {
			executed++
		}
		return ev, samlOut, executed, nil
	case "pivot":
		ev, executed, err := s.runTypedPostPacks(ctx, t, taskID, []string{"lateral-recipes-ad"}, vars, sat, anchors, discovered)
		if err != nil {
			return ev, nil, executed, err
		}
		extra := s.authorizedPivotHosts(t, taskID)
		if discovered != nil {
			*discovered = append(*discovered, extra...)
		}
		return ev, map[string]any{"hosts": extra}, executed, nil
	case "exfiltrate":
		ev, executed, err := s.runTypedPostPacks(ctx, t, taskID, []string{"exfil-recipes", "chain-recipes"}, vars, sat, anchors, discovered)
		if err != nil {
			return ev, nil, executed, err
		}
		// Sealing the evidence manifest is not a recipe step and does not count.
		n, sealErr := s.sealTaskEvidence(t, taskID)
		if sealErr != nil {
			return ev, nil, executed, sealErr
		}
		ev = append(ev, fmt.Sprintf("evidence sealed entries=%d", n))
		return ev, map[string]any{"sealed": true, "entries": n}, executed, nil
	default:
		return nil, nil, 0, fmt.Errorf("tactical state %s is unknown", state)
	}
}

// tacticalTerminalStatus decides the single terminal status a post state is
// saved with. Evade is skipped with reason header-only when the proxy is off
// (a header-only posture and the status line are not executed steps); with the
// proxy on it is done. Every other state is skipped with a non-empty reason when
// no recipe step ran, and done once at least one step ran.
func tacticalTerminalStatus(state string, executed int, output map[string]any) (status, reason string) {
	if state == "evade" {
		if active, _ := output["proxy_active"].(bool); !active {
			return "skipped", "header-only"
		}
		return "done", ""
	}
	if executed == 0 {
		return "skipped", "no executed steps"
	}
	return "done", ""
}

func (s *Server) proxyAddr() string {
	if s == nil || s.m == nil {
		return ""
	}
	return s.m.ProxyAddr()
}

func personaTLS(t *Task) TLSTarget {
	if t == nil {
		return ""
	}
	_, persona := PersonaForTaskID(typedReconTaskID(t))
	if persona == nil {
		return ""
	}
	return persona.TLSTarget
}

// evasionPosture records the transport that will actually be used. Firefox and
// uTLS are guaranteed only when capture supplies a proxy. Header-only mode must
// not claim either.
func evasionPosture(proxy string, tls TLSTarget) map[string]any {
	proxy = strings.TrimSpace(proxy)
	active := proxy != ""
	return map[string]any{
		"proxy_active":       active,
		"tls_target":         string(tls),
		"utls_guaranteed":    active && tls != "",
		"firefox_guaranteed": active && tls == TLSFirefox,
		"transport":          evasionTransport(active),
	}
}

func evasionTransport(proxyActive bool) string {
	if proxyActive {
		return "proxy"
	}
	return "header-only"
}

func typedHostOS(facts []*db.Node) string {
	for _, n := range facts {
		if n == nil {
			continue
		}
		var payload map[string]any
		if json.Unmarshal(n.Payload, &payload) != nil {
			continue
		}
		for _, key := range []string{"os", "os_family", "platform"} {
			v, _ := payload[key].(string)
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "windows", "win":
				return "windows"
			case "linux", "unix":
				return "linux"
			}
		}
		for _, key := range []string{"preconditions", "tags"} {
			values, _ := payload[key].([]any)
			for _, item := range values {
				name, _ := item.(string)
				switch strings.ToLower(strings.TrimSpace(name)) {
				case "os-windows":
					return "windows"
				case "os-linux":
					return "linux"
				}
			}
		}
	}
	return ""
}

func typedHostOSFromSat(sat map[string]bool) string {
	if sat["os-windows"] {
		return "windows"
	}
	if sat["os-linux"] {
		return "linux"
	}
	return ""
}

func recipeOS(rec recipes.Recipe) string {
	for _, p := range rec.Preconditions {
		switch strings.ToLower(strings.TrimSpace(p)) {
		case "os-linux":
			return "linux"
		case "os-windows":
			return "windows"
		}
	}
	id := strings.ToLower(rec.ID)
	switch {
	case strings.HasPrefix(id, "gtfobins-"), strings.HasPrefix(id, "linux-"):
		return "linux"
	case strings.HasPrefix(id, "win-"), strings.HasPrefix(id, "lolbin-"):
		return "windows"
	default:
		return ""
	}
}

// tacticalRecipeAllowed keeps non-privesc packs on their existing precondition
// gate. Privesc and LOLBins are selected by OS before any file-order cap.
func tacticalRecipeAllowed(skill, hostOS string, rec recipes.Recipe) bool {
	if skill != "privesc-recipes" && skill != "lolbins-recipes" {
		return true
	}
	want := recipeOS(rec)
	if hostOS == "" {
		return want == ""
	}
	return want == hostOS
}

func selectOSRecipes(list []recipes.Recipe, hostOS string) []recipes.Recipe {
	var out []recipes.Recipe
	for _, rec := range list {
		skill := "privesc-recipes"
		if strings.HasPrefix(rec.ID, "lolbin-") {
			skill = "lolbins-recipes"
		}
		if tacticalRecipeAllowed(skill, hostOS, rec) {
			out = append(out, rec)
		}
	}
	if len(out) > tacticalRecipeBound {
		out = out[:tacticalRecipeBound]
	}
	return out
}

func validatedCommand(facts []*db.Node) string {
	for _, n := range facts {
		if n == nil {
			continue
		}
		var payload map[string]any
		if json.Unmarshal(n.Payload, &payload) != nil {
			continue
		}
		cmd, _ := payload["validated_command"].(string)
		cmd = strings.TrimSpace(cmd)
		if cmd == "" || looksSecret(cmd) {
			continue
		}
		return cmd
	}
	return ""
}

func looksSecret(line string) bool {
	lower := strings.ToLower(line)
	if strings.Contains(lower, "password") || strings.Contains(lower, "secret") || strings.Contains(lower, "begin ") {
		return true
	}
	return len(line) > 240
}

func noteTacticProduces(t *Task, sat map[string]bool, rec recipes.Recipe, res recipes.Result) []string {
	for _, p := range rec.Produces {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		sat[p] = true
		if p == "foothold" || p == "code-exec" {
			sat["foothold"] = true
			sat["code-exec"] = true
		}
		if p == "creds" || p == "persistence" {
			sat[p] = true
		}
	}
	var hosts []string
	for _, step := range res.Steps {
		h, routes, handle := parseTacticLines(step.Output)
		hosts = append(hosts, h...)
		if handle != "" {
			sat["creds"] = true
			sat["credential-handle-present"] = true
			sat["domain-credential-handle-present"] = true
			if t != nil && t.Store != nil {
				_, _ = t.Store.AddNode(db.KindFact, map[string]any{
					"kind": credFactKind, "credential_handle": handle, "source": rec.ID,
					"summary": "credential handle", "llm_calls": 0,
				}, 4, "confirmed", "recipe", nil)
			}
		}
		if len(routes) > 0 && t != nil && t.Store != nil {
			_, _ = t.Store.AddNode(db.KindFact, map[string]any{
				"kind": "internal-route", "routes": routes, "source": rec.ID, "llm_calls": 0,
			}, 4, "confirmed", "recipe", nil)
		}
	}
	return hosts
}

func parseTacticLines(output string) (hosts, routes []string, handle string) {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || looksSecret(line) {
			continue
		}
		if v, ok := strings.CutPrefix(line, "host="); ok && normalizeLadderHost(v) != "" {
			hosts = append(hosts, normalizeLadderHost(v))
		}
		if v, ok := strings.CutPrefix(line, "route="); ok && v != "" {
			routes = append(routes, v)
		}
		if v, ok := strings.CutPrefix(line, "credential_handle="); ok && v != "" && !looksSecret(v) {
			handle = v
		}
	}
	return hosts, routes, handle
}

func (s *Server) notePivotHosts(t *Task, hosts []string) {
	if t == nil || t.Store == nil || len(hosts) == 0 {
		return
	}
	_, _ = t.Store.AddNode(db.KindFact, map[string]any{
		"kind": "pivot-host", "hosts": hosts, "llm_calls": 0,
	}, 4, "confirmed", "recipe", nil)
}

func (s *Server) authorizedPivotHosts(t *Task, taskID int64) []string {
	if t == nil || t.Store == nil || s == nil || s.m == nil || s.m.PG() == nil {
		return nil
	}
	ok, err := s.m.PG().HasApproval(taskID, db.ApprovalCredentialAccess)
	if err != nil || !ok {
		return nil
	}
	facts, err := t.Store.ListByKind(db.KindFact, 500)
	if err != nil {
		return nil
	}
	var hosts []string
	for _, n := range facts {
		var payload map[string]any
		if n == nil || json.Unmarshal(n.Payload, &payload) != nil {
			continue
		}
		src, _ := payload["source"].(string)
		kind, _ := payload["kind"].(string)
		if !strings.EqualFold(src, "bloodhound") && kind != "internal-route" {
			continue
		}
		for _, c := range candidatesFromHostPayload(payload, "pivot") {
			hosts = append(hosts, c.Target)
		}
	}
	return hosts
}

func (s *Server) maybeForgeSAML(t *Task, taskID int64) ([]string, map[string]any) {
	out := map[string]any{"saml": "not-run"}
	if t == nil || t.Store == nil || s == nil || s.m == nil || s.m.PG() == nil {
		return []string{"saml skipped: no task"}, out
	}
	ok, err := s.m.PG().HasApproval(taskID, db.ApprovalCredentialAccess)
	if err != nil || !ok {
		out["saml"] = "skipped"
		out["reason"] = "credential_access approval required"
		return []string{"saml skipped: credential_access approval required"}, out
	}
	facts, err := t.Store.ListByKind(db.KindFact, 500)
	if err != nil {
		return []string{"saml skipped: facts"}, out
	}
	issuer := factString(facts, "saml_issuer")
	subject := factString(facts, "saml_subject")
	audience := factString(facts, "saml_audience")
	if issuer == "" || subject == "" || audience == "" {
		out["saml"] = "skipped"
		out["reason"] = "typed inputs missing"
		return []string{"saml skipped: typed inputs missing"}, out
	}
	result, err := samlForge(&SAMLRequest{
		Action: "forge", Issuer: issuer, Subject: subject, Audience: audience,
		SigningKey: factString(facts, "saml_signing_key"),
	}, nil)
	if err != nil {
		return []string{"saml error"}, out
	}
	var parsed SAMLResult
	if json.Unmarshal([]byte(result.Flatten()), &parsed) != nil || parsed.ForgedToken == "" {
		return []string{"saml error"}, out
	}
	sum := sha256.Sum256([]byte(parsed.ForgedToken))
	digest := hex.EncodeToString(sum[:])
	_, _ = t.Store.AddNode(db.KindFact, map[string]any{
		"kind": "saml-assertion", "sha256": digest, "bytes": len(parsed.ForgedToken),
		"issuer_set": true, "llm_calls": 0,
	}, 4, "confirmed", "recipe", nil)
	out["saml"] = "forged"
	out["sha256"] = digest
	out["bytes"] = len(parsed.ForgedToken)
	return []string{"saml forged sha256=" + digest}, out
}

func factString(facts []*db.Node, key string) string {
	for _, n := range facts {
		if n == nil {
			continue
		}
		var payload map[string]any
		if json.Unmarshal(n.Payload, &payload) != nil {
			continue
		}
		if v, _ := payload[key].(string); strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// sealTaskEvidence writes a handle manifest. It does not copy raw artefacts.
func (s *Server) sealTaskEvidence(t *Task, taskID int64) (int, error) {
	if s == nil || s.m == nil || s.m.PG() == nil || t == nil {
		return 0, nil
	}
	iteration := s.iterationNumber(t)
	type entry struct {
		Kind  string `json:"kind"`
		ID    int64  `json:"id,omitempty"`
		Label string `json:"label"`
	}
	var entries []entry
	if t.Store != nil {
		if findings, err := t.Store.ListByKind(db.KindFinding, 200); err == nil {
			for _, n := range findings {
				if n != nil {
					entries = append(entries, entry{Kind: "finding", ID: n.ID, Label: "finding"})
				}
			}
		}
		if facts, err := t.Store.ListByKind(db.KindFact, 200); err == nil {
			for _, n := range facts {
				if n == nil {
					continue
				}
				var payload map[string]any
				if json.Unmarshal(n.Payload, &payload) != nil {
					continue
				}
				kind, _ := payload["kind"].(string)
				switch kind {
				case "recon-contract", credFactKind, "pivot-host", "internal-route", "saml-assertion":
					entries = append(entries, entry{Kind: kind, ID: n.ID, Label: kind})
				}
			}
		}
	}
	entries = append(entries, entry{Kind: "report", Label: "report.md"}, entry{Kind: "report", Label: "report.html"})
	raw, err := json.Marshal(entries)
	if err != nil {
		return 0, err
	}
	if err := s.m.PG().SealEvidenceManifest(db.EvidenceManifest{
		TaskID: taskID, Iteration: iteration, Sealed: true, Entries: raw,
	}); err != nil {
		return 0, err
	}
	return len(entries), nil
}

func (s *Server) queueSealedArchive(t *Task, taskID int64, iteration int) {
	if s == nil || s.m == nil || s.m.PG() == nil || t == nil {
		return
	}
	if iteration <= 0 {
		iteration = 1
	}
	manifest, err := s.m.PG().LoadEvidenceManifest(taskID, iteration)
	if err != nil || manifest == nil || !manifest.Sealed {
		return
	}
	item, err := s.m.PG().QueueTaskArchive(taskID)
	if err != nil {
		s.recordAttempt(taskID, "evidence", "archive", "skipped", "queue_archive_failed")
		return
	}
	manifest.ArchiveID = item.ID
	manifest.Sealed = true
	_ = s.m.PG().SealEvidenceManifest(*manifest)
}
