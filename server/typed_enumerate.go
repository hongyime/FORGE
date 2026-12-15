package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"forge/agent/recipes"
	"forge/db"
	"forge/server/banner"
)

const (
	typedEnumServiceSkill      = "service-enum-recipes"
	typedEnumWebSkill          = "web-discovery-recipes"
	typedEnumNucleiSkill       = "nuclei-recipes"
	typedEnumServiceRecipe     = "port-service-enum"
	typedEnumFingerprintRecipe = "http-fingerprint"
	typedEnumNucleiRecipe      = "nuclei-service-cve"
	typedEnumMaxPorts          = 32
	typedEnumMaxNuclei         = 16
)

// typedOpenPort is one open port learned from recon. It is deliberately plain
// data so the branch decision stays deterministic and testable without a shell.
type typedOpenPort struct {
	Port     int
	Protocol string
	Service  string
	Banner   string
}

func (p typedOpenPort) key() string {
	return fmt.Sprintf("%s/%d", p.Protocol, p.Port)
}

// runTypedEnumerate is the deterministic enumerate phase. It branches only on
// recon facts (open/closed ports): per open port a bounded service/banner pass,
// then the web fingerprint only for 80/443, then nuclei CVE candidates on the
// enumerated banners. No LLM is called and no port means zero findings.
func (s *Server) runTypedEnumerate(ctx context.Context, t *Task, kind string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	taskID := typedReconTaskID(t)
	facts, err := t.Store.ListByKind(db.KindFact, 500)
	if err != nil {
		return nil, fmt.Errorf("typed enumerate: read facts: %w", err)
	}
	assets, err := s.engine.taskAssets(taskID)
	if err != nil {
		return nil, fmt.Errorf("typed enumerate: read assets: %w", err)
	}
	ports := typedReconOpenPorts(facts, assets)
	if len(ports) > typedEnumMaxPorts {
		ports = ports[:typedEnumMaxPorts]
	}
	if len(ports) == 0 {
		s.recordTypedEnumDecision(t, "completed", 0, 0, 0, "no_open_ports")
		return []string{"enumerate: 0 open ports in recon facts; ladder complete with zero findings"}, nil
	}

	inv, cleanup := s.engine.recipeInvoker(ctx, t)
	defer cleanup()
	if inv == nil {
		return nil, fmt.Errorf("typed enumerate: recipe invoker unavailable")
	}
	host := typedEnumHost(s.ladderGoal(t))
	anchors := typedReconAnchors(assets)
	evidence := make([]string, 0, len(ports)*2)
	banners := map[string]string{}
	serviceAssets := map[string]int64{}
	var firstErr error
	recordErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	serviceRec, err := s.typedEnumRecipe(typedEnumServiceSkill, typedEnumServiceRecipe)
	if err != nil {
		return nil, err
	}
	for _, p := range ports {
		s.recordTypedEnumStepStart(t, serviceRec, map[string]any{"port": p.Port, "protocol": p.Protocol})
		res, step, errText := typedEnumRunRecipe(ctx, inv, serviceRec, map[string]any{
			"host": host, "port": p.Port, "task_id": t.ID,
		})
		out := step.Output
		service, banner := typedNmapServiceLine(out, p.Port)
		if p.Service == "" {
			p.Service = service
		}
		if p.Banner == "" {
			p.Banner = banner
		}
		status := typedEnumStepStatus(step)
		missing := ""
		if name, ok := recipes.BinaryMissingName(step); ok && !res.Handoff {
			missing, status = name, "skipped"
		}
		if res.Handoff {
			status = "handoff"
			recordErr(s.typedEnumHandoff(t, serviceRec, res, anchors))
		}
		fields := map[string]any{
			"port": p.Port, "protocol": p.Protocol, "service": p.Service,
		}
		if missing != "" {
			fields["binary_missing"] = missing
			fields["reason"] = "binary_missing: " + missing
		}
		recordErr(s.recordTypedEnumStep(t, serviceRec.ID, step.Tool, fields, status, out, errText, serviceRec.Noise, anchors))
		banners[p.key()] = p.Banner
		if step.OK {
			id, aerr := s.recordTypedEnumServiceAsset(t, host, p)
			recordErr(aerr)
			if id > 0 {
				serviceAssets[p.key()] = id
				s.recordTypedReconAnchor(t, id)
			}
		}
		if missing != "" {
			evidence = append(evidence, fmt.Sprintf("enumerate %s service skipped reason=binary_missing:%s", p.key(), missing))
		} else {
			evidence = append(evidence, fmt.Sprintf("enumerate %s service %s", p.key(), status))
		}
	}

	var webRec recipes.Recipe
	webLoaded := false
	var loginRec recipes.Recipe
	loginLoaded := false
	var loginErr error
	for _, p := range ports {
		if p.Port != 80 && p.Port != 443 {
			continue
		}
		if !webLoaded {
			webRec, err = s.typedEnumRecipe(typedEnumWebSkill, typedEnumFingerprintRecipe)
			if err != nil {
				return nil, err
			}
			webLoaded = true
		}
		u := typedEnumWebURL(host, p.Port)
		s.recordTypedEnumStepStart(t, webRec, map[string]any{"port": p.Port, "url": u})
		res, step, errText := typedEnumRunRecipe(ctx, inv, webRec, map[string]any{
			"url": u, "task_id": t.ID,
		})
		status := typedEnumStepStatus(step)
		missing := ""
		if name, ok := recipes.BinaryMissingName(step); ok && !res.Handoff {
			missing, status = name, "skipped"
		}
		if res.Handoff {
			status = "handoff"
			recordErr(s.typedEnumHandoff(t, webRec, res, anchors))
		}
		fields := map[string]any{"port": p.Port, "url": u}
		if missing != "" {
			fields["binary_missing"] = missing
			fields["reason"] = "binary_missing: " + missing
		}
		recordErr(s.recordTypedEnumStep(t, webRec.ID, step.Tool, fields, status, step.Output, errText, webRec.Noise, anchors))
		if step.OK {
			if id, aerr := s.recordTypedEnumEndpointAsset(t, u); aerr != nil {
				recordErr(aerr)
			} else if id > 0 {
				s.recordTypedReconAnchor(t, id)
			}
			if banner.ParseServiceBanner(banners[p.key()]).Product == "" {
				if sv := extractServerHeaderBanner(step.Output); sv != "" {
					banners[p.key()] = sv
					p.Banner = sv
				}
			}
		}
		if missing != "" {
			evidence = append(evidence, fmt.Sprintf("enumerate fingerprint %s skipped reason=binary_missing:%s", u, missing))
		} else {
			evidence = append(evidence, fmt.Sprintf("enumerate fingerprint %s %s", u, status))
		}
		if !loginLoaded {
			loginLoaded = true
			loginRec, loginErr = s.typedEnumRecipe(typedEnumWebSkill, typedLoginDiscoverRecipe)
		}
		if loginErr == nil {
			s.recordTypedEnumStepStart(t, loginRec, map[string]any{"port": p.Port, "url": u})
			_, lstep, lerrText := typedEnumRunRecipe(ctx, inv, loginRec, map[string]any{
				"url": u, "task_id": t.ID,
			})
			lstatus := typedEnumStepStatus(lstep)
			recordErr(s.recordTypedEnumStep(t, loginRec.ID, lstep.Tool, map[string]any{"port": p.Port, "url": u}, lstatus, lstep.Output, lerrText, loginRec.Noise, anchors))
			evidence = append(evidence, fmt.Sprintf("enumerate login-surface %s %s", u, lstatus))
		}
	}

	nucleiRec, err := s.typedEnumRecipe(typedEnumNucleiSkill, typedEnumNucleiRecipe)
	if err != nil {
		return nil, err
	}
	nucleiRuns, findings := 0, 0
	for _, p := range ports {
		if nucleiRuns >= typedEnumMaxNuclei {
			break
		}
		parsed := banner.ParseServiceBanner(banners[p.key()])
		if parsed.Product == "" {
			continue
		}
		candidates, query, available := bannerCandidates(parsed, bannerCorpusK)
		if len(candidates) == 0 {
			recordErr(s.recordTypedEnumStep(t, nucleiRec.ID, "banner_cve", map[string]any{
				"port": p.Port, "corpus_query": query, "corpus_available": available,
				"reason": "no_candidates",
			}, "skipped", "", "", nucleiRec.Noise, anchors))
			continue
		}
		target := typedEnumNucleiTarget(host, p.Port)
		s.recordTypedEnumStepStart(t, nucleiRec, map[string]any{"port": p.Port, "url": target, "candidates": candidates})
		res, step, errText := typedEnumRunRecipe(ctx, inv, nucleiRec, map[string]any{
			"host": host, "port": p.Port, "target": target,
			"candidates": typedEnumCandidateArgs(candidates), "task_id": t.ID,
		})
		status := typedEnumStepStatus(step)
		missing := ""
		if name, ok := recipes.BinaryMissingName(step); ok && !res.Handoff {
			missing, status = name, "skipped"
		}
		if res.Handoff {
			status = "handoff"
			recordErr(s.typedEnumHandoff(t, nucleiRec, res, anchors))
		}
		confirmed := 0
		if step.OK {
			ids := typedEnumAssetIDs(serviceAssets[p.key()])
			if len(ids) == 0 {
				ids = anchors
			}
			if len(ids) == 0 {
				if aid, aerr := s.recordTypedEnumServiceAsset(t, host, p); aerr == nil && aid > 0 {
					ids = []int64{aid}
					anchors = append(anchors, aid)
				}
			}
			rep, rerr := recordConfirmedNuclei(ctx, t.Store, taskID, host, ids, []byte(step.Output))
			if rerr != nil {
				recordErr(rerr)
				status = "error"
			} else {
				confirmed = rep.Confirmed
			}
		}
		findings += confirmed
		fields := map[string]any{
			"port": p.Port, "url": target, "candidates": candidates, "findings": confirmed,
		}
		if missing != "" {
			fields["binary_missing"] = missing
			fields["reason"] = "binary_missing: " + missing
		}
		recordErr(s.recordTypedEnumStep(t, nucleiRec.ID, step.Tool, fields, status, step.Output, errText, nucleiRec.Noise, anchors))
		if missing != "" {
			evidence = append(evidence, fmt.Sprintf("enumerate nuclei %s skipped findings=0 reason=binary_missing:%s", target, missing))
		} else {
			evidence = append(evidence, fmt.Sprintf("enumerate nuclei %s %s findings=%d", target, status, confirmed))
		}
		nucleiRuns++
	}

	s.recordTypedEnumDecision(t, "completed", len(ports), len(serviceAssets), findings, "")
	if firstErr != nil {
		return evidence, firstErr
	}
	return evidence, nil
}

func (s *Server) typedEnumRecipe(skill, id string) (recipes.Recipe, error) {
	set, err := s.engine.recipeSet(skill)
	if err != nil {
		return recipes.Recipe{}, fmt.Errorf("typed enumerate: load %s: %w", skill, err)
	}
	for _, rec := range set.Recipes() {
		if rec.ID == id {
			return rec, nil
		}
	}
	return recipes.Recipe{}, fmt.Errorf("typed enumerate: recipe %s not found in %s", id, skill)
}

func typedEnumRunRecipe(ctx context.Context, inv recipes.ToolInvoker, rec recipes.Recipe, vars map[string]any) (recipes.Result, recipes.StepRecord, string) {
	res, runErr := recipes.RunWithTransport(ctx, inv, recipeTargetTransport{inv: inv}, rec, vars)
	errText := ""
	if runErr != nil {
		errText = runErr.Error()
	}
	if len(res.Steps) > 0 {
		step := res.Steps[0]
		if !step.OK && step.Error == "" && runErr != nil {
			step.Error = runErr.Error()
		}
		return res, step, step.Error
	}
	tool := ""
	if len(rec.Steps) > 0 {
		tool = rec.Steps[0].Tool
	}
	return res, recipes.StepRecord{Tool: tool, Error: errText}, errText
}

func (s *Server) typedEnumHandoff(t *Task, rec recipes.Recipe, res recipes.Result, anchors []int64) error {
	id, created, err := s.enqueueTypedHandoff(t, rec.ID, "enumerate", res.HandoffReason, rec.Noise, anchors)
	if err != nil {
		return err
	}
	if created {
		s.recordTypedHandoffDecision(t, rec.ID, "enumerate", res.HandoffReason, id)
	}
	return nil
}

func (s *Server) recordTypedEnumStepStart(t *Task, rec recipes.Recipe, fields map[string]any) {
	if len(rec.Steps) == 0 {
		return
	}
	if first := rec.Steps[0]; first.NeedsLLM != nil && *first.NeedsLLM {
		return
	}
	tool := rec.Steps[0].Tool
	meta := map[string]any{
		"decision_source": "recipe",
		"recipe_id":       rec.ID,
		"phase":           "enumerate",
		"tool":            tool,
		"status":          "started",
		"noise":           clampLadderNoise(rec.Noise),
		"llm_calls":       0,
	}
	for k, v := range fields {
		meta[k] = v
	}
	raw, _ := json.Marshal(meta)
	s.engine.emitActivity(t, db.Activity{
		Worker: "recipe", Kind: "tool", Tool: tool,
		Summary:  fmt.Sprintf("Enumerate recipe %s: %s started", rec.ID, tool),
		Metadata: raw,
	})
}

func typedEnumStepStatus(step recipes.StepRecord) string {
	if step.OK {
		return "ok"
	}
	return "error"
}

func typedEnumHost(goal string) string {
	return strings.TrimSuffix(strings.TrimSpace(goal), ".")
}

func typedEnumWebURL(host string, port int) string {
	if port == 443 {
		return "https://" + host
	}
	return "http://" + host
}

func typedEnumNucleiTarget(host string, port int) string {
	switch port {
	case 80:
		return "http://" + host
	case 443:
		return "https://" + host
	default:
		return fmt.Sprintf("%s:%d", host, port)
	}
}

func typedEnumCandidateArgs(candidates []string) string {
	root := "${FORGE_NUCLEI_TEMPLATES:-/app/skills/nuclei-templates}"
	parts := make([]string, 0, len(candidates))
	for _, c := range candidates {
		parts = append(parts, `"`+root+"/"+c+`"`)
	}
	return strings.Join(parts, " ")
}

func typedEnumAssetIDs(id int64) []int64 {
	if id <= 0 {
		return nil
	}
	return []int64{id}
}

// recordTypedEnumServiceAsset writes one non-HTTP service asset for an open port.
func (s *Server) recordTypedEnumServiceAsset(t *Task, host string, p typedOpenPort) (int64, error) {
	as := s.engine.assets()
	if as == nil {
		return 0, nil
	}
	name := strings.ToLower(strings.TrimSpace(p.Service))
	if name == "" {
		name = "unknown"
	}
	req := db.UpsertOtherServiceReq{
		Port: p.Port, ServiceName: name, TaskID: typedReconTaskID(t),
	}
	if net.ParseIP(host) != nil {
		req.IP = host
	} else {
		req.Domain = db.DomainKey(host)
	}
	return as.UpsertOtherService(req)
}

func (s *Server) recordTypedEnumEndpointAsset(t *Task, rawURL string) (int64, error) {
	as := s.engine.assets()
	if as == nil {
		return 0, nil
	}
	return as.UpsertEndpoint(db.UpsertEndpointReq{
		URL: rawURL, Method: "GET", TaskID: typedReconTaskID(t),
	})
}

// recordTypedEnumStep writes the per-branch activity row and the matching fact.
func (s *Server) recordTypedEnumStep(t *Task, recipeID, tool string, fields map[string]any, status, output, errText string, noise int, anchors []int64) error {
	meta := map[string]any{
		"decision_source": "recipe",
		"recipe_id":       recipeID,
		"phase":           "enumerate",
		"tool":            tool,
		"status":          status,
		"noise":           clampLadderNoise(noise),
		"llm_calls":       0,
	}
	for k, v := range fields {
		meta[k] = v
	}
	if errText != "" {
		meta["error"] = boundRecipeText(redactRecipeOutput(errText), 300)
	}
	raw, _ := json.Marshal(meta)
	s.engine.emitActivity(t, db.Activity{
		Worker: "recipe", Kind: "tool", Tool: tool, IsError: status == "error",
		Summary:  fmt.Sprintf("Enumerate recipe %s: %s %s", recipeID, tool, status),
		Detail:   boundRecipeText(redactRecipeOutput(output), recipeStepOutputCap),
		Metadata: raw,
	})

	payload := map[string]any{
		"summary":         fmt.Sprintf("enumerate %s: %s", recipeID, status),
		"kind":            "enumerate",
		"provenance":      "recipe",
		"decision_source": "recipe",
		"recipe_id":       recipeID,
		"tool":            tool,
		"status":          status,
		"confidence":      "observed",
		"llm_calls":       0,
	}
	for k, v := range fields {
		payload[k] = v
	}
	if output != "" {
		payload["output"] = boundRecipeText(redactRecipeOutput(output), 2000)
	}
	if _, err := t.Store.AddNode(db.KindFact, payload, 4, "confirmed", "recipe", anchors); err != nil {
		return fmt.Errorf("typed enumerate: record %s fact: %w", recipeID, err)
	}
	return nil
}

func (s *Server) recordTypedEnumDecision(t *Task, status string, ports, services, findings int, reason string) {
	meta := map[string]any{
		"decision_source": "recipe",
		"recipe_id":       "typed-enumerate",
		"phase":           "enumerate",
		"recipe_status":   status,
		"open_ports":      ports,
		"services":        services,
		"findings":        findings,
		"llm_calls":       0,
	}
	if reason != "" {
		meta["reason"] = reason
	}
	raw, _ := json.Marshal(meta)
	s.engine.emitActivity(t, db.Activity{
		Worker: "planner", Kind: "decision",
		Summary: fmt.Sprintf("Deterministic enumerate (%s): %d open port(s), %d service(s), %d confirmed finding(s), llm_calls=0",
			status, ports, services, findings),
		Metadata: raw,
	})
}

func typedReconOpenPorts(facts []*db.Node, assets []*db.Asset) []typedOpenPort {
	var ports []typedOpenPort
	for _, n := range facts {
		if n == nil {
			continue
		}
		var payload map[string]any
		if json.Unmarshal(n.Payload, &payload) != nil {
			continue
		}
		for _, key := range []string{"output", "detail"} {
			if text, ok := payload[key].(string); ok {
				ports = append(ports, typedParseNmapOpenPorts(text)...)
			}
		}
		for _, key := range []string{"open_ports", "ports", "values"} {
			ports = append(ports, typedOpenPortsFromList(payload[key])...)
		}
	}
	for _, a := range assets {
		if a == nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(a.Type), "ip") {
			for _, row := range a.OpenPorts {
				if p, ok := typedOpenPortFromMap(row); ok {
					ports = append(ports, p)
				}
			}
		}
		if strings.EqualFold(strings.TrimSpace(a.Type), "service") && a.Port != nil && *a.Port > 0 && *a.Port <= 65535 {
			serviceName := a.ServiceName
			if serviceName == "" {
				serviceName = a.ServiceType
			}
			ports = append(ports, typedOpenPort{
				Port:     *a.Port,
				Protocol: "tcp",
				Service:  serviceName,
			})
		}
	}
	return normalizeTypedOpenPorts(ports)
}

func typedParseNmapOpenPorts(output string) []typedOpenPort {
	var out []typedOpenPort
	for _, line := range strings.Split(output, "\n") {
		if p, ok := typedParseNmapOpenLine(line); ok {
			out = append(out, p)
		}
	}
	return out
}

func typedParseNmapOpenLine(line string) (typedOpenPort, bool) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 {
		return typedOpenPort{}, false
	}
	parts := strings.SplitN(fields[0], "/", 2)
	if len(parts) != 2 {
		return typedOpenPort{}, false
	}
	port, err := strconv.Atoi(parts[0])
	if err != nil || port < 1 || port > 65535 {
		return typedOpenPort{}, false
	}
	proto := strings.ToLower(parts[1])
	if proto != "tcp" && proto != "udp" {
		return typedOpenPort{}, false
	}
	if !strings.EqualFold(fields[1], "open") {
		return typedOpenPort{}, false
	}
	p := typedOpenPort{Port: port, Protocol: proto}
	if len(fields) >= 3 {
		p.Service = fields[2]
	}
	if len(fields) >= 4 {
		p.Banner = strings.Join(fields[3:], " ")
	}
	return p, true
}

func typedNmapServiceLine(output string, port int) (service, banner string) {
	for _, p := range typedParseNmapOpenPorts(output) {
		if p.Port == port {
			return p.Service, p.Banner
		}
	}
	return "", ""
}

func extractServerHeaderBanner(output string) string {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(line), "server:") {
			return strings.TrimSpace(line[len("server:"):])
		}
	}
	return ""
}

func typedOpenPortsFromList(v any) []typedOpenPort {
	rows, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]typedOpenPort, 0, len(rows))
	for _, row := range rows {
		switch x := row.(type) {
		case string:
			out = append(out, typedParseNmapOpenPorts(x)...)
		case map[string]any:
			if p, ok := typedOpenPortFromMap(x); ok {
				out = append(out, p)
			}
		}
	}
	return out
}

func typedOpenPortFromMap(row map[string]any) (typedOpenPort, bool) {
	port := typedIntValue(row["port"])
	if port < 1 || port > 65535 {
		return typedOpenPort{}, false
	}
	proto := strings.ToLower(strings.TrimSpace(typedStringValue(row["protocol"])))
	if proto == "" {
		proto = "tcp"
	}
	if proto != "tcp" && proto != "udp" {
		return typedOpenPort{}, false
	}
	service := typedStringValue(row["service"])
	if service == "" {
		service = typedStringValue(row["service_name"])
	}
	banner := typedStringValue(row["banner"])
	if banner == "" {
		banner = typedStringValue(row["version"])
	}
	return typedOpenPort{Port: port, Protocol: proto, Service: service, Banner: banner}, true
}

func typedIntValue(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	case string:
		i, err := strconv.Atoi(strings.TrimSpace(n))
		if err == nil {
			return i
		}
	}
	return 0
}

func typedStringValue(v any) string {
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

func normalizeTypedOpenPorts(in []typedOpenPort) []typedOpenPort {
	seen := map[string]int{}
	out := make([]typedOpenPort, 0, len(in))
	for _, p := range in {
		if p.Port < 1 || p.Port > 65535 {
			continue
		}
		if p.Protocol == "" {
			p.Protocol = "tcp"
		}
		key := p.key()
		if idx, ok := seen[key]; ok {
			if out[idx].Service == "" {
				out[idx].Service = p.Service
			}
			if out[idx].Banner == "" {
				out[idx].Banner = p.Banner
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port == out[j].Port {
			return out[i].Protocol < out[j].Protocol
		}
		return out[i].Port < out[j].Port
	})
	return out
}
