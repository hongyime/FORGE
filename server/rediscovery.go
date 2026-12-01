package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"forge/agent"
	"forge/agent/recipes"
	"forge/db"
	actool "forge/internal/norma/tool"
)

const (
	rediscoveryIntervalEnv    = "FORGE_REDISCOVERY_INTERVAL_MINUTES"
	rediscoveryDefaultMinutes = 360
	rediscoveryMinMinutes     = 30
	rediscoveryBatchSize      = 10
	rediscoveryCursorPrefix   = "rediscovery:last:"
	rediscoveryMaxHosts       = 200
	rediscoveryAssetCursorKey = "rediscovery:asset_cursor"
)

// rediscoveryRecipeRefs are the deterministic packs the periodic re-discovery
// pass loads. domain-dns-recon has no recipe file (it is a deterministic rule),
// so the runner synthesizes the same bounded A-record lookup below.
var rediscoveryRecipeRefs = []struct{ skill, id string }{
	{"dns-intel-recipes", "crtsh-subdomain-discovery"},
	{"web-discovery-recipes", "tls-san-expansion"},
}

func rediscoveryInterval() time.Duration {
	minutes := campaignCfg().RediscoveryIntervalMinutes
	if minutes <= 0 {
		minutes = rediscoveryDefaultMinutes
	}
	if minutes < rediscoveryMinMinutes {
		minutes = rediscoveryMinMinutes
	}
	return time.Duration(minutes) * time.Minute
}

// rediscoveryLoop periodically re-scans known roots. It stops admitting work
// when the campaign switch is off and resumes from the persisted cursors.
func (s *Server) rediscoveryLoop(ctx context.Context) {
	ticker := time.NewTicker(rediscoveryInterval())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !s.campaignEnabled() {
				continue
			}
			if _, err := s.rediscoveryTick(ctx); err != nil {
				log.Printf("[rediscovery] cycle failed: %v", err)
			}
		}
	}
}

// rediscoveryTick selects at most rediscoveryBatchSize roots that are not
// cooling down or dead-lettered, re-runs the bounded DNS recipes, and enqueues
// only net-new targets (lease dedupe covers the rest). Everything is LLM-free.
// Lab roots (loopback, lab subnet, DVWA) bypass egress gate check.
func (s *Server) rediscoveryTick(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if !s.campaignEnabled() || !s.campaignHasCapacity() {
		return 0, nil
	}
	if !s.campaignAdmitStart() {
		return 0, nil
	}
	// Check if all roots are lab targets before egress gate
	roots, deadLettered, coolingDown := s.rediscoveryRoots()
	allLab := len(roots) > 0
	for _, root := range roots {
		if !isLabHost(root) {
			allLab = false
			break
		}
	}
	if !allLab {
		if ok, _ := s.egressGateCheck(ctx); !ok {
			return 0, nil
		}
	}
	_ = s.requeueDueTargets(ctx)
	scanned := 0
	scanDiscoveries := 0
	if len(roots) > 0 {
		inv, cleanup := s.rediscoveryInvoker(ctx)
		defer cleanup()
		if inv != nil {
			for _, root := range roots {
				if err := ctx.Err(); err != nil {
					return scanned, err
				}
				targets := s.rediscoveryScan(ctx, inv, root)
				newDomains, newIPs := s.rediscoveryNewTargets(root, targets)
				if len(newDomains) > 0 {
					s.enqueueDiscoveredTargets(newDomains, "subdomain")
					scanDiscoveries += len(newDomains)
				}
				if len(newIPs) > 0 {
					s.enqueueDiscoveredTargets(newIPs, "ip")
					scanDiscoveries += len(newIPs)
				}
				if err := s.m.pg.SetSchedState(rediscoveryCursorKey(root), strconv.FormatInt(time.Now().UTC().Unix(), 10)); err != nil {
					log.Printf("[rediscovery] cursor %s: %v", root, err)
				}
				scanned++
				log.Printf("[rediscovery] scanned %s: %d new host(s)", root, len(newDomains)+len(newIPs))
			}
		}
	}
	s.enqueueAssetOnlyRoots(scanDiscoveries, deadLettered, coolingDown, scanned, len(roots))
	return scanned, nil
}

func (s *Server) rediscoveryAssetRoots() ([]string, error) {
	if s != nil && s.rediscoveryAssetRootsFn != nil {
		return s.rediscoveryAssetRootsFn()
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, nil
	}
	offset := 0
	if raw, err := s.m.pg.GetSchedState(rediscoveryAssetCursorKey); err == nil && raw != "" {
		if n, parseErr := strconv.Atoi(raw); parseErr == nil && n >= 0 {
			offset = n
		}
	}
	const pageSize = 100
	assets, err := s.m.pg.Assets().QueryByType("root_domain", pageSize, offset)
	if err != nil {
		return nil, err
	}
	if len(assets) == 0 && offset > 0 {
		offset = 0
		_ = s.m.pg.SetSchedState(rediscoveryAssetCursorKey, "0")
		assets, err = s.m.pg.Assets().QueryByType("root_domain", pageSize, 0)
		if err != nil {
			return nil, err
		}
	}
	nextOffset := offset + len(assets)
	_ = s.m.pg.SetSchedState(rediscoveryAssetCursorKey, strconv.Itoa(nextOffset))

	var roots []string
	for _, a := range assets {
		if a != nil && a.Domain != "" {
			roots = append(roots, a.Domain)
		}
	}
	return roots, nil
}

func (s *Server) enqueueAssetOnlyRoots(scanDiscoveries, deadLettered, coolingDown, scanned, candidateRoots int) {
	if s == nil || scanDiscoveries > 0 || deadLettered > 0 || coolingDown > 0 || scanned > 0 || candidateRoots > 0 {
		return
	}
	tasks, err := s.rediscoveryTaskList()
	if err != nil {
		return
	}
	taskGoals := make(map[string]bool)
	for _, t := range tasks {
		if t == nil {
			continue
		}
		if norm, _, err := normalizeIntakeTarget(t.Goal); err == nil {
			taskGoals[norm] = true
		}
	}

	assetRoots, err := s.rediscoveryAssetRoots()
	if err != nil || len(assetRoots) == 0 {
		return
	}

	feedFileMu.Lock()
	rawFeed, _ := os.ReadFile(targetFeedPath())
	feedFileMu.Unlock()
	inFeed := make(map[string]bool)
	for _, line := range strings.Split(string(rawFeed), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if norm, _, err := normalizeIntakeTarget(trimmed); err == nil && norm != "" {
			inFeed[norm] = true
		}
	}

	limit := feedMaxPerCycle()
	if limit > 2 {
		limit = 2
	}
	var candidates []string
	seen := make(map[string]bool)
	for _, r := range assetRoots {
		norm, kind, err := normalizeIntakeTarget(r)
		if err != nil || kind != "root_domain" {
			continue
		}
		if taskGoals[norm] || inFeed[norm] || seen[norm] {
			continue
		}
		seen[norm] = true
		candidates = append(candidates, norm)
		if len(candidates) >= limit {
			break
		}
	}
	if len(candidates) > 0 {
		s.enqueueDiscoveredTargets(candidates, "root_domain")
	}
}

func (s *Server) rediscoveryRoots() ([]string, int, int) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, 0, 0
	}
	tasks, err := s.rediscoveryTaskList()
	if err != nil {
		return nil, 0, 0
	}
	interval := rediscoveryInterval()
	now := time.Now().UTC()
	seen := map[string]bool{}
	var roots []string
	deadLettered := 0
	coolingDown := 0
	for _, task := range tasks {
		if task == nil || task.Status != "done" {
			continue
		}
		root, kind, err := normalizeIntakeTarget(task.Goal)
		if err != nil || kind != "root_domain" {
			continue
		}
		if seen[root] || isCDNOrSharedHost(root, "", "") {
			continue
		}
		seen[root] = true
		if s.m.shouldSkipRoot(root) {
			deadLettered++
			continue
		}
		if s.rediscoveryCooling(root, now, interval) {
			coolingDown++
			continue
		}
		roots = append(roots, root)
		if len(roots) >= rediscoveryBatchSize {
			break
		}
	}
	return roots, deadLettered, coolingDown
}

func (s *Server) rediscoveryCooling(root string, now time.Time, interval time.Duration) bool {
	raw, err := s.m.pg.GetSchedState(rediscoveryCursorKey(root))
	if err != nil || strings.TrimSpace(raw) == "" {
		return false
	}
	last, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || last <= 0 {
		return false
	}
	return now.Sub(time.Unix(last, 0)) < interval
}

// rediscoveryScan runs the three deterministic recon recipes for one root and
// returns every hostname/IP they printed. Recipe errors are non-fatal: a failed
// source simply contributes no hosts.
func (s *Server) rediscoveryScan(ctx context.Context, inv recipes.ToolInvoker, root string) []string {
	recs := []recipes.Recipe{rediscoveryDNSRecipe()}
	for _, ref := range rediscoveryRecipeRefs {
		set, err := s.engine.recipeSet(ref.skill)
		if err != nil {
			continue
		}
		if rec, ok := typedURLRecipeByID(set, ref.id); ok {
			recs = append(recs, rec)
		}
	}
	vars := map[string]any{"domain": root, "host": root, "goal": root, "task_id": "rediscovery"}
	var out []string
	seen := map[string]bool{}
	for _, rec := range recs {
		res, _ := recipes.RunWithTransport(ctx, inv, recipeTargetTransport{inv: inv}, rec, vars)
		for _, step := range res.Steps {
			if !step.OK {
				continue
			}
			for _, host := range rediscoveryHosts(step.Output) {
				if seen[host] {
					continue
				}
				seen[host] = true
				out = append(out, host)
				if len(out) >= rediscoveryMaxHosts {
					return out
				}
			}
		}
	}
	return out
}

func rediscoveryDNSRecipe() recipes.Recipe {
	return recipes.Recipe{
		ID: "domain-dns-recon",
		Steps: []recipes.Step{{
			Tool:            "bash",
			Params:          map[string]any{"command": "nslookup -type=A {domain}"},
			TimeoutSeconds:  30,
			ContinueOnError: true,
			Transport:       recipes.TransportProxy,
		}},
	}
}

// rediscoveryHosts extracts hostnames and IPs from a recipe's text output,
// dropping the root itself and shared/CDN infrastructure.
func rediscoveryHosts(output string) []string {
	var out []string
	seen := map[string]bool{}
	fields := strings.FieldsFunc(output, func(r rune) bool {
		return unicode.IsSpace(r) || r == ',' || r == ';' || r == '"' || r == '\''
	})
	for _, field := range fields {
		host := strings.Trim(field, "<>()[]{}.,;'\"")
		if idx := strings.Index(strings.ToLower(host), "dns:"); idx >= 0 {
			host = host[idx+len("dns:"):]
		}
		host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if host == "" || seen[host] {
			continue
		}
		if net.ParseIP(host) != nil {
			seen[host] = true
			out = append(out, host)
			continue
		}
		if !isBareDomain(host) || isCDNOrSharedHost(host, "", "") {
			continue
		}
		seen[host] = true
		out = append(out, host)
		if len(out) >= rediscoveryMaxHosts {
			return out
		}
	}
	return out
}

// rediscoveryNewTargets removes the root itself plus anything already claimed in
// the lease table, splitting the remainder into domains and IPs.
func (s *Server) rediscoveryNewTargets(root string, targets []string) (domains, ips []string) {
	for _, target := range targets {
		if strings.EqualFold(target, root) {
			continue
		}
		if net.ParseIP(target) != nil {
			ips = append(ips, target)
			continue
		}
		if !strings.HasSuffix(target, "."+root) && target != root {
			continue
		}
		domains = append(domains, target)
	}
	return domains, ips
}

func rediscoveryCursorKey(root string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(root))))
	return rediscoveryCursorPrefix + hex.EncodeToString(sum[:])
}

// rediscoveryInvoker builds a task-free invoker with the same HTTP realism,
// canary guard and pacing as the recipe layer (no task means no approval guard).
func (s *Server) rediscoveryTaskList() ([]*db.Task, error) {
	if s.rediscoveryTasksFn != nil {
		return s.rediscoveryTasksFn()
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, nil
	}
	return s.m.pg.ListTasks()
}

func (s *Server) rediscoveryInvoker(ctx context.Context) (recipes.ToolInvoker, func()) {
	if s.rediscoveryInvokerFn != nil {
		return s.rediscoveryInvokerFn(ctx)
	}
	if s == nil || s.m == nil {
		return nil, func() {}
	}
	base := actool.DefaultTools()
	cfg := actool.WebFetchConfig{Proxy: s.m.ProxyAddr(), CACert: s.m.ProxyCACert()}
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
	inv := &recipeToolInvoker{
		tools: byName, workDir: filepath.Join(s.m.dir, "rediscovery"),
		maxOutput: recipeStepOutputCap, behavior: newBehaviorProfile(),
	}
	return inv, cleanup
}

// requeueDueTargets re-enqueues targets whose compounded backoff has elapsed.
func (s *Server) requeueDueTargets(ctx context.Context) int {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0
	}
	leases, err := s.m.pg.ListTargetLeases("requeued", 100)
	if err != nil || len(leases) == 0 {
		return 0
	}
	requeuedCount := 0
	now := time.Now()
	for _, l := range leases {
		backoff := db.CalculateTargetBackoff(l.Attempts)
		if now.Sub(l.UpdatedAt) >= backoff {
			n, err := enqueueFeedTargets(targetFeedPath(), []string{l.Target}, l.Kind, feedMaxPerCycle(), s.m.pg.ClaimTargetLease)
			if err == nil && n > 0 {
				requeuedCount += n
				log.Printf("[feed] re-enqueued target %s (%s) after %v backoff", l.Target, l.Kind, backoff)
			}
		}
	}
	return requeuedCount
}
