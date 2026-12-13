package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"forge/db"
)

var feedTargetResolver = func(target string) bool {
	host := feedTargetHost(target)
	if net.ParseIP(host) != nil {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	hosts, err := net.DefaultResolver.LookupHost(ctx, host)
	return err == nil && len(hosts) > 0
}

func feedTargetHost(target string) string {
	host := strings.TrimSpace(target)
	if u, err := url.Parse(host); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	if i := strings.IndexAny(host, "/?"); i >= 0 {
		host = host[:i]
	}
	return host
}

const (
	feedResolverWorkers = 8
	feedResolverTimeout = 2 * time.Second
)

const (
	feedEnv                = "FORGE_TARGET_FEED"
	feedMaxPerCycleEnv     = "FORGE_FEED_MAX_PER_CYCLE"
	feedHeader             = "# one domain or IP per line; lines are removed after intake"
	defaultFeedMaxPerCycle = 25
	settingFeedEnabled     = "feed_enabled"
)

var feedFileMu sync.Mutex

// targetClaimFunc reports whether this caller won a lease for the target.
type targetClaimFunc func(target, kind string) (bool, error)

// Negative DNS marker hooks for enqueueFeedTargetsConsumed, which has no DB
// handle. Nil means no marker store (unit tests without a database).
var (
	dnsNegativeMarkFn  func(target string) error
	dnsNegativeCheckFn func(target string) (bool, error)
)

// feedEnabled reads the persisted runtime switch (default on). The env override
// FORGE_NO_FEED remains for tests and one-off ops runs, but the UI switch is the
// durable way to pause automatic target intake.
func (s *Server) feedEnabled() bool {
	if s == nil || s.m == nil || s.m.pg == nil {
		return false
	}
	return s.m.pg.GetBool(settingFeedEnabled, true)
}

func targetFeedPath() string {
	if p := strings.TrimSpace(os.Getenv(feedEnv)); p != "" {
		return p
	}
	return filepath.Join("feed", "targets.txt")
}

// Lab feed isolation: lab targets use a separate feed file with provenance
// tracking. Lab feed targets bypass VPN and egress gates.
const (
	labFeedEnv        = "FORGE_LAB_TARGET_FEED"
	labFeedDefault    = "feed/lab-targets.txt"
	labFeedProvenance = "lab"
)

// labTargetFeedPath returns the lab feed file path, or empty if not configured.
func labTargetFeedPath() string {
	if p := strings.TrimSpace(os.Getenv(labFeedEnv)); p != "" {
		return p
	}
	return ""
}

// isLabFeed reports whether the given feed path is the lab feed.
func isLabFeed(path string) bool {
	labPath := labTargetFeedPath()
	if labPath == "" {
		return false
	}
	return path == labPath
}

func feedMaxPerCycle() int {
	raw := strings.TrimSpace(os.Getenv(feedMaxPerCycleEnv))
	if raw == "" {
		return defaultFeedMaxPerCycle
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return defaultFeedMaxPerCycle
	}
	return n
}

// isPlausibleTarget rejects non-target observables before they can reach intake.
// It expects callers to normalize the accepted value separately, preserving URL
// support by checking the URL host rather than its path or query.
func isPlausibleTarget(raw, iocType string) (bool, string) {
	switch strings.ToLower(strings.TrimSpace(iocType)) {
	case "", "url", "domain", "ipv4", "ip", "root_domain", "subdomain", "seed", "cloud_ref", "traffic", "finding_evidence":
	default:
		return false, "unsupported_ioc_type"
	}

	value := strings.TrimSpace(raw)
	if value == "" {
		return false, "empty_target"
	}
	if strings.ContainsAny(value, "[]") {
		return false, "bracket_junk"
	}
	if isStaticAssetPath(value) {
		return false, "static_asset"
	}
	if strings.Contains(value, "://") {
		u, err := url.Parse(value)
		if err != nil || u.Hostname() == "" {
			return false, "invalid_url"
		}
		value = u.Hostname()
	} else if strings.ContainsAny(value, "/?") {
		hostPart := value
		if idx := strings.IndexAny(value, "/?"); idx >= 0 {
			hostPart = value[:idx]
		}
		hostPart = strings.TrimSpace(hostPart)
		if hostPort, _, err := net.SplitHostPort(hostPart); err == nil {
			hostPart = strings.TrimSpace(hostPort)
		}
		if hostPart == "" || strings.ContainsAny(hostPart, "[]") || isMaskedIPv4(hostPart) || isMalformedIPv4(hostPart) {
			return false, "url_path_or_query"
		}
		if net.ParseIP(hostPart) != nil {
			value = hostPart
		} else if isBareDomain(hostPart) && !isFileLikeTarget(hostPart) {
			value = hostPart
		} else {
			return false, "url_path_or_query"
		}
	}
	if isMaskedIPv4(value) {
		return false, "masked_ip"
	}
	if isMalformedIPv4(value) {
		return false, "invalid_ipv4"
	}
	if net.ParseIP(value) != nil || strings.EqualFold(strings.TrimSpace(iocType), "cloud_ref") {
		return true, ""
	}
	if isBlockedCodeIdentifier(value) {
		return false, "code_identifier"
	}
	if isFileLikeTarget(value) {
		return false, "file_like"
	}
	for _, label := range strings.Split(strings.ToLower(value), ".") {
		if label != "www" && placeholderLabel(label) {
			return false, "placeholder_label"
		}
	}
	return true, ""
}

// isStaticAssetPath rejects URL payloads that scanners cannot use as an
// application boundary. It deliberately leaves dynamic endpoints (for example
// .php and .aspx) eligible for intake.
func isStaticAssetPath(raw string) bool {
	p := raw
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" {
		p = u.Path
	} else if _, suffix, ok := strings.Cut(raw, "/"); ok {
		p = suffix
	}
	for _, segment := range strings.Split(p, "/") {
		switch strings.ToLower(path.Ext(segment)) {
		case ".woff", ".woff2", ".ttf", ".otf", ".eot", ".css", ".js", ".map", ".pdf", ".zip", ".gz", ".tgz", ".rar", ".7z", ".tar", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".ds_store", ".mp3", ".mp4", ".webm", ".wav", ".avi", ".mov":
			return true
		}
	}
	return false
}

func isMalformedIPv4(value string) bool {
	if !strings.Contains(value, ".") {
		return false
	}
	parts := strings.Split(value, ".")
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	if len(parts) != 4 {
		return true
	}
	for _, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n > 255 {
			return true
		}
	}
	return false
}

func isMaskedIPv4(value string) bool {
	parts := strings.Split(value, ".")
	if len(parts) != 4 {
		return false
	}
	masked := false
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, r := range strings.ToLower(part) {
			if r == 'x' || r == '*' {
				masked = true
				continue
			}
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return masked
}

func repeatedLabel(label string) bool {
	if len(label) < 2 {
		return false
	}
	for i := 1; i < len(label); i++ {
		if label[i] != label[0] {
			return false
		}
	}
	return true
}

func placeholderLabel(label string) bool {
	if label == "" || label[0] >= '0' && label[0] <= '9' {
		return false
	}
	return repeatedLabel(label) && (label[0] == 'x' || len(label) >= 4)
}

func isFileLikeTarget(value string) bool {
	lower := strings.ToLower(value)
	for _, ext := range []string{
		".jpg", ".jpeg", ".png", ".gif", ".css", ".js", ".svg", ".pdf",
		".html", ".htm", ".txt", ".json", ".xml", ".yaml", ".yml", ".php",
		".asp", ".aspx", ".jsp", ".py", ".go", ".sh", ".ico", ".woff", ".woff2",
	} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

// recordFeedRejection keeps a rejected candidate auditable without admitting it.
// The gate is intentionally not wired into the feed loop until its later task.
func (s *Server) recordFeedRejection(taskID int64, path, target, kind, reason string) {
	if strings.TrimSpace(reason) == "" {
		return
	}
	logFile, err := os.OpenFile(filepath.Join(filepath.Dir(path), "rejected.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err == nil {
		_, _ = fmt.Fprintf(logFile, "%s\t%s\t%s\n", target, kind, reason)
		_ = logFile.Close()
	}
	s.recordFeedClassEvent(taskID, target, feedClassEvent{
		Kind: kind, Class: feedClassAssetInventory, Source: "feed", Status: "dropped", Reason: reason,
	})
	if s != nil && s.m != nil {
		_ = s.m.recordDiscoveryMetric(taskID, "feed", target, "dropped")
	}
}

// feedLoop watches the target feed continuously. Lines are removed once they
// have been turned into tasks; a task can append new lines to the same file to
// extend the engagement. Comments and blank lines are preserved.
func (s *Server) feedLoop(ctx context.Context) {
	s.feedLoopPath(ctx, targetFeedPath())
}

func (s *Server) feedLoopPath(ctx context.Context, path string) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		log.Printf("[feed] directory unavailable: %v", err)
		return
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		_ = os.WriteFile(path, []byte(feedHeader+"\n"), 0o600)
	}
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			failed := s.feedTickResult(path)
			delay := 2 * time.Second
			if failed {
				delay = feedFailureDelay(s.feedConsecutiveFailures())
			}
			timer.Reset(delay)
		}
	}
}

// feedFailureDelay is the pure backoff sequence for consecutive intake HTTP
// failures: 2s, 4s, 8s, 16s, 32s, 60s, 60s...
func feedFailureDelay(consecutive int) time.Duration {
	if consecutive <= 0 {
		return 2 * time.Second
	}
	delay := 2 * time.Second << (consecutive - 1)
	if delay >= 60*time.Second || delay <= 0 {
		return 60 * time.Second
	}
	return delay
}

func (s *Server) feedClockNow() time.Time {
	if s.feedNowFn != nil {
		return s.feedNowFn()
	}
	return time.Now()
}

func (s *Server) feedConsecutiveFailures() int {
	s.feedStateMu.Lock()
	defer s.feedStateMu.Unlock()
	return s.feedConsecFailures
}

// recordFeedIntakeFailure counts one intake HTTP failure. It logs the first
// failure of a class immediately, then at most one equivalent line per 60
// seconds including the suppressed count.
func (s *Server) recordFeedIntakeFailure(class string) {
	now := s.feedClockNow()
	s.feedStateMu.Lock()
	s.feedConsecFailures++
	s.feedLastFailureClass = class
	emit := class != s.feedLastFailureLogClass || now.Sub(s.feedLastFailureLogAt) >= 60*time.Second
	suppressed := s.feedSuppressedFailures
	if emit {
		s.feedLastFailureLogAt = now
		s.feedLastFailureLogClass = class
		s.feedSuppressedFailures = 0
	} else {
		s.feedSuppressedFailures++
	}
	s.feedStateMu.Unlock()
	if emit {
		log.Printf("[feed] intake failed (%s), consecutive=%d suppressed_before=%d; backing off", class, s.feedConsecutiveFailures(), suppressed)
	}
}

func (s *Server) recordFeedIntakeSuccess() {
	recovered := s.feedConsecutiveFailures() > 0
	now := s.feedClockNow()
	s.feedStateMu.Lock()
	s.feedConsecFailures = 0
	s.feedLastFailureClass = ""
	s.feedSuppressedFailures = 0
	s.feedLastSuccessAt = now
	s.feedStateMu.Unlock()
	if recovered {
		log.Printf("[feed] intake recovered; failure streak reset")
	}
}

func (s *Server) feedIntakeState() (consecutive int, lastClass string, lastSuccess time.Time, hasSuccess bool) {
	s.feedStateMu.Lock()
	defer s.feedStateMu.Unlock()
	return s.feedConsecFailures, s.feedLastFailureClass, s.feedLastSuccessAt, !s.feedLastSuccessAt.IsZero()
}

// feedTick runs one feed cycle behind the campaign and feed switches. Tests drive
// it directly instead of waiting for the feed loop timer.
// Lab feed targets bypass egress gate check.
func (s *Server) feedTick(path string) {
	s.feedTickResult(path)
}

// feedTickResult reports whether this cycle ended in an intake HTTP failure
// (the only condition that backs off the feed loop).
func (s *Server) feedTickResult(path string) bool {
	if !s.campaignEnabled() || !s.feedEnabled() || !s.campaignHasCapacity() {
		return false
	}
	// Lab feed bypasses egress gate
	if !isLabFeed(path) {
		if ok, _ := s.egressGateCheck(context.Background()); !ok {
			return false
		}
	}
	s.enqueueTrafficHosts(path)
	n, failed := s.processFeedOnceResult(path)
	if n == 0 {
		s.seedTargetFeed(path)
	}
	return failed
}

func (s *Server) processFeedOnce(path string) int {
	n, _ := s.processFeedOnceResult(path)
	return n
}

// processFeedOnceResult is processFeedOnce plus the intake-failure flag the
// feed loop needs for backoff. The second result is true only when the
// internal intake responded with a status other than 200 or 400.
func (s *Server) processFeedOnceResult(path string) (int, bool) {
	feedFileMu.Lock()
	defer feedFileMu.Unlock()

	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	lines := strings.Split(string(raw), "\n")
	var targets []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		targets = append(targets, trimmed)
	}
	if len(targets) == 0 {
		return 0, false
	}
	// One coherent cap per tick: the operator-tunable per-cycle limit, clamped by
	// the intake request limit and the lines actually queued. Every unprocessed
	// target line stays in the file for the next tick.
	limit := feedMaxPerCycle()
	if limit > maxIntakeTargets {
		limit = maxIntakeTargets
	}
	if limit > len(targets) {
		limit = len(targets)
	}
	type feedCandidate struct {
		line   int
		target string
	}
	selected := make([]string, 0, limit)
	candidates := make([]feedCandidate, 0, limit)
	admissions := map[string]campaignAdmissionSnapshot{}
	consumed := make([]bool, len(lines))
	// Irreversible drops are removed even when intake fails; selected lines stay queued for retry.
	irreversible := make([]bool, len(lines))
	var threatDropped, megaDropped []string
	processed := 0
	workers := 1
	if s.m != nil {
		workers = s.m.Workers()
	}
	activeGoals := map[string]bool{}
	if s.m != nil && s.m.pg != nil {
		if rows, err := s.m.pg.Query(`SELECT goal FROM tasks WHERE deleted_at IS NULL AND (status = 'running' OR queued = true OR status = 'created')`); err == nil {
			defer rows.Close()
			for rows.Next() {
				var g string
				if err := rows.Scan(&g); err == nil {
					if norm, _, err := normalizeIntakeTarget(g); err == nil {
						activeGoals[norm] = true
					}
				}
			}
			rows.Close()
		}
	}
	batchCreated := map[string]bool{}
	for idx, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if processed >= limit {
			break
		}
		processed++
		if isThreatIntelURL(trimmed) {
			consumed[idx] = true
			irreversible[idx] = true
			threatDropped = append(threatDropped, trimmed)
			continue
		}
		if ok, reason := isPlausibleTarget(trimmed, "domain"); !ok {
			consumed[idx] = true
			irreversible[idx] = true
			s.recordFeedRejection(0, path, trimmed, "domain", reason)
			continue
		}
		target, _, err := normalizeIntakeTarget(trimmed)
		if err != nil {
			consumed[idx] = true
			irreversible[idx] = true
			s.recordFeedRejection(0, path, trimmed, "domain", "invalid_target")
			continue
		}
		if activeGoals[target] || batchCreated[target] {
			consumed[idx] = true
			continue
		}
		root := db.DomainKey(target)
		if root == "" {
			root = target
		}
		if decision := s.megaDomainDecisionFor(context.Background(), root); decision.Skip {
			consumed[idx] = true
			irreversible[idx] = true
			megaDropped = append(megaDropped, trimmed+"\tmega_domain\t"+decision.Reason)
			s.recordFeedClassEvent(0, trimmed, feedClassEvent{
				Class: feedClassAssetInventory, Source: "feed", Status: "dropped",
				Reason: "mega_domain:" + decision.Reason,
			})
			if s.m != nil {
				_ = s.m.recordDiscoveryMetric(0, "feed", trimmed, "dropped")
			}
			continue
		}
		batchCreated[target] = true
		candidates = append(candidates, feedCandidate{line: idx, target: target})
	}
	resolvedTargets := make([]string, len(candidates))
	for i, candidate := range candidates {
		resolvedTargets[i] = candidate.target
	}
	resolved := resolveFeedTargets(resolvedTargets)
	// Keep a successful reservation and its task creation in the same critical
	// section as emergency-stop enumeration.
	s.concMu.Lock()
	defer s.concMu.Unlock()
	if !s.campaignEnabled() {
		return 0, false
	}
	for _, candidate := range candidates {
		if !resolved[candidate.target] {
			consumed[candidate.line] = true
			irreversible[candidate.line] = true
			s.recordFeedRejection(0, path, candidate.target, "domain", "unresolvable_target")
			if s.m != nil && s.m.pg != nil {
				if err := s.m.pg.MarkDNSNegative(candidate.target); err != nil {
					log.Printf("[feed] mark DNS-negative failed: %v", err)
				}
			}
			continue
		}
		if ok, _ := s.m.campaignAdmitTarget(candidate.target, workers); !ok {
			// Capacity exhausted: this and every later target line stay queued.
			break
		}
		if s.campaignAdmissionFn != nil {
			s.campaignAdmissionFn()
		}
		consumed[candidate.line] = true
		selected = append(selected, candidate.target)
		active, slots, activeLimit, budget := s.m.campaignSchedulerSnapshot()
		admissions[candidate.target] = campaignAdmissionSnapshot{Active: active, Slots: slots, Limit: activeLimit, Budget: budget}
	}
	keep := make([]string, 0, len(lines)-len(selected))
	for idx, line := range lines {
		if consumed[idx] {
			continue
		}
		keep = append(keep, line)
	}
	if len(megaDropped) > 0 {
		log.Printf("[feed] %d root(s) skipped by the mega-domain rule", len(megaDropped))
		logFile, _ := os.OpenFile(filepath.Join(filepath.Dir(path), "rejected.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if logFile != nil {
			for _, row := range megaDropped {
				_, _ = logFile.WriteString(row + "\n")
			}
			_ = logFile.Close()
		}
	}
	if len(threatDropped) > 0 {
		log.Printf("[feed] %d advisory URL(s) classified threat_intel and not enqueued", len(threatDropped))
		logFile, _ := os.OpenFile(filepath.Join(filepath.Dir(path), "rejected.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if logFile != nil {
			for _, target := range threatDropped {
				_, _ = logFile.WriteString(target + "\tthreat_intel\tadvisory URL is context, not a target\n")
				s.recordFeedClassEvent(0, target, feedClassEvent{
					Class: feedClassThreatIntel, Source: "feed", Status: "dropped", Reason: "threat_intel_url",
				})
				if s.m != nil {
					_ = s.m.recordDiscoveryMetric(0, "feed", target, "dropped")
				}
			}
			_ = logFile.Close()
		}
	}
	if len(selected) == 0 {
		if err := os.WriteFile(path, []byte(strings.Join(keep, "\n")), 0o600); err != nil {
			log.Printf("[feed] could not rewrite %s: %v", path, err)
		}
		return 0, false
	}
	// The campaign path creates the tasks without starting them; the delayed
	// start below applies jitter, the burst gate and telemetry once the task id
	// exists.
	start := false
	req := intakeRequest{Targets: selected, Start: &start}
	body, _ := json.Marshal(req)
	rec := httptest.NewRecorder()
	request := httptest.NewRequest("POST", "/api/intake", bytes.NewReader(body))
	ctx := context.WithValue(request.Context(), feedTargetsResolvedKey{}, true)
	s.intake(rec, request.WithContext(context.WithValue(ctx, admissionSourceKey{}, db.TaskAdmissionFeed)))
	if rec.Code != 200 && rec.Code != 400 {
		class := fmt.Sprintf("intake_http_%d", rec.Code)
		s.recordFeedIntakeFailure(class)
		for _, target := range selected {
			s.m.campaignReleaseTargetWithError(target, class)
		}
		// Persist irreversible drops only; selected lines stay queued for retry.
		retry := make([]string, 0, len(lines))
		for idx, line := range lines {
			if !irreversible[idx] {
				retry = append(retry, line)
			}
		}
		if err := os.WriteFile(path, []byte(strings.Join(retry, "\n")), 0o600); err != nil {
			log.Printf("[feed] could not rewrite %s after intake failure: %v", path, err)
		}
		return 0, true
	}
	s.recordFeedIntakeSuccess()
	rejected := 0
	var out struct {
		Targets []intakeTargetResult `json:"targets"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	created := map[string]intakeTargetResult{}
	for _, t := range out.Targets {
		if t.Status == "created" {
			created[t.Target] = t
			continue
		}
		if t.Status == "rejected" || t.Status == "error" || t.Status == "duplicate" {
			rejected++
			s.m.campaignReleaseTarget(t.Target)
			_ = s.m.recordDiscoveryMetric(0, "feed", t.Target, "dropped")
		}
	}
	for _, target := range selected {
		if _, ok := created[target]; ok {
			continue
		}
		canonical := target
		if v, _, err := normalizeIntakeTarget(target); err == nil {
			canonical = v
		}
		if _, ok := created[canonical]; ok {
			continue
		}
		s.m.campaignReleaseTarget(target)
	}
	if rejected > 0 {
		log.Printf("[feed] %d target(s) rejected; see feed/rejected.log", rejected)
		logFile, _ := os.OpenFile(filepath.Join(filepath.Dir(path), "rejected.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if logFile != nil {
			for _, t := range out.Targets {
				if t.Status == "rejected" || t.Status == "error" {
					_, _ = logFile.WriteString(t.Target + "\t" + sanitizeFeedRejectionReason(t.Error) + "\n")
				}
			}
			_ = logFile.Close()
		}
	}
	if err := os.WriteFile(path, []byte(strings.Join(keep, "\n")), 0o600); err != nil {
		log.Printf("[feed] could not rewrite %s: %v", path, err)
		return 0, false
	}
	for target, result := range created {
		taskID, err := strconv.ParseInt(result.TaskID, 10, 64)
		if err != nil || taskID <= 0 || s.m == nil {
			continue
		}
		if err := s.m.campaignAttachTask(target, taskID); err != nil {
			log.Printf("[feed] attach campaign reservation for task %d: %v", taskID, err)
			s.m.campaignReleaseTarget(target)
			continue
		}
		task, ok := s.m.Task(result.TaskID)
		if !ok || task == nil {
			continue
		}
		_ = s.m.recordDiscoveryMetric(taskID, "feed", target, "promoted")
		snapshot := admissions[target]
		kind := result.Kind
		seedText := fmt.Sprintf("Intake target %s (%s): %s %s", result.Target, kind, defaultIntakeGoal, defaultIntakeGoal)
		pressure := "normal"
		if s.m.campaignProviderPaused("feed", time.Now()) {
			pressure = "paused"
		}
		s.scheduleCampaignStart(task, campaignStartRecord{
			Target: target, ActiveTargets: snapshot.Active, LeasedSlots: snapshot.Slots,
			RequestedCap: snapshot.Limit, EffectiveCap: snapshot.Budget,
			ProviderPressure: pressure, ExitStatus: "queued",
		}, seedText)
	}
	if err := writeProcessedLog(filepath.Dir(path), time.Now(), processedEntries(selected, out.Targets)); err != nil {
		log.Printf("[feed] processed log unavailable: %v", err)
	}
	log.Printf("[feed] processed %d target(s)", len(selected))
	return len(selected), false
}

// sanitizeFeedRejectionReason maps an intake result error to a stable reason
// code for rejected.log. Unknown errors (which may carry raw DB/tool text)
// collapse to intake_error so no SQLSTATE or message text reaches the log.
func sanitizeFeedRejectionReason(reason string) string {
	switch reason {
	case "unresolvable_target", "invalid_target", "empty_target", "unsupported_ioc_type",
		"bracket_junk", "static_asset", "invalid_url", "placeholder_label":
		return reason
	default:
		return "intake_error"
	}
}

// resolveFeedTargets resolves a bounded batch before an intake tick. A stalled
// lookup is rejected when the batch deadline expires, leaving the ticker free.
func resolveFeedTargets(targets []string) map[string]bool {
	resolved := make(map[string]bool, len(targets))
	if len(targets) == 0 {
		return resolved
	}
	type result struct {
		target string
		ok     bool
	}
	ctx, cancel := context.WithTimeout(context.Background(), feedResolverTimeout)
	defer cancel()
	resolver := feedTargetResolver
	jobs := make(chan string, len(targets))
	results := make(chan result, len(targets))
	for _, target := range targets {
		jobs <- target
	}
	close(jobs)
	workers := feedResolverWorkers
	if workers > len(targets) {
		workers = len(targets)
	}
	for i := 0; i < workers; i++ {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case target, ok := <-jobs:
					if !ok {
						return
					}
					result := result{target: target, ok: resolver(target)}
					select {
					case results <- result:
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}
	for remaining := len(targets); remaining > 0; remaining-- {
		select {
		case result := <-results:
			resolved[result.target] = result.ok
		case <-ctx.Done():
			return resolved
		}
	}
	return resolved
}

type feedProcessed struct {
	Target string
	TaskID string
	Status string
}

func processedEntries(targets []string, results []intakeTargetResult) []feedProcessed {
	byTarget := make(map[string]intakeTargetResult, len(results))
	for _, r := range results {
		byTarget[r.Target] = r
	}
	out := make([]feedProcessed, 0, len(targets))
	for _, target := range targets {
		r, ok := byTarget[target]
		if !ok {
			if canonical, _, err := normalizeIntakeTarget(target); err == nil {
				r = byTarget[canonical]
			}
		}
		status := r.Status
		if status == "" {
			status = "unknown"
		}
		out = append(out, feedProcessed{Target: target, TaskID: r.TaskID, Status: status})
	}
	return out
}

func writeProcessedLog(dir string, at time.Time, entries []feedProcessed) error {
	if len(entries) == 0 {
		return nil
	}
	f, err := os.OpenFile(filepath.Join(dir, "processed.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open processed log: %w", err)
	}
	defer f.Close()
	ts := at.UTC().Format(time.RFC3339)
	for _, e := range entries {
		if _, err := fmt.Fprintf(f, "%s\t%s\t%s\t%s\n", ts, e.Target, e.TaskID, e.Status); err != nil {
			return fmt.Errorf("write processed log: %w", err)
		}
	}
	return nil
}

// enqueueDiscoveredTargets writes newly discovered targets into the feed,
// clamped to the per-cycle cap and deduped through target_leases.
func (s *Server) enqueueDiscoveredTargets(targets []string, kind string) {
	if !s.campaignEnabled() || !s.feedEnabled() {
		return
	}
	limit := feedMaxPerCycle()
	if s.m == nil || s.m.pg == nil {
		log.Printf("[feed] enqueue skipped: database unavailable")
		return
	}
	claim := targetClaimFunc(s.m.pg.ClaimTargetLease)
	n, err := enqueueFeedTargets(targetFeedPath(), targets, kind, limit, claim)
	if err != nil {
		log.Printf("[feed] enqueue discovered targets failed: %v", err)
		return
	}
	log.Printf("[feed] enqueued %d discovered target(s) (kind=%s cap=%d)", n, kind, limit)
}

func isNeverStartApex(root string) bool {
	root = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(root), "."))
	if root == "" {
		return false
	}
	for _, apex := range megaDomainNeverStart() {
		if root == apex || strings.HasSuffix(root, "."+apex) {
			return true
		}
	}
	if env := os.Getenv("FORGE_CAMPAIGN_NEVER_START_APEXES"); env != "" {
		for _, item := range strings.Split(env, ",") {
			item = strings.ToLower(strings.TrimSpace(item))
			if item != "" && (root == item || strings.HasSuffix(root, "."+item)) {
				return true
			}
		}
	}
	return false
}

func enqueueFeedTargets(path string, targets []string, kind string, max int, claim targetClaimFunc) (int, error) {
	n, _, err := enqueueFeedTargetsConsumed(path, targets, kind, max, claim)
	return n, err
}

func enqueueFeedTargetsConsumed(path string, targets []string, kind string, max int, claim targetClaimFunc) (int, int, error) {
	if len(targets) == 0 || max <= 0 {
		return 0, 0, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return 0, 0, fmt.Errorf("create feed directory: %w", err)
	}

	feedFileMu.Lock()
	defer feedFileMu.Unlock()

	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return 0, 0, fmt.Errorf("read target feed: %w", err)
	}
	existing := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			existing[strings.ToLower(trimmed)] = true
			if norm, _, err := normalizeIntakeTarget(trimmed); err == nil {
				existing[strings.ToLower(norm)] = true
			}
		}
	}

	seen := make(map[string]bool, len(targets))
	var added []string
	consumed := 0
	for i, rawTarget := range targets {
		if len(added) >= max {
			break
		}
		target := strings.TrimSpace(rawTarget)
		if target == "" || strings.HasPrefix(target, "#") {
			consumed = i + 1
			continue
		}
		if strings.Contains(target, "://") {
			u, err := url.Parse(target)
			if err != nil || u.Hostname() == "" {
				log.Printf("[feed] rejected invalid target %q", target)
				consumed = i + 1
				continue
			}
			target = u.Hostname()
		}
		canonical, _, err := normalizeIntakeTarget(target)
		if err != nil {
			log.Printf("[feed] rejected invalid target %q: %v", target, err)
			consumed = i + 1
			continue
		}
		target = canonical

		// Candidate plausibility check runs FIRST before apex gating (Issue 2)
		if ok, reason := isPlausibleTarget(target, kind); !ok {
			log.Printf("[feed] rejected implausible target %q: %s", target, reason)
			consumed = i + 1
			continue
		}

		if isNeverStartApex(target) {
			log.Printf("[feed] dropped target in never-start apex %q", target)
			consumed = i + 1
			continue
		}

		apex, isApex := db.RootDomain(target)
		if !isApex && net.ParseIP(target) == nil && apex != "" && apex != target {
			if isNeverStartApex(apex) {
				log.Printf("[feed] dropped target %q: apex %q is never-start", target, apex)
				consumed = i + 1
				continue
			}
			apexKey := strings.ToLower(apex)
			if !seen[apexKey] && !existing[apexKey] {
				if ok, _ := isPlausibleTarget(apex, "root_domain"); ok && feedTargetResolver(apex) {
					apexWon := true
					if claim != nil {
						won, claimErr := claim(apex, "root_domain")
						if claimErr != nil {
							return len(added), consumed, fmt.Errorf("claim target lease %q: %w", apex, claimErr)
						}
						apexWon = won
					}
					if apexWon {
						added = append(added, apex)
						seen[apexKey] = true
						if len(added) >= max {
							// Apex took last slot; candidate itself did not land.
							// Leave consumed at previous count so candidate is retried (Issue 1).
							break
						}
					}
				}
			}
		}

		key := strings.ToLower(target)
		if seen[key] || existing[key] {
			consumed = i + 1
			continue
		}
		if dnsNegativeCheckFn != nil {
			if active, err := dnsNegativeCheckFn(target); err != nil {
				log.Printf("[feed] DNS-negative check failed for %q: %v", target, err)
			} else if active {
				consumed = i + 1
				continue
			}
		}
		if !feedTargetResolver(target) {
			log.Printf("[feed] rejected unresolvable target %q", target)
			if dnsNegativeMarkFn != nil {
				if err := dnsNegativeMarkFn(target); err != nil {
					log.Printf("[feed] mark DNS-negative failed for %q: %v", target, err)
				}
			}
			consumed = i + 1
			continue
		}
		targetWon := true
		if claim != nil {
			targetKind := kind
			if net.ParseIP(target) != nil {
				targetKind = "ip"
			}
			won, claimErr := claim(target, targetKind)
			if claimErr != nil {
				return len(added), consumed, fmt.Errorf("claim target lease %q: %w", target, claimErr)
			}
			targetWon = won
		}
		if !targetWon {
			consumed = i + 1
			continue
		}
		added = append(added, target)
		seen[key] = true
		consumed = i + 1
	}
	if len(added) == 0 {
		return 0, consumed, nil
	}

	if len(raw) == 0 {
		raw = []byte(feedHeader + "\n")
	} else if raw[len(raw)-1] != '\n' {
		raw = append(raw, '\n')
	}
	var b strings.Builder
	b.Write(raw)
	for _, target := range added {
		b.WriteString(target)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		return 0, consumed, fmt.Errorf("append target feed: %w", err)
	}
	return len(added), consumed, nil
}

// enqueueDiscoveredTarget appends one discovered target to the feed. Called from
// the worker insert path through the enrichment sink, so a discovery anywhere in a
// task extends the engagement (owner-accepted runaway scope, bounded per target by
// the lease table).
func (m *Manager) enqueueDiscoveredTarget(taskID int64, kind, target string) {
	if m == nil || m.pg == nil || !campaignEnabled(m.pg) {
		return
	}
	n, err := enqueueFeedTargets(targetFeedPath(), []string{target}, kind, feedMaxPerCycle(), m.pg.ClaimTargetLease)
	if err != nil {
		log.Printf("[feed] enqueue discovered target failed: %v", err)
		return
	}
	if n > 0 {
		m.recordTargetAutoAdd(taskID, kind, target)
	}
}

// recordTargetAutoAdd writes the audit row for an autonomous target-list growth.
// The row is an audit record, not an approval: nobody is asked to confirm it.
func (m *Manager) recordTargetAutoAdd(taskID int64, kind, target string) {
	if taskID <= 0 {
		return
	}
	var expID int64
	if err := m.pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&expID); err != nil {
		log.Printf("[feed] target_auto_add audit skipped: task %d: %v", taskID, err)
		return
	}
	meta, _ := json.Marshal(map[string]any{
		"target":     target,
		"provenance": kind,
		"discoverer": "discovery-pipeline",
		"task_id":    taskID,
	})
	if _, err := m.pg.Exploration(expID).AppendActivity(db.Activity{
		Worker:   "system",
		Kind:     "target_auto_add",
		Summary:  fmt.Sprintf("Auto-added discovered %s %s to the operator target list", kind, target),
		Metadata: meta,
	}); err != nil {
		log.Printf("[feed] target_auto_add audit failed for %s %s: %v", kind, target, err)
	}
}

func (s *Server) trafficTargetEnqueueEnabled() bool {
	if s == nil || s.m == nil || s.m.pg == nil {
		return false
	}
	return s.m.pg.GetBool(settingTrafficTargetEnqueue, false)
}

func (s *Server) activeGoals() map[string]bool {
	active := map[string]bool{}
	if s == nil || s.m == nil || s.m.pg == nil {
		return active
	}
	rows, err := s.m.pg.Query(`SELECT goal FROM tasks WHERE deleted_at IS NULL`)
	if err != nil {
		return active
	}
	defer rows.Close()
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err == nil {
			g = strings.TrimSpace(g)
			if g == "" {
				continue
			}
			active[strings.ToLower(g)] = true
			if strings.Contains(g, "://") {
				if u, err := url.Parse(g); err == nil && u.Hostname() != "" {
					active[strings.ToLower(u.Hostname())] = true
					if stripped, ok := stripLeadingWWW(u.Hostname()); ok {
						active[strings.ToLower(stripped)] = true
					}
				}
			}
			if norm, _, err := normalizeIntakeTarget(g); err == nil {
				active[strings.ToLower(norm)] = true
			}
		}
	}
	return active
}

func isLocalhostOrProxy(host string, proxyAddrs ...string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return true
	}
	if h == "localhost" || h == "localhost.localdomain" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() {
			return true
		}
	}
	for _, pa := range proxyAddrs {
		pa = strings.TrimSpace(pa)
		if pa == "" {
			continue
		}
		var pHost string
		if strings.Contains(pa, "://") {
			if u, err := url.Parse(pa); err == nil {
				pHost = u.Hostname()
			}
		} else if hPart, _, err := net.SplitHostPort(pa); err == nil {
			pHost = hPart
		} else {
			pHost = pa
		}
		if pHost != "" && strings.EqualFold(h, pHost) {
			return true
		}
	}
	return false
}

func isProbedOrWildcard(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" || strings.Contains(h, "*") || strings.Contains(h, "probed") {
		return true
	}
	return false
}

// enqueueTrafficHosts extracts hosts from recorded traffic, gates them,
// and enqueues up to 10 new hosts per cycle behind the traffic_target_enqueue switch.
func (s *Server) enqueueTrafficHosts(path string) int {
	if !s.trafficTargetEnqueueEnabled() {
		return 0
	}
	if !s.campaignEnabled() || !s.feedEnabled() {
		return 0
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0
	}
	tr := s.m.Traffic()
	if tr == nil {
		return 0
	}
	hosts, err := tr.Hosts()
	if err != nil || len(hosts) == 0 {
		return 0
	}
	if strings.TrimSpace(path) == "" {
		path = targetFeedPath()
	}
	active := s.activeGoals()
	var proxyAddrs []string
	if s.m != nil {
		if p := s.m.ProxyAddr(); p != "" {
			proxyAddrs = append(proxyAddrs, p)
		}
		if g := s.m.GlobalProxy(); g != "" {
			proxyAddrs = append(proxyAddrs, g)
		}
	}
	if tr != nil {
		if p := tr.ProxyAddr(); p != "" {
			proxyAddrs = append(proxyAddrs, p)
		}
	}
	var candidates []string
	seen := map[string]bool{}
	for _, hc := range hosts {
		h := strings.TrimSpace(hc.Host)
		if isProbedOrWildcard(h) || isLocalhostOrProxy(h, proxyAddrs...) {
			continue
		}
		norm, _, err := normalizeIntakeTarget(h)
		if err != nil {
			continue
		}
		key := strings.ToLower(norm)
		if seen[key] || active[key] || isLocalhostOrProxy(key, proxyAddrs...) || isProbedOrWildcard(key) {
			continue
		}
		seen[key] = true
		candidates = append(candidates, norm)
	}
	if len(candidates) == 0 {
		return 0
	}
	claim := targetClaimFunc(s.m.pg.ClaimTargetLease)
	n, err := enqueueFeedTargets(path, candidates, "traffic", 10, claim)
	if err != nil {
		log.Printf("[feed] enqueue traffic targets failed: %v", err)
		return 0
	}
	if n > 0 {
		log.Printf("[feed] enqueued %d traffic target(s) (cap=10)", n)
	}
	return n
}

var evidenceURLRegex = regexp.MustCompile(`https?://[^\s"'<>\\]+`)

func extractFindingEvidenceHosts(in db.RecordFindingInput, prepared []db.PreparedTrafficEvidence) []string {
	var hosts []string
	seen := map[string]bool{}
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if strings.Contains(raw, "://") {
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				raw = u.Hostname()
			}
		} else if h, _, err := net.SplitHostPort(raw); err == nil && h != "" {
			raw = h
		}
		raw = strings.TrimSuffix(strings.TrimSpace(raw), ".")
		k := strings.ToLower(raw)
		if k != "" && !seen[k] {
			seen[k] = true
			hosts = append(hosts, raw)
		}
	}
	for _, p := range prepared {
		if p.Snapshot.URL != "" {
			add(p.Snapshot.URL)
		}
	}
	if in.Evidence != "" {
		var doc any
		if err := json.Unmarshal([]byte(in.Evidence), &doc); err == nil {
			extractJSONHosts(doc, add)
		}
		for _, match := range evidenceURLRegex.FindAllString(in.Evidence, -1) {
			add(match)
		}
	}
	return hosts
}

func extractJSONHosts(v any, add func(string)) {
	switch val := v.(type) {
	case map[string]any:
		for k, child := range val {
			kLower := strings.ToLower(k)
			if str, ok := child.(string); ok {
				if strings.Contains(str, "://") || kLower == "url" || kLower == "matched_at" || kLower == "host" || kLower == "target" || kLower == "endpoint" {
					add(str)
				}
			} else {
				extractJSONHosts(child, add)
			}
		}
	case []any:
		for _, item := range val {
			extractJSONHosts(item, add)
		}
	}
}

func (s *Server) enqueueFindingEvidence(in db.RecordFindingInput, prepared []db.PreparedTrafficEvidence) int {
	return s.enqueueFindingEvidencePath(in, prepared, targetFeedPath())
}

func (s *Server) enqueueFindingEvidencePath(in db.RecordFindingInput, prepared []db.PreparedTrafficEvidence, path string) int {
	if !s.campaignEnabled() || !s.feedEnabled() {
		return 0
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0
	}
	if strings.TrimSpace(path) == "" {
		path = targetFeedPath()
	}
	rawHosts := extractFindingEvidenceHosts(in, prepared)
	if len(rawHosts) == 0 {
		return 0
	}
	active := s.activeGoals()
	var proxyAddrs []string
	if s.m != nil {
		if p := s.m.ProxyAddr(); p != "" {
			proxyAddrs = append(proxyAddrs, p)
		}
		if g := s.m.GlobalProxy(); g != "" {
			proxyAddrs = append(proxyAddrs, g)
		}
	}
	var candidates []string
	seen := map[string]bool{}
	for _, h := range rawHosts {
		if isProbedOrWildcard(h) || isLocalhostOrProxy(h, proxyAddrs...) {
			continue
		}
		norm, _, err := normalizeIntakeTarget(h)
		if err != nil {
			continue
		}
		key := strings.ToLower(norm)
		if seen[key] || active[key] || isLocalhostOrProxy(key, proxyAddrs...) || isProbedOrWildcard(key) {
			continue
		}
		seen[key] = true
		candidates = append(candidates, norm)
	}
	if len(candidates) == 0 {
		return 0
	}
	const maxFindingEvidenceCap = 25
	limit := feedMaxPerCycle()
	if limit > maxFindingEvidenceCap || limit <= 0 {
		limit = maxFindingEvidenceCap
	}
	claim := targetClaimFunc(s.m.pg.ClaimTargetLease)
	n, err := enqueueFeedTargets(path, candidates, "finding_evidence", limit, claim)
	if err != nil {
		log.Printf("[feed] enqueue finding evidence targets failed: %v", err)
		return 0
	}
	if n > 0 {
		log.Printf("[feed] enqueued %d finding-evidence target(s) (cap=%d)", n, limit)
		if in.TaskID > 0 && s.m != nil {
			for _, target := range candidates {
				s.m.recordTargetAutoAdd(in.TaskID, "finding_evidence", target)
			}
		}
	}
	return n
}

const (
	feedSeedEnv          = "FORGE_FEED_SEEDS"
	feedSeedBatchEnv     = "FORGE_FEED_SEED_BATCH"
	defaultFeedSeedBatch = 5
)

func feedSeedBatch() int {
	raw := strings.TrimSpace(os.Getenv(feedSeedBatchEnv))
	if raw == "" {
		return defaultFeedSeedBatch
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return defaultFeedSeedBatch
	}
	return n
}

// feedSeedSources returns the engagement corpora that feed targets.txt when the
// operator has not configured an explicit list.
func feedSeedSources() []string {
	if raw := strings.TrimSpace(os.Getenv(feedSeedEnv)); raw != "" {
		return strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == os.PathListSeparator
		})
	}
	var out []string
	// Reference extraction is not an engagement target source. Only an explicit
	// operator import is seeded automatically; other sources require FORGE_FEED_SEEDS.
	for _, p := range []string{"imports/target-feed.json"} {
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			out = append(out, p)
		}
	}
	return out
}

// seedTargetFeed tops up the feed from the engagement corpora in bounded batches,
// so a large snapshot is placed into the same targets.txt queue gradually instead
// of creating thousands of tasks in one intake.
func (s *Server) seedTargetFeed(feedPath string) {
	if !s.campaignEnabled() || !s.feedEnabled() {
		return
	}
	sources := feedSeedSources()
	if len(sources) == 0 {
		return
	}
	n, err := seedFeedFromSources(feedPath, sources, feedSeedBatch(), s.m.pg.ClaimTargetLease)
	if err != nil {
		log.Printf("[feed] seed failed: %v", err)
		return
	}
	if n > 0 {
		log.Printf("[feed] seeded %d target(s) from engagement sources", n)
	}
}

func seedFeedFromSources(feedPath string, sources []string, batch int, claim targetClaimFunc) (int, error) {
	if batch <= 0 {
		return 0, nil
	}
	cursorPath := seedCursorPath(feedPath)
	cursor := loadSeedCursor(cursorPath)
	total := 0
	for _, src := range sources {
		items := seedTargetsFor(src)
		off := cursor[src]
		if off < 0 || off >= len(items) {
			continue
		}
		end := off + batch
		if end > len(items) {
			end = len(items)
		}
		chunk := items[off:end]
		n, consumed, err := enqueueFeedTargetsConsumed(feedPath, chunk, "seed", batch, claim)
		if err != nil {
			return total, err
		}
		cursor[src] = off + consumed
		total += n
		if n > 0 {
			break
		}
	}
	if err := saveSeedCursor(cursorPath, cursor); err != nil {
		return total, err
	}
	return total, nil
}

func seedCursorPath(feedPath string) string {
	return filepath.Join(filepath.Dir(feedPath), ".seed-cursor.json")
}

func loadSeedCursor(path string) map[string]int {
	cursor := map[string]int{}
	raw, err := os.ReadFile(path)
	if err != nil {
		return cursor
	}
	_ = json.Unmarshal(raw, &cursor)
	return cursor
}

func saveSeedCursor(path string, cursor map[string]int) error {
	raw, err := json.Marshal(cursor)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

var feedSeedCache = struct {
	sync.Mutex
	m map[string][]string
}{m: map[string][]string{}}

// seedTargetsFor reads either a target-feed.v1 JSON snapshot or a plain
// one-target-per-line file. Content is cached for the process lifetime.
func seedTargetsFor(path string) []string {
	feedSeedCache.Lock()
	defer feedSeedCache.Unlock()
	if items, ok := feedSeedCache.m[path]; ok {
		return items
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		feedSeedCache.m[path] = nil
		return nil
	}
	var items []string
	var doc struct {
		Items []struct {
			CanonicalValue string `json:"canonical_value"`
		} `json:"items"`
	}
	if json.Unmarshal(raw, &doc) == nil && len(doc.Items) > 0 {
		for _, it := range doc.Items {
			if v := strings.TrimSpace(it.CanonicalValue); v != "" {
				items = append(items, v)
			}
		}
	} else {
		for _, line := range strings.Split(string(raw), "\n") {
			if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "#") {
				items = append(items, t)
			}
		}
	}
	feedSeedCache.m[path] = items
	return items
}
