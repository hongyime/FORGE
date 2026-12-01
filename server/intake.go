package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"forge/agent/rules"
	"forge/config"
	"forge/db"
	"forge/internal/vpn"
	"golang.org/x/net/publicsuffix"
)

const (
	maxIntakeTargets   = 200
	maxIntakeBodyBytes = 1 << 20
	defaultIntakeGoal  = "Recon and enumerate the authorized target, record its assets and services, and report findings with evidence."
)

type intakeRequest struct {
	Targets       []string `json:"targets"`
	Name          string   `json:"name,omitempty"`
	Goal          string   `json:"goal,omitempty"`
	Start         *bool    `json:"start,omitempty"`
	LLMProfileIDs []int64  `json:"llm_profile_ids,omitempty"`
}

type intakeTargetResult struct {
	Target  string `json:"target"`
	Kind    string `json:"kind,omitempty"`
	AssetID int64  `json:"asset_id,omitempty"`
	TaskID  string `json:"task_id,omitempty"`
	Status  string `json:"status"`
	Error   string `json:"error,omitempty"`
}

type normalizedIntakeTarget struct {
	result     int
	value      string
	kind       string
	resolveKey string
}

// feedTargetsResolvedKey marks the process-local feed handoff after its batch
// resolver completed. It cannot be supplied by an HTTP client.
type feedTargetsResolvedKey struct{}

// admissionSourceKey is process-local: HTTP clients cannot choose a scheduling
// lane by adding a JSON field to an intake request.
type admissionSourceKey struct{}

func admissionSource(ctx context.Context) string {
	source, _ := ctx.Value(admissionSourceKey{}).(string)
	if source == db.TaskAdmissionFeed || source == db.TaskAdmissionEndpoint {
		return source
	}
	return db.TaskAdmissionManual
}

func isBlockedCodeIdentifier(domain string) bool {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	switch domain {
	case "requests.post", "requests.get", "requests.put", "requests.delete", "requests.patch", "requests.head", "requests.request":
		return true
	}
	return false
}

func validateDomainTarget(value string) (string, error) {
	value = strings.TrimSuffix(strings.TrimSpace(value), ".")
	if len(value) > 253 || !strings.Contains(value, ".") {
		return "", fmt.Errorf("not a domain or IP")
	}
	if strings.IndexFunc(value, func(r rune) bool { return r < 0x21 || r > 0x7e }) >= 0 {
		return "", fmt.Errorf("invalid domain")
	}
	if isBlockedCodeIdentifier(value) {
		return "", fmt.Errorf("blocked code identifier: %s", value)
	}
	for _, label := range strings.Split(value, ".") {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("invalid domain")
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", fmt.Errorf("invalid domain")
		}
		for _, r := range label {
			ok := r == '-' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
			if !ok {
				return "", fmt.Errorf("invalid domain")
			}
		}
	}
	value = strings.ToLower(value)
	if _, icann := publicsuffix.PublicSuffix(value); !icann {
		return "", fmt.Errorf("not an ICANN domain")
	}
	return value, nil
}

func stripLeadingWWW(host string) (string, bool) {
	labels := strings.Split(host, ".")
	if len(labels) > 0 && strings.EqualFold(labels[0], "www") {
		remainder := strings.Join(labels[1:], ".")
		if norm, err := validateDomainTarget(remainder); err == nil {
			return norm, true
		}
	}
	return host, false
}

// normalizeIntakeTarget accepts a bare domain, URL, host:port or IP and returns
// the canonical value plus the asset kind.
func normalizeIntakeTarget(raw string) (string, string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", "", fmt.Errorf("empty target")
	}
	if strings.Contains(value, "://") {
		u, err := url.Parse(value)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
			return "", "", fmt.Errorf("invalid URL")
		}
		if strings.ContainsAny(value, ";|&$`()<>\\'\"") {
			return "", "", fmt.Errorf("invalid URL")
		}
		host := u.Hostname()
		hasPathOrQuery := (u.Path != "" && u.Path != "/") || u.RawQuery != ""
		if !hasPathOrQuery {
			if stripped, ok := stripLeadingWWW(host); ok {
				return stripped, "root_domain", nil
			}
		}
		u.Fragment = ""
		return u.String(), "url", nil
	}
	if strings.Contains(value, "/") {
		host, _, _ := strings.Cut(value, "/")
		if hostPort, _, err := net.SplitHostPort(host); err == nil {
			host = hostPort
		}
		if ip := net.ParseIP(host); ip != nil {
			return normalizeIntakeTarget("https://" + value)
		}
		if _, err := validateDomainTarget(host); err == nil {
			return normalizeIntakeTarget("https://" + value)
		}
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	value = strings.TrimSuffix(strings.TrimSpace(value), ".")
	if value == "" {
		return "", "", fmt.Errorf("empty target")
	}
	if ip := net.ParseIP(value); ip != nil {
		return ip.String(), "ip", nil
	}
	if stripped, ok := stripLeadingWWW(value); ok {
		return stripped, "root_domain", nil
	}
	norm, err := validateDomainTarget(value)
	if err != nil {
		return "", "", err
	}
	return norm, "root_domain", nil
}

func (s *Server) intake(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxIntakeBodyBytes)
	var req intakeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if len(req.Targets) == 0 {
		writeErr(w, http.StatusBadRequest, "targets required")
		return
	}
	if len(req.Targets) > maxIntakeTargets {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("too many targets: max %d", maxIntakeTargets))
		return
	}
	// VPN gate with lab-target exception: lab targets (loopback, lab subnet, DVWA)
	// can run without VPN. Production targets still require VPN.
	if !config.SkipVPNCheck() {
		allLab := AllTargetsAreLab(req.Targets)
		if _, err := vpn.Status(); err != nil && !allLab {
			writeErr(w, http.StatusForbidden, fmt.Sprintf("VPN check failed: %v (set FORGE_SKIP_VPN_CHECK=1 to bypass)", err))
			return
		}
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	explicitGoal := strings.TrimSpace(req.Goal)
	proseGoal := explicitGoal
	if proseGoal == "" {
		proseGoal = defaultIntakeGoal
	}
	start := true
	if req.Start != nil {
		start = *req.Start
	}
	runID := fmt.Sprintf("intake-%d", time.Now().UnixNano())
	startedAt := time.Now().UTC()
	results := make([]intakeTargetResult, len(req.Targets))
	created, existing, failed := 0, 0, 0
	source := admissionSource(r.Context())
	candidates := make([]normalizedIntakeTarget, 0, len(req.Targets))
	for i, raw := range req.Targets {
		if ok, reason := isPlausibleTarget(raw, "domain"); !ok {
			failed++
			results[i] = intakeTargetResult{Target: strings.TrimSpace(raw), Status: "rejected", Error: reason}
			continue
		}
		value, kind, err := normalizeIntakeTarget(raw)
		if err != nil {
			failed++
			results[i] = intakeTargetResult{Target: strings.TrimSpace(raw), Status: "rejected", Error: err.Error()}
			continue
		}
		resolveKey := value
		if kind == "url" {
			u, _ := url.Parse(value)
			resolveKey = u.Hostname()
		}
		candidates = append(candidates, normalizedIntakeTarget{result: i, value: value, kind: kind, resolveKey: resolveKey})
	}
	resolved := make(map[string]bool, len(candidates))
	if r.Context().Value(feedTargetsResolvedKey{}) != nil {
		for _, candidate := range candidates {
			resolved[candidate.resolveKey] = true
		}
	} else {
		targets := make([]string, len(candidates))
		for i, candidate := range candidates {
			targets[i] = candidate.resolveKey
		}
		resolved = resolveFeedTargets(targets)
	}
	seen := map[string]bool{}
	for _, candidate := range candidates {
		value, kind := candidate.value, candidate.kind
		if !resolved[candidate.resolveKey] {
			failed++
			results[candidate.result] = intakeTargetResult{Target: value, Kind: kind, Status: "rejected", Error: "unresolvable_target"}
			continue
		}
		key := kind + ":" + value
		if seen[key] {
			results[candidate.result] = intakeTargetResult{Target: value, Kind: kind, Status: "duplicate"}
			continue
		}
		seen[key] = true

		assetID, err := s.upsertIntakeAsset(as, value, kind)
		if err != nil {
			failed++
			results[candidate.result] = intakeTargetResult{Target: value, Kind: kind, Status: "error", Error: err.Error()}
			continue
		}
		taskGoal := proseGoal
		if explicitGoal == "" {
			if _, ok := classifyTypedGoal(value); ok {
				taskGoal = value
			}
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = value + " -- " + rules.ClassifyGoal(proseGoal)
		}
		desc := fmt.Sprintf("Intake target %s (%s): %s", value, kind, proseGoal)
		// A prose goal (for example "recon") is shared by unrelated targets, so
		// it is not a safe idempotency key. Typed intake goals are the canonical
		// target and can safely reuse an existing live task.
		if taskGoal == value {
			live, err := s.m.pg.FindLiveTaskByGoal(taskGoal)
			if err != nil {
				failed++
				results[candidate.result] = intakeTargetResult{Target: value, Kind: kind, AssetID: assetID, Status: "error", Error: err.Error()}
				continue
			}
			if live != nil {
				existing++
				results[candidate.result] = intakeTargetResult{Target: value, Kind: kind, AssetID: assetID, TaskID: strconv.FormatInt(live.ID, 10), Status: "existing"}
				continue
			}
		}
		opts := db.TaskCreateOptions{Name: name, LLMProfileIDs: req.LLMProfileIDs, AdmissionSource: source}
		t, err := s.m.CreateTaskWithOptions(desc, taskGoal, opts)
		if err != nil {
			failed++
			results[candidate.result] = intakeTargetResult{Target: value, Kind: kind, AssetID: assetID, Status: "error", Error: err.Error()}
			continue
		}
		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		if s.m != nil && s.m.pg != nil && taskID > 0 {
			if err := s.m.pg.AttachTargetLeaseTask(value, kind, taskID); err != nil {
				log.Printf("[intake] attach lease task %d for %s %s: %v", taskID, kind, value, err)
			}
		}
		scopeDomain, scopeIP, scopeURL := "", "", ""
		if kind == "ip" {
			scopeIP = value
		} else if kind == "url" {
			scopeURL = value
			u, _ := url.Parse(value)
			if net.ParseIP(u.Hostname()) != nil {
				scopeIP = u.Hostname()
			}
		} else {
			scopeDomain = value
		}
		scopeKind := kind
		if kind == "url" {
			scopeKind = "service"
		}
		if err := as.AddAutoScope(taskID, scopeKind, scopeDomain, scopeURL, scopeIP); err != nil {
			failed++
			results[candidate.result] = intakeTargetResult{Target: value, Kind: kind, AssetID: assetID, Status: "error", Error: err.Error()}
			continue
		}
		if _, err := as.AttachAssetsToTask(taskID, []int64{assetID}, "Added by target intake"); err != nil {
			failed++
			results[candidate.result] = intakeTargetResult{Target: value, Kind: kind, AssetID: assetID, Status: "error", Error: err.Error()}
			continue
		}
		if start {
			s.launchTask(t, desc+" "+proseGoal, false)
		}
		created++
		results[candidate.result] = intakeTargetResult{Target: value, Kind: kind, AssetID: assetID, TaskID: t.ID, Status: "created"}
	}
	status := http.StatusOK
	if created == 0 && existing == 0 {
		status = http.StatusBadRequest
	}
	manifest := map[string]any{
		"run_id":      runID,
		"started_at":  startedAt.Format(time.RFC3339Nano),
		"finished_at": time.Now().UTC().Format(time.RFC3339Nano),
		"version":     BuildVersion,
		"request":     req,
		"goal":        proseGoal,
		"start":       start,
		"results":     results,
	}
	manifestErr := ""
	if s.m != nil && s.m.dir != "" {
		dir := filepath.Join(s.m.dir, "runs")
		if err := os.MkdirAll(dir, workspaceDirMode); err == nil {
			raw, _ := json.MarshalIndent(manifest, "", "  ")
			if err := os.WriteFile(filepath.Join(dir, runID+".json"), raw, 0o600); err != nil {
				manifestErr = "run manifest not written"
			}
		} else {
			manifestErr = "run directory unavailable"
		}
	}
	out := map[string]any{"run_id": runID, "created": created, "existing": existing, "failed": failed, "targets": results}
	if manifestErr != "" {
		out["warning"] = manifestErr
	}
	writeJSON(w, status, out)
}

func (s *Server) upsertIntakeAsset(as *db.AssetStore, value, kind string) (int64, error) {
	if kind == "ip" {
		return as.UpsertIP(db.UpsertIPReq{IP: value})
	}
	if kind == "url" {
		return as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: value})
	}
	return as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: value})
}
