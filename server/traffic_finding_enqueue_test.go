package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"forge/config"
	"forge/db"
	"forge/traffic"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func basePostgresDSN() (string, error) {
	if v := strings.TrimSpace(os.Getenv("FORGE_PG_DSN")); v != "" {
		return v, nil
	}
	if v, _, err := config.PostgresDSN(); err == nil && v != "" {
		return v, nil
	}
	return "postgres://forge:forge123@172.21.0.2:5432/postgres?sslmode=disable", nil
}

func newDisposableDB(t *testing.T) (*db.DB, string, string) {
	t.Helper()
	baseDSN, err := basePostgresDSN()
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	u, err := url.Parse(baseDSN)
	if err != nil {
		t.Skipf("invalid base DSN %q: %v", baseDSN, err)
	}
	dbName := fmt.Sprintf("forge_traffic_%d_%x", time.Now().UnixNano(), rand.Int31())
	u.Path = "/" + dbName
	testDSN := u.String()

	t.Setenv("FORGE_PG_DSN", testDSN)
	t.Setenv("FORGE_SKIP_VPN_CHECK", "1")

	pg, err := db.Open(testDSN)
	if err != nil {
		t.Fatalf("failed to open disposable db %q: %v", dbName, err)
	}

	t.Cleanup(func() {
		_ = pg.Close()
		adminDSN := *u
		adminDSN.Path = "/postgres"
		admin, aerr := sql.Open("pgx", adminDSN.String())
		if aerr == nil {
			defer admin.Close()
			_, _ = admin.Exec(fmt.Sprintf(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '%s' AND pid <> pg_backend_pid()`, dbName))
			_, _ = admin.Exec(fmt.Sprintf(`DROP DATABASE IF EXISTS "%s"`, dbName))
		}
	})
	return pg, testDSN, dbName
}

func newTestServerWithDisposableDB(t *testing.T) (*Server, *Manager, string, string) {
	t.Helper()
	_, _, dbName := newDisposableDB(t)
	dir := t.TempDir()
	m, err := NewManager(dir, ":0")
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.traffic == nil {
		m.traffic, err = traffic.Open(filepath.Join(dir, "traffic"), ":0")
		if err != nil {
			t.Fatalf("traffic.Open failed: %v", err)
		}
	}

	feedPath := filepath.Join(dir, "targets.txt")
	_ = os.WriteFile(feedPath, []byte(feedHeader+"\n"), 0o600)
	t.Setenv(feedEnv, feedPath)

	oldResolver := feedTargetResolver
	t.Cleanup(func() { feedTargetResolver = oldResolver })
	feedTargetResolver = func(string) bool { return true }

	s := newAdmissionTestServer(m, nil)
	return s, m, feedPath, dbName
}

func insertTestTraffic(t *testing.T, tr *traffic.Traffic, id, host, rawURL string) {
	t.Helper()
	now := time.Now().Unix()
	reqBody := []byte("hello request")
	respBody := []byte("hello response")
	_, err := tr.DB().Exec(`INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`, id, now, host, "GET", "/", rawURL, 200, "text/html", len(reqBody), len(respBody))
	if err != nil {
		t.Fatalf("insert test traffic %q: %v", host, err)
	}
	_, err = tr.DB().Exec(`INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`, id, []byte("GET / HTTP/1.1\r\n\r\n"), reqBody, nil, []byte("HTTP/1.1 200 OK\r\n\r\n"), respBody, nil)
	if err != nil {
		t.Fatalf("insert test traffic body %q: %v", host, err)
	}
}

func readFeedTargets(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read feed %s: %v", path, err)
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			out = append(out, trimmed)
		}
	}
	return out
}

func TestTrafficEnqueueToggleOff(t *testing.T) {
	s, m, feedPath, dbName := newTestServerWithDisposableDB(t)
	t.Logf("Running TestTrafficEnqueueToggleOff on disposable DB: %s", dbName)

	if s.trafficTargetEnqueueEnabled() {
		t.Fatal("trafficTargetEnqueueEnabled must default to false")
	}

	tr := m.Traffic()
	if tr == nil {
		t.Fatal("traffic recorder unavailable")
	}
	insertTestTraffic(t, tr, "flow1", "recorded-off.example.com", "http://recorded-off.example.com/api")

	n := s.enqueueTrafficHosts(feedPath)
	if n != 0 {
		t.Fatalf("enqueueTrafficHosts with toggle OFF returned %d, want 0", n)
	}

	targets := readFeedTargets(t, feedPath)
	if len(targets) != 0 {
		t.Fatalf("expected 0 targets in feed when toggle OFF, got %d: %v", len(targets), targets)
	}
}

func TestTrafficEnqueueToggleOn(t *testing.T) {
	s, m, feedPath, dbName := newTestServerWithDisposableDB(t)
	t.Logf("Running TestTrafficEnqueueToggleOn on disposable DB: %s", dbName)

	if err := m.SetTrafficTargetEnqueue(true); err != nil {
		t.Fatalf("SetTrafficTargetEnqueue failed: %v", err)
	}
	if !s.trafficTargetEnqueueEnabled() {
		t.Fatal("trafficTargetEnqueueEnabled should be true after setting")
	}

	tr := m.Traffic()
	insertTestTraffic(t, tr, "flow1", "sub1.target.com", "http://sub1.target.com/api")
	insertTestTraffic(t, tr, "flow2", "sub2.target.com", "http://sub2.target.com/api")

	n := s.enqueueTrafficHosts(feedPath)
	if n != 3 { // target.com (root-first) + sub1.target.com + sub2.target.com
		t.Fatalf("enqueueTrafficHosts with toggle ON returned %d, want 3", n)
	}

	targets := readFeedTargets(t, feedPath)
	if len(targets) != 3 {
		t.Fatalf("feed targets count = %d, want 3: %v", len(targets), targets)
	}
	// Verify root-first: apex target.com must appear before sub1.target.com
	if targets[0] != "target.com" {
		t.Fatalf("first target must be apex 'target.com', got %q", targets[0])
	}
}

func TestTrafficEnqueueMaxCapBounded(t *testing.T) {
	s, m, feedPath, dbName := newTestServerWithDisposableDB(t)
	t.Logf("Running TestTrafficEnqueueMaxCapBounded on disposable DB: %s", dbName)

	if err := m.SetTrafficTargetEnqueue(true); err != nil {
		t.Fatalf("SetTrafficTargetEnqueue failed: %v", err)
	}

	tr := m.Traffic()
	// Insert 15 distinct hosts
	for i := 1; i <= 15; i++ {
		host := fmt.Sprintf("host%d.example.com", i)
		insertTestTraffic(t, tr, fmt.Sprintf("flow%d", i), host, "http://"+host+"/api")
	}

	n := s.enqueueTrafficHosts(feedPath)
	if n > 10 {
		t.Fatalf("enqueued %d hosts, want bounded to max 10 per cycle", n)
	}

	targets := readFeedTargets(t, feedPath)
	if len(targets) != 10 {
		t.Fatalf("feed contains %d targets, want exactly 10", len(targets))
	}
}

func TestFindingEvidenceEnqueueBothHosts(t *testing.T) {
	s, m, feedPath, dbName := newTestServerWithDisposableDB(t)
	t.Logf("Running TestFindingEvidenceEnqueueBothHosts on disposable DB: %s", dbName)

	task, err := m.CreateTask("test finding evidence", "finding-goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask failed: %v", err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	input := db.RecordFindingInput{
		TaskID:        tid,
		ExplorationID: task.ExpID,
		VulnClass:     "sqli",
		Name:          "SQL Injection",
		Severity:      db.SeverityHigh,
		Summary:       "Found SQL injection on test endpoint",
		Evidence:      `{"matched_at": "https://evidence-host.example.com:8443/search?q=1", "detail": "error in sql syntax"}`,
		Worker:        "worker",
	}

	prepared := []db.PreparedTrafficEvidence{
		{
			Snapshot: db.TrafficEvidenceSnapshot{
				URL: "http://snap-host.example.com/login",
			},
		},
	}

	n := s.enqueueFindingEvidencePath(input, prepared, feedPath)
	if n < 2 {
		t.Fatalf("enqueueFindingEvidencePath enqueued %d, want at least 2 hosts", n)
	}

	targets := readFeedTargets(t, feedPath)
	foundSnap, foundEv := false, false
	for _, target := range targets {
		if target == "snap-host.example.com" {
			foundSnap = true
		}
		if target == "evidence-host.example.com" {
			foundEv = true
		}
	}
	if !foundSnap || !foundEv {
		t.Fatalf("want both snap-host.example.com and evidence-host.example.com in feed, got: %v", targets)
	}
}

func TestFindingEvidenceDupesCollapseToOneTask(t *testing.T) {
	s, m, feedPath, dbName := newTestServerWithDisposableDB(t)
	t.Logf("Running TestFindingEvidenceDupesCollapseToOneTask on disposable DB: %s", dbName)

	task, err := m.CreateTask("recon dupe test", "dupe-goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask failed: %v", err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)

	// Traffic snapshot URL has www.dupe-collapse.com, evidence JSON has https://dupe-collapse.com/poc
	// Both normalize to dupe-collapse.com
	input := db.RecordFindingInput{
		TaskID:        tid,
		ExplorationID: task.ExpID,
		VulnClass:     "xss",
		Name:          "Reflected XSS",
		Severity:      db.SeverityMedium,
		Summary:       "XSS in search parameter",
		Evidence:      `{"url": "https://dupe-collapse.com/search?q=<script>"}`,
		Worker:        "worker",
	}
	prepared := []db.PreparedTrafficEvidence{
		{
			Snapshot: db.TrafficEvidenceSnapshot{
				URL: "http://www.dupe-collapse.com/search",
			},
		},
	}

	n := s.enqueueFindingEvidencePath(input, prepared, feedPath)
	if n != 1 {
		t.Fatalf("expected 1 enqueued host for duplicate targets, got %d", n)
	}

	targets := readFeedTargets(t, feedPath)
	if len(targets) != 1 || targets[0] != "dupe-collapse.com" {
		t.Fatalf("expected exactly [dupe-collapse.com] in feed, got: %v", targets)
	}

	// Process the feed line through intake tick: exactly ONE task created
	processed := s.processFeedOnce(feedPath)
	if processed != 1 {
		t.Fatalf("processFeedOnce processed %d targets, want 1", processed)
	}

	var taskCount int
	if err := m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE goal='dupe-collapse.com' AND deleted_at IS NULL`).Scan(&taskCount); err != nil {
		t.Fatalf("query tasks: %v", err)
	}
	if taskCount != 1 {
		t.Fatalf("dupes must collapse to exactly one task, found %d tasks", taskCount)
	}
}

func TestEnqueueWWWStripped(t *testing.T) {
	s, m, feedPath, dbName := newTestServerWithDisposableDB(t)
	t.Logf("Running TestEnqueueWWWStripped on disposable DB: %s", dbName)

	if err := m.SetTrafficTargetEnqueue(true); err != nil {
		t.Fatalf("SetTrafficTargetEnqueue failed: %v", err)
	}

	tr := m.Traffic()
	insertTestTraffic(t, tr, "flow1", "www.stripped-test.com", "http://www.stripped-test.com/home")

	n := s.enqueueTrafficHosts(feedPath)
	if n != 1 {
		t.Fatalf("enqueued = %d, want 1", n)
	}

	targets := readFeedTargets(t, feedPath)
	if len(targets) != 1 || targets[0] != "stripped-test.com" {
		t.Fatalf("expected 'stripped-test.com' (www stripped), got: %v", targets)
	}
}

func TestEnqueueNeverStartApexRespected(t *testing.T) {
	s, m, feedPath, dbName := newTestServerWithDisposableDB(t)
	t.Logf("Running TestEnqueueNeverStartApexRespected on disposable DB: %s", dbName)

	t.Setenv("FORGE_CAMPAIGN_NEVER_START_APEXES", "blocked-apex.com")
	if err := m.SetTrafficTargetEnqueue(true); err != nil {
		t.Fatalf("SetTrafficTargetEnqueue failed: %v", err)
	}

	// 1. Traffic candidate under blocked apex
	tr := m.Traffic()
	insertTestTraffic(t, tr, "flow1", "sub.blocked-apex.com", "http://sub.blocked-apex.com/")
	nT := s.enqueueTrafficHosts(feedPath)
	if nT != 0 {
		t.Fatalf("traffic enqueue must drop never-start apex, got %d enqueued", nT)
	}

	// 2. Finding evidence candidate under blocked apex
	input := db.RecordFindingInput{
		VulnClass: "rce",
		Summary:   "RCE on blocked apex",
		Evidence:  `{"url": "https://api.blocked-apex.com/exec"}`,
	}
	nF := s.enqueueFindingEvidencePath(input, nil, feedPath)
	if nF != 0 {
		t.Fatalf("finding evidence enqueue must drop never-start apex, got %d enqueued", nF)
	}

	targets := readFeedTargets(t, feedPath)
	if len(targets) != 0 {
		t.Fatalf("expected 0 targets for never-start apex, got: %v", targets)
	}
}

func TestEnqueueLocalhostAndProxySkipped(t *testing.T) {
	s, m, feedPath, dbName := newTestServerWithDisposableDB(t)
	t.Logf("Running TestEnqueueLocalhostAndProxySkipped on disposable DB: %s", dbName)

	if err := m.SetTrafficTargetEnqueue(true); err != nil {
		t.Fatalf("SetTrafficTargetEnqueue failed: %v", err)
	}

	// Set a mock global proxy
	proxyHost := "proxy.egress.internal"
	if err := m.SetGlobalProxy("http://" + proxyHost + ":8080"); err != nil {
		t.Fatalf("SetGlobalProxy failed: %v", err)
	}

	tr := m.Traffic()
	insertTestTraffic(t, tr, "f1", "localhost", "http://localhost:8080/metrics")
	insertTestTraffic(t, tr, "f2", "127.0.0.1", "http://127.0.0.1:8080/metrics")
	insertTestTraffic(t, tr, "f3", proxyHost, "http://"+proxyHost+":8080/")
	insertTestTraffic(t, tr, "f4", "probed.example.com", "http://probed.example.com/")
	insertTestTraffic(t, tr, "f5", "*.wildcard.example.com", "http://*.wildcard.example.com/")
	insertTestTraffic(t, tr, "f6", "", "")

	nT := s.enqueueTrafficHosts(feedPath)
	if nT != 0 {
		t.Fatalf("traffic enqueue must skip localhost/proxy/probed/wildcard/empty, got %d enqueued", nT)
	}

	input := db.RecordFindingInput{
		VulnClass: "info",
		Summary:   "local info leak",
		Evidence:  `{"host": "localhost", "url": "http://127.0.0.1:8080/secret", "proxy": "http://proxy.egress.internal:8080"}`,
	}
	nF := s.enqueueFindingEvidencePath(input, nil, feedPath)
	if nF != 0 {
		t.Fatalf("finding evidence enqueue must skip localhost and proxy, got %d enqueued", nF)
	}

	targets := readFeedTargets(t, feedPath)
	if len(targets) != 0 {
		t.Fatalf("expected 0 targets for localhost/proxy/probed, got: %v", targets)
	}
}

func TestFindingEvidenceHookThroughEvidenceStore(t *testing.T) {
	s, m, feedPath, dbName := newTestServerWithDisposableDB(t)
	t.Logf("Running TestFindingEvidenceHookThroughEvidenceStore on disposable DB: %s", dbName)

	task, err := m.CreateTask("hook test", "hook-goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask failed: %v", err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	assetID, err := m.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: "hook-traffic.example.com"})
	if err != nil {
		t.Fatalf("UpsertRootDomain failed: %v", err)
	}
	if _, err := m.Assets().AttachAssetsToTask(tid, []int64{assetID}, "finding hook test"); err != nil {
		t.Fatalf("AttachAssetsToTask failed: %v", err)
	}

	tr := m.Traffic()
	insertTestTraffic(t, tr, "hook-flow", "hook-traffic.example.com", "http://hook-traffic.example.com/api")

	input := db.RecordFindingInput{
		TaskID:        tid,
		ExplorationID: task.ExpID,
		VulnClass:     "cmdi",
		Name:          "Command Injection",
		Severity:      db.SeverityCritical,
		Summary:       "Command injection in ping",
		Evidence:      `{"matched_at": "https://hook-evidence.example.com/ping"}`,
		Worker:        "worker",
		AssetIDs:      []int64{assetID},
	}

	ctx := context.Background()
	recorded, err := s.evidenceStore().Record(ctx, input, []db.TrafficRef{{TrafficID: "hook-flow"}})
	if err != nil {
		t.Fatalf("evidenceStore().Record failed: %v", err)
	}
	if recorded == nil || recorded.FindingID <= 0 {
		t.Fatalf("invalid recorded finding: %#v", recorded)
	}

	targets := readFeedTargets(t, feedPath)
	foundTraffic, foundEv := false, false
	for _, target := range targets {
		if target == "hook-traffic.example.com" {
			foundTraffic = true
		}
		if target == "hook-evidence.example.com" {
			foundEv = true
		}
	}
	if !foundTraffic || !foundEv {
		t.Fatalf("hook failed to enqueue both targets, feed contains: %v", targets)
	}
}

func TestFindingEvidenceCapClampedWhenEnvHigh(t *testing.T) {
	s, _, feedPath, dbName := newTestServerWithDisposableDB(t)
	t.Logf("Running TestFindingEvidenceCapClampedWhenEnvHigh on disposable DB: %s", dbName)

	t.Setenv(feedMaxPerCycleEnv, "100")
	if cfg := feedMaxPerCycle(); cfg != 100 {
		t.Fatalf("feedMaxPerCycle() = %d, want 100", cfg)
	}

	// Prepare 35 distinct candidate hostnames in evidence JSON
	var urls []string
	for i := 1; i <= 35; i++ {
		urls = append(urls, fmt.Sprintf("https://sub%d.captest.com/vuln", i))
	}
	evidenceJSON, _ := json.Marshal(map[string]any{
		"urls": urls,
	})

	input := db.RecordFindingInput{
		VulnClass: "sqli",
		Summary:   "SQL injection across multiple subdomains",
		Evidence:  string(evidenceJSON),
	}

	n := s.enqueueFindingEvidencePath(input, nil, feedPath)
	if n > 25 {
		t.Fatalf("enqueueFindingEvidencePath enqueued %d targets, want at most 25", n)
	}
	if n != 25 {
		t.Fatalf("enqueueFindingEvidencePath enqueued %d targets, want exactly 25", n)
	}

	targets := readFeedTargets(t, feedPath)
	if len(targets) > 25 {
		t.Fatalf("feed has %d targets, want at most 25", len(targets))
	}
	if len(targets) != 25 {
		t.Fatalf("feed has %d targets, want exactly 25", len(targets))
	}
}

func TestFindingEvidenceHookPostCommitOrdering(t *testing.T) {
	s, m, feedPath, dbName := newTestServerWithDisposableDB(t)
	t.Logf("Running TestFindingEvidenceHookPostCommitOrdering on disposable DB: %s", dbName)

	task, err := m.CreateTask("order test", "order-goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask failed: %v", err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	assetID, err := m.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: "post-commit.example.com"})
	if err != nil {
		t.Fatalf("UpsertRootDomain failed: %v", err)
	}
	if _, err := m.Assets().AttachAssetsToTask(tid, []int64{assetID}, "finding hook test"); err != nil {
		t.Fatalf("AttachAssetsToTask failed: %v", err)
	}

	var hookCalled bool
	var committedFindingFound bool
	oldHook := db.FindingRecordHook
	t.Cleanup(func() { db.FindingRecordHook = oldHook })

	db.FindingRecordHook = func(ctx context.Context, in db.RecordFindingInput, prepared []db.PreparedTrafficEvidence, out *db.RecordedFinding) {
		hookCalled = true
		// Verify finding is already durably committed in PostgreSQL during hook execution
		var count int
		if err := m.pg.QueryRow(`SELECT count(*) FROM findings WHERE id=$1`, out.FindingID).Scan(&count); err == nil && count == 1 {
			committedFindingFound = true
		}
		s.enqueueFindingEvidence(in, prepared)
	}

	input := db.RecordFindingInput{
		TaskID:        tid,
		ExplorationID: task.ExpID,
		VulnClass:     "xss",
		Name:          "Stored XSS",
		Severity:      db.SeverityHigh,
		Summary:       "Stored XSS in comment profile",
		Evidence:      `{"matched_at": "https://post-commit.example.com/profile"}`,
		Worker:        "worker",
		AssetIDs:      []int64{assetID},
	}

	ctx := context.Background()
	recorded, err := s.evidenceStore().Record(ctx, input, nil)
	if err != nil {
		t.Fatalf("evidenceStore().Record failed: %v", err)
	}
	if recorded == nil || recorded.FindingID <= 0 {
		t.Fatalf("invalid recorded finding: %#v", recorded)
	}

	if !hookCalled {
		t.Fatal("FindingRecordHook was not called after commit")
	}
	if !committedFindingFound {
		t.Fatal("FindingRecordHook ran before the finding was committed to PostgreSQL")
	}

	targets := readFeedTargets(t, feedPath)
	found := false
	for _, target := range targets {
		if target == "post-commit.example.com" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("post-commit target not found in feed: %v", targets)
	}

	// Verify rollback case: hook must NEVER be called if transaction fails
	hookCalledOnRollback := false
	db.FindingRecordHook = func(ctx context.Context, in db.RecordFindingInput, prepared []db.PreparedTrafficEvidence, out *db.RecordedFinding) {
		hookCalledOnRollback = true
	}

	badIntentID := int64(999999999)
	badInput := db.RecordFindingInput{
		TaskID:        tid,
		ExplorationID: task.ExpID,
		IntentID:      badIntentID, // invalid intent ID will cause RecordFindingTx to fail
		VulnClass:     "xss",
		Summary:       "Should rollback",
		Evidence:      `{"matched_at": "https://should-rollback.example.com/xss"}`,
	}
	_, rerr := s.evidenceStore().Record(ctx, badInput, nil)
	if rerr == nil {
		t.Fatal("expected error on invalid intent_id, got nil")
	}
	if hookCalledOnRollback {
		t.Fatal("FindingRecordHook was called on rolled-back transaction!")
	}
}
