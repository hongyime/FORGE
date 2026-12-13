package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestFeed(t *testing.T, body string) string {
	t.Helper()
	allowFeedTestTargets(t)
	path := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func allowFeedTestTargets(t *testing.T) {
	t.Helper()
	oldResolver := feedTargetResolver
	feedTargetResolver = func(string) bool { return true }
	t.Cleanup(func() { feedTargetResolver = oldResolver })
}

func TestFeedEnqueueRejectsUnresolvableDomains(t *testing.T) {
	path := newTestFeed(t, feedHeader+"\n")
	oldResolver := feedTargetResolver
	t.Cleanup(func() { feedTargetResolver = oldResolver })
	feedTargetResolver = func(target string) bool { return target == "example.com" }

	n, err := enqueueFeedTargets(path, []string{"example.com", "el-tag.is"}, "root_domain", 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("enqueued = %d, want only resolvable target", n)
	}
}

func TestFeedEnqueueRejectsImplausibleTargets(t *testing.T) {
	path := newTestFeed(t, feedHeader+"\n")

	n, err := enqueueFeedTargets(path, []string{"bbbb.xsxxx.com", "valid.example.com"}, "seed", 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("enqueued = %d, want 2 (apex + valid seed)", n)
	}
	got := readFeedLines(t, path)
	want := []string{feedHeader, "example.com", "valid.example.com", ""}
	if len(got) != len(want) {
		t.Fatalf("feed = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("line %d = %q, want %q", i, got[i], want[i])
		}
	}
	if strings.Contains(strings.Join(got, "\n"), "xsxxx.com") {
		t.Fatalf("rejected implausible target injected apex: %#v", got)
	}
}

func TestIsPlausibleTarget(t *testing.T) {
	tests := []struct {
		name, target, typ, reason string
		want                      bool
	}{
		{name: "placeholder label", target: "xx.example.com", typ: "domain", reason: "placeholder_label"},
		{name: "long placeholder label", target: "bbbb.xsxxx.com", typ: "domain", reason: "placeholder_label"},
		{name: "numeric label is exempt", target: "5.11.13.94.liquidtelecom.net", typ: "domain", want: true},
		{name: "masked IP", target: "xx.xxx.xxx.xxx", typ: "ipv4", reason: "masked_ip"},
		{name: "malformed IPv4", target: "101.33.23", typ: "ipv4", reason: "invalid_ipv4"},
		{name: "file-like", target: "banner.svg", typ: "domain", reason: "static_asset"},
		{name: "bracket junk", target: "[example.com]", typ: "domain", reason: "bracket_junk"},
		{name: "path leftover", target: "/login?next=/", typ: "domain", reason: "url_path_or_query"},
		{name: "corrupted path leftover", target: "corrupted/login?next=/", typ: "domain", reason: "url_path_or_query"},
		{name: "schemeless URL", target: "example.com/path", typ: "url", want: true},
		{name: "schemeless URL with pdf", target: "example.com/path/xxx.pdf", typ: "url", reason: "static_asset"},
		{name: "schemeless URL with query", target: "example.com/login?next=/", typ: "url", want: true},
		{name: "username", target: "alice", typ: "username", reason: "unsupported_ioc_type"},
		{name: "URL host", target: "https://www.bbc.co.uk/news?x=1", typ: "url", want: true},
		{name: "static font URL", target: "https://cdn.example.com/assets/font.woff2", typ: "url", reason: "static_asset"},
		{name: "static asset path with suffix", target: "https://cdn.example.com/assets/font.woff2/probe", typ: "url", reason: "static_asset"},
		{name: "macOS metadata URL", target: "https://cdn.example.com/.DS_Store", typ: "url", reason: "static_asset"},
		{name: "dynamic PHP URL", target: "https://app.example.com/index.php", typ: "url", want: true},
		{name: "single-char label", target: "x.com", typ: "domain", want: true},
		{name: "domain", target: "yahoo.com", typ: "domain", want: true},
		{name: "IP", target: "1.1.1.1", typ: "ipv4", want: true},
		{name: "www host", target: "www.bbc.co.uk", typ: "domain", want: true},
		{name: "cloud reference", target: "aws:123456789012", typ: "cloud_ref", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, reason := isPlausibleTarget(tt.target, tt.typ)
			if got != tt.want || reason != tt.reason {
				t.Fatalf("isPlausibleTarget(%q, %q) = (%v, %q), want (%v, %q)", tt.target, tt.typ, got, reason, tt.want, tt.reason)
			}
		})
	}
}

func TestCurrentFeedPlausibilityRegression(t *testing.T) {
	for _, target := range []string{"discord.gg", "www.webscan.cc", "ycg.qq.com", "fcmit.cc", "china.mm", "5.11.13.94.liquidtelecom.net"} {
		if ok, reason := isPlausibleTarget(target, "domain"); !ok {
			t.Errorf("%s rejected as %q", target, reason)
		}
	}
	for _, target := range []string{"bbbb.xsxxx.com", "flsccc.cccc.com.cn", "wwww.ifidc.com", "wwww.0-sec.org"} {
		if ok, reason := isPlausibleTarget(target, "domain"); ok || reason != "placeholder_label" {
			t.Errorf("%s = (%v, %q), want placeholder rejection", target, ok, reason)
		}
	}
}

func TestTargetsFeedPlausibilityDryRun(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "feed_targets.txt"))
	if err != nil {
		t.Fatal(err)
	}
	passed, rejected := 0, 0
	for _, line := range strings.Split(string(raw), "\n") {
		target := strings.TrimSpace(line)
		if target == "" || strings.HasPrefix(target, "#") {
			continue
		}
		if ok, _ := isPlausibleTarget(target, "domain"); ok {
			passed++
		} else {
			rejected++
		}
	}
	if passed == 0 {
		t.Fatal("dry run found no plausible targets")
	}
	t.Logf("offline feed dry run: passed=%d rejected=%d", passed, rejected)
}

func TestRecordFeedRejection(t *testing.T) {
	s, m, taskID, feedPath := feedClassFixture(t, "rejection.example.com")
	s.recordFeedRejection(taskID, feedPath, "xx.example.com", "domain", "placeholder_label")

	rejected, err := os.ReadFile(filepath.Join(filepath.Dir(feedPath), "rejected.log"))
	if err != nil || !strings.Contains(string(rejected), "placeholder_label") {
		t.Fatalf("rejected.log = %q err=%v, want a reason", rejected, err)
	}
	event := latestFeedClassEvent(t, m, taskID)
	if event["reason"] != "placeholder_label" || event["status"] != "dropped" {
		t.Fatalf("feed event = %v, want dropped placeholder_label", event)
	}
	var n int
	if err := m.pg.QueryRow(`SELECT count(*) FROM autopilot_events WHERE task_id=$1 AND action=$2`, taskID, discoveryMetricsAction).Scan(&n); err != nil || n != 1 {
		t.Fatalf("discovery metric count = %d err=%v, want 1", n, err)
	}
}

func readFeedLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(string(raw), "\n")
}

func TestFeedEnqueuePreservesHeader(t *testing.T) {
	path := newTestFeed(t, feedHeader+"\n")

	n, err := enqueueFeedTargets(path, []string{"new.example.com"}, "subdomain", 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("enqueued = %d, want 2 (apex + subdomain)", n)
	}
	lines := readFeedLines(t, path)
	if lines[0] != feedHeader {
		t.Fatalf("header = %q, want %q", lines[0], feedHeader)
	}
	if lines[1] != "example.com" || lines[2] != "new.example.com" {
		t.Fatalf("lines = %#v, want example.com and new.example.com", lines)
	}
}

func TestFeedEnqueueRejectsNonDomainTargetsAndCanonicalizesValidValues(t *testing.T) {
	path := newTestFeed(t, feedHeader+"\n")

	n, err := enqueueFeedTargets(path, []string{
		"console.log",
		"time.time",
		" https://WWW.Example.COM/login ",
		"192.0.2.10:8443",
	}, "root_domain", 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("enqueued = %d, want 2 valid domain/IP targets", n)
	}
	lines := readFeedLines(t, path)
	want := []string{feedHeader, "example.com", "192.0.2.10", ""}
	if len(lines) != len(want) {
		t.Fatalf("lines = %#v, want %#v", lines, want)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("line %d = %q, want %q", i, lines[i], want[i])
		}
	}
}

func TestFeedEnqueueCapAndInCallDedupe(t *testing.T) {
	// cap 2: a.example.com + b.example.com enqueue example.com and a.example.com, b.example.com waits
	path := newTestFeed(t, feedHeader+"\n")
	n, err := enqueueFeedTargets(path, []string{"a.example.com", "b.example.com"}, "subdomain", 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("enqueued = %d, want 2", n)
	}
	lines := readFeedLines(t, path)
	want := []string{feedHeader, "example.com", "a.example.com", ""}
	if len(lines) != len(want) {
		t.Fatalf("lines = %#v, want %#v", lines, want)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("line %d = %q, want %q", i, lines[i], want[i])
		}
	}

	// cap 1: only example.com written
	pathCap1 := newTestFeed(t, feedHeader+"\n")
	n1, err := enqueueFeedTargets(pathCap1, []string{"a.example.com", "b.example.com"}, "subdomain", 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n1 != 1 {
		t.Fatalf("enqueued = %d, want 1", n1)
	}
	linesCap1 := readFeedLines(t, pathCap1)
	wantCap1 := []string{feedHeader, "example.com", ""}
	if len(linesCap1) != len(wantCap1) {
		t.Fatalf("linesCap1 = %#v, want %#v", linesCap1, wantCap1)
	}
	for i := range wantCap1 {
		if linesCap1[i] != wantCap1[i] {
			t.Fatalf("line %d = %q, want %q", i, linesCap1[i], wantCap1[i])
		}
	}

	// second call for a subdomain whose apex is already in the file adds the subdomain, not a duplicate apex
	n2, err := enqueueFeedTargets(pathCap1, []string{"b.example.com"}, "subdomain", 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n2 != 1 {
		t.Fatalf("enqueued = %d, want 1", n2)
	}
	lines2 := readFeedLines(t, pathCap1)
	want2 := []string{feedHeader, "example.com", "b.example.com", ""}
	if len(lines2) != len(want2) {
		t.Fatalf("lines2 = %#v, want %#v", lines2, want2)
	}
	for i := range want2 {
		if lines2[i] != want2[i] {
			t.Fatalf("line %d = %q, want %q", i, lines2[i], want2[i])
		}
	}

	// never-start apex adds neither line
	t.Setenv("FORGE_CAMPAIGN_NEVER_START_APEXES", "blocked.com")
	pathNS := newTestFeed(t, feedHeader+"\n")
	nNS, err := enqueueFeedTargets(pathNS, []string{"sub.blocked.com"}, "subdomain", 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if nNS != 0 {
		t.Fatalf("enqueued = %d, want 0 for never-start apex", nNS)
	}
}

func TestFeedEnqueueWWWNormalization(t *testing.T) {
	path := newTestFeed(t, feedHeader+"\n")

	// www.example.com and https://www.example.com/path enqueue example.com once
	n, err := enqueueFeedTargets(path, []string{"www.example.com", "https://www.example.com/path"}, "root_domain", 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("enqueued = %d, want 1", n)
	}
	lines := readFeedLines(t, path)
	if lines[1] != "example.com" {
		t.Fatalf("line 1 = %q, want example.com", lines[1])
	}

	// second enqueue of bare host adds nothing
	n2, err := enqueueFeedTargets(path, []string{"example.com"}, "root_domain", 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n2 != 0 {
		t.Fatalf("enqueued = %d, want 0 for second enqueue of bare host", n2)
	}

	// www2 stays
	n3, err := enqueueFeedTargets(path, []string{"www2.example.com"}, "subdomain", 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n3 != 1 {
		t.Fatalf("enqueued = %d, want 1 (www2.example.com)", n3)
	}
	lines3 := readFeedLines(t, path)
	if lines3[2] != "www2.example.com" {
		t.Fatalf("line 2 = %q, want www2.example.com", lines3[2])
	}
}

func TestFeedEnqueueJunkTargetGate(t *testing.T) {
	path := newTestFeed(t, feedHeader+"\n")
	oldResolver := feedTargetResolver
	t.Cleanup(func() { feedTargetResolver = oldResolver })
	// Structural rejection must not rely on the stub resolver
	feedTargetResolver = func(string) bool { return true }

	targets := []string{
		"owner claim",
		"must not run locally",
		"requests.post",
		"requests.get",
		"normal.example.com",
	}
	n, err := enqueueFeedTargets(path, targets, "subdomain", 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	// "normal.example.com" expands to "example.com" and "normal.example.com"
	if n != 2 {
		t.Fatalf("enqueued = %d, want 2 (example.com + normal.example.com)", n)
	}
	lines := readFeedLines(t, path)
	if lines[1] != "example.com" || lines[2] != "normal.example.com" {
		t.Fatalf("lines = %#v, want example.com and normal.example.com", lines)
	}
}

func TestFeedEnqueueServiceAndEndpointThroughSink(t *testing.T) {
	path := newTestFeed(t, feedHeader+"\n")
	oldResolver := feedTargetResolver
	t.Cleanup(func() { feedTargetResolver = oldResolver })
	feedTargetResolver = func(target string) bool { return true }

	// Simulate sink receiving "api.example.com" (from HTTP service or endpoint URL https://api.example.com/a)
	n, err := enqueueFeedTargets(path, []string{"api.example.com"}, "subdomain", 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("enqueued = %d, want 2 (example.com + api.example.com)", n)
	}
	lines := readFeedLines(t, path)
	if lines[1] != "example.com" || lines[2] != "api.example.com" {
		t.Fatalf("lines = %#v, want example.com then api.example.com", lines)
	}

	// IP-only service enqueues IP and no fake root
	pathIP := newTestFeed(t, feedHeader+"\n")
	nIP, err := enqueueFeedTargets(pathIP, []string{"192.0.2.1"}, "ip", 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if nIP != 1 {
		t.Fatalf("enqueued = %d, want 1", nIP)
	}
	linesIP := readFeedLines(t, pathIP)
	if linesIP[1] != "192.0.2.1" {
		t.Fatalf("linesIP = %#v, want 192.0.2.1", linesIP)
	}
}

func TestFeedEnqueueLeaseDedupesAcrossCalls(t *testing.T) {
	path := newTestFeed(t, feedHeader+"\n")
	claimed := map[string]bool{}
	claim := func(target, kind string) (bool, error) {
		key := kind + ":" + target
		if claimed[key] {
			return false, nil
		}
		claimed[key] = true
		return true, nil
	}

	n, err := enqueueFeedTargets(path, []string{"x.example.com", "x.example.com"}, "root_domain", 10, claim)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("enqueued = %d, want 2 (apex + host)", n)
	}
	n, err = enqueueFeedTargets(path, []string{"x.example.com"}, "root_domain", 10, claim)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("second cycle enqueued = %d, want 0 for a leased target", n)
	}
}

func TestFeedProcessedLogRows(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC)
	entries := processedEntries(
		[]string{"a.example.com", "b.example.com"},
		[]intakeTargetResult{
			{Target: "a.example.com", TaskID: "101", Status: "created"},
			{Target: "b.example.com", Status: "rejected", Error: "bad"},
		},
	)
	if err := writeProcessedLog(dir, at, entries); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "processed.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("processed rows = %d, want 2: %q", len(lines), string(raw))
	}
	first := strings.Split(lines[0], "\t")
	if len(first) != 4 {
		t.Fatalf("row fields = %d, want 4: %q", len(first), lines[0])
	}
	if first[0] != "2026-10-28T12:00:00Z" {
		t.Fatalf("timestamp = %q", first[0])
	}
	if first[1] != "a.example.com" || first[2] != "101" || first[3] != "created" {
		t.Fatalf("first row = %#v", first)
	}
	second := strings.Split(lines[1], "\t")
	if second[1] != "b.example.com" || second[2] != "" || second[3] != "rejected" {
		t.Fatalf("second row = %#v", second)
	}
}

func TestFeedProcessedEntriesMatchesCanonicalTarget(t *testing.T) {
	entries := processedEntries(
		[]string{"Example.COM"},
		[]intakeTargetResult{{Target: "example.com", TaskID: "7", Status: "created"}},
	)
	if len(entries) != 1 || entries[0].TaskID != "7" || entries[0].Status != "created" {
		t.Fatalf("entries = %#v", entries)
	}
}

func TestFeedNamesTaskByTargetAndGoal(t *testing.T) {
	s, m := newCreationTestServer(t)
	path := newTestFeed(t, "137.132.21.12\n")

	if n := s.processFeedOnce(path); n != 1 {
		t.Fatalf("processed = %d, want 1", n)
	}
	var id int64
	var name, goal string
	if err := m.pg.QueryRow(`SELECT id, name, goal FROM tasks WHERE goal=$1 ORDER BY id DESC LIMIT 1`, "137.132.21.12").Scan(&id, &name, &goal); err != nil {
		t.Fatalf("created task not found: %v", err)
	}
	t.Cleanup(func() { cleanupTasks(t, m, []int64{id}) })
	if want := "137.132.21.12 -- recon"; name != want {
		t.Fatalf("task name = %q, want %q", name, want)
	}
	if goal != "137.132.21.12" {
		t.Fatalf("task goal = %q, want the typed literal so feed targets enter the ladder", goal)
	}
}

func TestProcessFeedOnceKeepsTargetsQueuedWhenVPNDown(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "nordvpn"), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FORGE_SKIP_VPN_CHECK", "")
	s, m := newCreationTestServer(t)
	target := fmt.Sprintf("vpn-queued-%d.example.com", time.Now().UnixNano())
	path := newTestFeed(t, target+"\n")

	if n := s.processFeedOnce(path); n != 0 {
		t.Fatalf("processed = %d, want 0 while VPN is unavailable", n)
	}
	if lines := readFeedLines(t, path); len(lines) != 2 || lines[0] != target || lines[1] != "" {
		t.Fatalf("feed = %#v, want queued target preserved", lines)
	}
	var count int
	if err := m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE goal=$1`, target).Scan(&count); err != nil || count != 0 {
		t.Fatalf("created tasks = %d err=%v, want 0", count, err)
	}
}

func TestProcessFeedOnceVPDDownDropsUnresolvableKeepsValid(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "nordvpn"), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FORGE_SKIP_VPN_CHECK", "")
	s, m := newCreationTestServer(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	valid := "valid-" + suffix + ".example.com"
	unresolvable := "dead-" + suffix + ".example.com"
	// newTestFeed installs an always-resolvable resolver; override after it,
	// mirroring TestProcessFeedOnceRejectsUnresolvableWithoutStallingTick.
	path := newTestFeed(t, unresolvable+"\n"+valid+"\n")
	oldResolver := feedTargetResolver
	t.Cleanup(func() { feedTargetResolver = oldResolver })
	feedTargetResolver = func(target string) bool { return target == valid }

	if n := s.processFeedOnce(path); n != 0 {
		t.Fatalf("processed = %d, want 0 while VPN is unavailable", n)
	}
	lines := readFeedLines(t, path)
	foundValid := false
	for _, line := range lines {
		if line == unresolvable {
			t.Fatalf("feed still contains unresolvable line after failed intake: %#v", lines)
		}
		if line == valid {
			foundValid = true
		}
	}
	if !foundValid {
		t.Fatalf("valid selected line was dropped on intake failure: %#v", lines)
	}
	var count int
	if err := m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE goal=$1`, valid).Scan(&count); err != nil || count != 0 {
		t.Fatalf("created tasks = %d err=%v, want 0", count, err)
	}
	var status, lastErr string
	var attempts int
	if err := m.pg.QueryRow(`SELECT status, attempts, last_error FROM campaign_work_items WHERE target=$1`, valid).Scan(&status, &attempts, &lastErr); err != nil {
		t.Fatalf("campaign row for valid target: %v", err)
	}
	if status != "done" || attempts != 1 || lastErr != "intake_http_403" {
		t.Fatalf("released reservation = status=%s attempts=%d last_error=%q, want done/1/intake_http_403", status, attempts, lastErr)
	}

	if n := s.processFeedOnce(path); n != 0 {
		t.Fatalf("second cycle processed = %d, want 0", n)
	}
	rejected, err := os.ReadFile(filepath.Join(filepath.Dir(path), "rejected.log"))
	if err != nil {
		t.Fatalf("read rejected.log: %v", err)
	}
	if got := strings.Count(string(rejected), unresolvable+"\t"); got != 1 {
		t.Fatalf("rejected.log rows for unresolvable target = %d, want 1: %q", got, rejected)
	}
	if !strings.Contains(string(rejected), "unresolvable_target") {
		t.Fatalf("rejected.log missing unresolvable_target: %q", rejected)
	}
}

func TestFeedFailureDelaySequence(t *testing.T) {
	want := []time.Duration{2, 4, 8, 16, 32, 60, 60, 60}
	for i, w := range want {
		if got := feedFailureDelay(i + 1); got != time.Duration(w)*time.Second {
			t.Fatalf("feedFailureDelay(%d) = %v, want %v", i+1, got, time.Duration(w)*time.Second)
		}
	}
	if got := feedFailureDelay(0); got != 2*time.Second {
		t.Fatalf("feedFailureDelay(0) = %v, want 2s", got)
	}
}

func TestFeedIntakeFailureStateAndReset(t *testing.T) {
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	s := &Server{feedNowFn: func() time.Time { return now }}
	s.recordFeedIntakeFailure("intake_http_403")
	s.recordFeedIntakeFailure("intake_http_403")
	if consec, class, _, has := s.feedIntakeState(); consec != 2 || class != "intake_http_403" || has {
		t.Fatalf("state = %d/%q/has=%v, want 2/intake_http_403/false", consec, class, has)
	}
	s.recordFeedIntakeSuccess()
	if consec, class, at, has := s.feedIntakeState(); consec != 0 || class != "" || !has || !at.Equal(now) {
		t.Fatalf("after success = %d/%q/%v/has=%v, want reset with stamp %v", consec, class, at, has, now)
	}
}

func TestSanitizeFeedRejectionReason(t *testing.T) {
	if got := sanitizeFeedRejectionReason("pq: deadlock detected (40P01) secret-db-text"); got != "intake_error" {
		t.Fatalf("raw DB error sanitized to %q, want intake_error", got)
	}
	if got := sanitizeFeedRejectionReason("unresolvable_target"); got != "unresolvable_target" {
		t.Fatalf("safe reason = %q, want preserved", got)
	}
	if got := sanitizeFeedRejectionReason(""); got != "intake_error" {
		t.Fatalf("empty reason = %q, want intake_error", got)
	}
}

func TestProcessFeedOnceGatesJunkBeforeIntake(t *testing.T) {
	s, m := newCreationTestServer(t)
	path := newTestFeed(t, "bbbb.xsxxx.com\n203.0.113.9\n")

	if n := s.processFeedOnce(path); n != 1 {
		t.Fatalf("processed = %d, want one valid target", n)
	}
	if got := processedCreatedIDs(t, path); len(got) != 1 {
		t.Fatalf("created task ids = %v, want one", got)
	} else {
		cleanupTasks(t, m, processedTaskIDs(t, got))
	}
	rejected, err := os.ReadFile(filepath.Join(filepath.Dir(path), "rejected.log"))
	if err != nil || !strings.Contains(string(rejected), "placeholder_label") {
		t.Fatalf("rejected.log = %q err=%v, want placeholder rejection", rejected, err)
	}
}

func TestProcessFeedOnceRejectsUnresolvableWithoutStallingTick(t *testing.T) {
	s, _ := newCreationTestServer(t)
	path := newTestFeed(t, "unresolvable.example.com\n")
	oldResolver := feedTargetResolver
	t.Cleanup(func() { feedTargetResolver = oldResolver })
	feedTargetResolver = func(string) bool { return false }

	if n := s.processFeedOnce(path); n != 0 {
		t.Fatalf("processed = %d, want no task for unresolvable target", n)
	}
	if got := readFeedLines(t, path); len(got) != 1 || got[0] != "" {
		t.Fatalf("feed = %#v, want rejected target consumed", got)
	}

	var body strings.Builder
	for i := 0; i < feedMaxPerCycle(); i++ {
		fmt.Fprintf(&body, "slow-%d.example.com\n", i)
	}
	if err := os.WriteFile(path, []byte(body.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := s.processFeedOnce(path); n != 0 {
		t.Fatalf("processed = %d, want no task for unresolvable targets", n)
	}
}

func TestResolveFeedTargetsKeepsTickerBudget(t *testing.T) {
	oldResolver := feedTargetResolver
	t.Cleanup(func() { feedTargetResolver = oldResolver })
	feedTargetResolver = func(string) bool {
		time.Sleep(3 * time.Second)
		return false
	}
	targets := make([]string, feedMaxPerCycle())
	for i := range targets {
		targets[i] = fmt.Sprintf("slow-%d.example.com", i)
	}
	started := time.Now()
	resolved := resolveFeedTargets(targets)
	if elapsed := time.Since(started); elapsed > feedResolverTimeout+500*time.Millisecond {
		t.Fatalf("feed tick took %v, want bounded by resolver timeout", elapsed)
	}
	if len(resolved) != 0 {
		t.Fatalf("resolved = %v, want timed-out lookups rejected", resolved)
	}
}

func TestSeedFeedFromSnapshotBatchesAndAdvancesCursor(t *testing.T) {
	dir := t.TempDir()
	feed := newTestFeed(t, feedHeader+"\n")
	snap := filepath.Join(dir, "target-feed.json")
	body := `{"items":[{"canonical_value":"a.example.com"},{"canonical_value":"b.example.com"},{"canonical_value":"c.example.com"}]}`
	if err := os.WriteFile(snap, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	n, err := seedFeedFromSources(feed, []string{snap}, 2, nil)
	if err != nil || n != 2 {
		t.Fatalf("first seed n=%d err=%v, want 2", n, err)
	}
	first := readFeedLines(t, feed)
	if len(first) != 4 || first[1] != "example.com" || first[2] != "a.example.com" {
		t.Fatalf("first batch = %#v, want example.com and a.example.com", first)
	}

	n, err = seedFeedFromSources(feed, []string{snap}, 2, nil)
	if err != nil || n != 2 {
		t.Fatalf("second seed n=%d err=%v, want 2", n, err)
	}
	if lines := readFeedLines(t, feed); !strings.Contains(strings.Join(lines, "\n"), "b.example.com") || !strings.Contains(strings.Join(lines, "\n"), "c.example.com") {
		t.Fatalf("third target missing: %#v", lines)
	}

	if n, err = seedFeedFromSources(feed, []string{snap}, 2, nil); err != nil || n != 0 {
		t.Fatalf("exhausted seed n=%d err=%v, want 0", n, err)
	}
	if _, err := os.Stat(seedCursorPath(feed)); err != nil {
		t.Fatalf("cursor not written: %v", err)
	}
}

func TestSeedFeedSkipsUnresolvableTargets(t *testing.T) {
	dir := t.TempDir()
	feed := newTestFeed(t, feedHeader+"\n")
	source := filepath.Join(dir, "seeds.txt")
	if err := os.WriteFile(source, []byte("requests.post\nexample.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	oldResolver := feedTargetResolver
	t.Cleanup(func() { feedTargetResolver = oldResolver })
	feedTargetResolver = func(target string) bool { return target == "example.com" }

	n, err := seedFeedFromSources(feed, []string{source}, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("seeded %d targets, want 1", n)
	}
	if got := readFeedLines(t, feed); len(got) != 3 || got[1] != "example.com" {
		t.Fatalf("feed = %#v, want only the resolvable target", got)
	}
}

func TestSeedFeedSkipsInvalidValues(t *testing.T) {
	dir := t.TempDir()
	feed := newTestFeed(t, feedHeader+"\n")
	snap := filepath.Join(dir, "seeds.txt")
	if err := os.WriteFile(snap, []byte("# comment\nexample.com\nnot a target\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := seedFeedFromSources(feed, []string{snap}, 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("seeded %d, want only example.com", n)
	}
}

func TestFeedSeedSourcesDefaultExcludesReferenceCorpus(t *testing.T) {
	t.Setenv(feedSeedEnv, "")
	for _, source := range feedSeedSources() {
		if source == "feed/references-seeds.txt" {
			t.Fatal("reference corpus must not be seeded as an engagement target source")
		}
	}
}

func TestFeedEnabledSettingDefaultsOnAndPersists(t *testing.T) {
	m, d, _ := feedSinkTestManager(t)
	s := &Server{m: m}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, settingFeedEnabled) })

	if !s.feedEnabled() {
		t.Fatal("feed must default to on")
	}
	if err := d.SetBool(settingFeedEnabled, false); err != nil {
		t.Fatal(err)
	}
	if s.feedEnabled() {
		t.Fatal("feed must stay off after the runtime switch is disabled")
	}
	if err := d.SetBool(settingFeedEnabled, true); err != nil {
		t.Fatal(err)
	}
	if !s.feedEnabled() {
		t.Fatal("feed must turn back on when the switch is re-enabled")
	}
}
