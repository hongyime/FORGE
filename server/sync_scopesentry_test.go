package server

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"forge/db"
)

func TestScopeSentryEnqueueDiscoveredBatch(t *testing.T) {
	allowFeedTestTargets(t)
	feedPath := filepath.Join(t.TempDir(), "targets.txt")
	t.Setenv("FORGE_TARGET_FEED", feedPath)
	t.Setenv("FORGE_FEED_MAX_PER_CYCLE", "10")

	oldResolver := feedTargetResolver
	t.Cleanup(func() { feedTargetResolver = oldResolver })
	feedTargetResolver = func(string) bool { return true }

	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) - skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer pg.Close()

	domain := fmt.Sprintf("ss-%d.com", time.Now().UnixNano())
	sub1 := "sub1." + domain
	sub2 := "sub2." + domain
	sub3 := "sub3." + domain
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM target_leases WHERE target LIKE '%` + domain + `%'`)
	})

	m := &Manager{pg: pg, assets: pg.Assets()}
	s := &Server{m: m, engine: &Engine{m: m}}

	// Simulate ScopeSentry sync batch:
	// Two subdomains: sub1, sub2
	// One service URL: https://sub3/login
	subItems := []json.RawMessage{
		json.RawMessage(fmt.Sprintf(`{"host":%q}`, sub1)),
		json.RawMessage(fmt.Sprintf(`{"host":%q}`, sub2)),
	}
	svcItems := []json.RawMessage{
		json.RawMessage(fmt.Sprintf(`{"url":%q}`, "https://"+sub3+"/login")),
	}

	syncBatch := func() {
		// Type "subdomain"
		var subTargets []string
		for _, raw := range subItems {
			var it struct {
				Host string `json:"host"`
			}
			if err := json.Unmarshal(raw, &it); err == nil && it.Host != "" {
				subTargets = append(subTargets, it.Host)
			}
		}
		if len(subTargets) > 0 {
			s.enqueueDiscoveredTargets(subTargets, "subdomain")
		}

		// Type "service"
		var svcTargets []string
		for _, raw := range svcItems {
			var it struct {
				Domain string `json:"domain"`
				URL    string `json:"url"`
			}
			if err := json.Unmarshal(raw, &it); err == nil {
				target := ""
				if it.URL != "" {
					if u, err := url.Parse(strings.TrimSpace(it.URL)); err == nil && u.Hostname() != "" {
						target = u.Hostname()
					}
				}
				if target == "" {
					target = strings.TrimSpace(it.Domain)
				}
				if target != "" {
					svcTargets = append(svcTargets, target)
				}
			}
		}
		if len(svcTargets) > 0 {
			s.enqueueDiscoveredTargets(svcTargets, "subdomain")
		}
	}

	// First sync batch
	syncBatch()

	lines := readFeedLines(t, feedPath)
	// Must produce hosts and apexes
	feedContent := strings.Join(lines, "\n")
	for _, expected := range []string{domain, sub1, sub2, sub3} {
		if !strings.Contains(feedContent, expected) {
			t.Fatalf("feed missing expected host %q:\n%s", expected, feedContent)
		}
	}
	countFirst := len(lines)

	// Repeat sync: no second copy
	syncBatch()
	linesSecond := readFeedLines(t, feedPath)
	if len(linesSecond) != countFirst {
		t.Fatalf("repeat sync added duplicate lines: %v vs %v", linesSecond, lines)
	}

	// Capped test
	capDomain := fmt.Sprintf("sscap-%d.com", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM target_leases WHERE target LIKE '%` + capDomain + `%'`)
	})
	feedPathCapped := filepath.Join(t.TempDir(), "targets_capped.txt")
	t.Setenv("FORGE_TARGET_FEED", feedPathCapped)
	t.Setenv("FORGE_FEED_MAX_PER_CYCLE", "2")
	s.enqueueDiscoveredTargets([]string{"cap1." + capDomain, "cap2." + capDomain, "cap3." + capDomain}, "subdomain")
	linesCapped := readFeedLines(t, feedPathCapped)
	// Header + 2 targets (capDomain + cap1.capDomain) + trailing empty
	if len(linesCapped) != 4 {
		t.Fatalf("capped feed lines = %v (len %d), want 4 (header + 2 targets + trailing empty)", linesCapped, len(linesCapped))
	}
}
