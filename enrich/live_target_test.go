//go:build live

package enrich

// Live opt-in probe run against an authorized target:
//
//	FORGE_LIVE_TARGET=https://host/ FORGE_PG_DSN=postgres://... \
//	  go test -tags live ./enrich -run TestLiveTargetEnrichment -v
//
// It performs one TLS handshake to :443 and public RDAP/DNS lookups. It never
// runs scanning tools or sends application traffic to the target.

import (
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"forge/db"
)

func TestLiveTargetEnrichment(t *testing.T) {
	raw := strings.TrimSpace(os.Getenv("FORGE_LIVE_TARGET"))
	if raw == "" {
		t.Skip("set FORGE_LIVE_TARGET to an authorized host")
	}
	host := raw
	if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	if host == "" {
		t.Fatalf("cannot derive a host from %q", raw)
	}
	t.Logf("target host = %s", host)

	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database configured: %v", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	taskID := int64(990001)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM ioc_entities WHERE task_id = $1`, taskID)
		_, _ = d.Exec(`DELETE FROM ioc_rejected_pivots WHERE task_id = $1`, taskID)
	})

	e := New(d.Assets(), d, func() string { return "" }, 2)
	t.Cleanup(e.Close)

	e.ProbeTLS(taskID, host)
	e.ProbeRegistrar(taskID, host)
	addrs, lookupErr := net.LookupHost(host)
	if lookupErr != nil {
		t.Fatalf("DNS lookup failed for %s: %v", host, lookupErr)
	}
	for _, a := range addrs {
		if ip := net.ParseIP(a); ip != nil {
			t.Logf("ip = %s", ip.String())
			e.ProbeASN(taskID, ip.String())
		}
	}

	deadline := time.Now().Add(45 * time.Second)
	var certs []*db.IOCEntity
	for time.Now().Before(deadline) {
		certs, _ = d.ListIOCEntities(taskID, "tls_cert", 5)
		if len(certs) > 0 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if len(certs) == 0 {
		rejected, _ := d.ListRejectedPivots(taskID)
		t.Fatalf("no tls_cert captured for %s; rejected=%#v", host, rejected)
	}
	cert := certs[0]
	if len(cert.Value) != 64 {
		t.Fatalf("fingerprint is not sha256 hex: %q", cert.Value)
	}
	if cert.Source != "tls" || cert.Confidence != 0.95 {
		t.Fatalf("cert provenance = %#v", cert)
	}
	sans, _ := cert.Attrs["dns_names"].([]any)
	if len(sans) == 0 {
		t.Errorf("certificate has no SAN entries: %#v", cert.Attrs)
	}

	// Wait for the async registrar job to settle (it walks candidates + SOA), then
	// dump everything. A fixed sleep raced it and produced a misleading empty list.
	settle := time.Now().Add(60 * time.Second)
	for time.Now().Before(settle) {
		regs, _ := d.ListIOCEntities(taskID, "registrar", 5)
		rej, _ := d.ListRejectedPivots(taskID)
		haveRegistrarOutcome := len(regs) > 0
		for _, r := range rej {
			if r.EntityType == "registrar" {
				haveRegistrarOutcome = true
			}
		}
		if haveRegistrarOutcome {
			t.Logf("registrar job settled after %s", time.Since(settle.Add(-60*time.Second)))
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	entities, err := d.ListIOCEntities(taskID, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	rejected, err := d.ListRejectedPivots(taskID)
	if err != nil {
		t.Fatal(err)
	}

	t.Logf("=== %d entities ===", len(entities))
	for _, ent := range entities {
		t.Logf("%-10s %-52s src=%-6s conf=%.2f ref=%s attrs=%v",
			ent.Type, ent.Value, ent.Source, ent.Confidence, ent.SourceRef, ent.Attrs)
	}
	t.Logf("=== %d rejected pivots ===", len(rejected))
	for _, r := range rejected {
		t.Logf("%-10s %-30s reason=%s", r.EntityType, r.EntityValue, r.Reason)
	}

	var haveASN bool
	for _, ent := range entities {
		if ent.Type == "asn" && strings.HasPrefix(ent.Value, "AS") {
			haveASN = true
		}
	}
	if !haveASN {
		t.Errorf("no asn entity was recorded for %s (Cymru fallback did not fire)", host)
	}
}
