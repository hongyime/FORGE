package enrich

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"forge/db"
)

func rdapTestEngine(t *testing.T) (*Engine, *db.DB, int64) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	taskID := int64(945678901)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM ioc_entities WHERE task_id = $1`, taskID)
		_, _ = d.Exec(`DELETE FROM ioc_rejected_pivots WHERE task_id = $1`, taskID)
	})
	e := New(d.Assets(), d, func() string { return "" }, 1)
	t.Cleanup(e.Close)

	oldGap := rdapMinGap
	rdapMinGap = 0
	t.Cleanup(func() { rdapMinGap = oldGap })
	return e, d, taskID
}

const rdapIPFixture = `{
  "handle": "NET-203-0-113-0-1",
  "name": "EXAMPLE-NET-1",
  "country": "US",
  "startAddress": "203.0.113.0",
  "endAddress": "203.0.113.255",
  "asn": "AS64500",
  "entities": [{"handle": "EXAMPLE-ORG", "roles": ["registrant"]}]
}`

const rdapDomainFixture = `{
  "ldhName": "example.com",
  "status": ["client transfer prohibited"],
  "events": [
    {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
    {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"}
  ],
  "entities": [
    {
      "handle": "376",
      "roles": ["registrar"],
      "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "RESERVED-Internet Assigned Numbers Authority"]]]
    }
  ]
}`

func TestProbeASNRecordsOrgAndASN(t *testing.T) {
	e, d, taskID := rdapTestEngine(t)

	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		if r.Header.Get("Accept") != "application/rdap+json" {
			t.Errorf("missing RDAP accept header: %q", r.Header.Get("Accept"))
		}
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = w.Write([]byte(rdapIPFixture))
	}))
	defer srv.Close()
	old := rdapIPBase
	rdapIPBase = srv.URL
	t.Cleanup(func() { rdapIPBase = old })

	e.doASN(taskID, "203.0.113.5")

	if gotPath != "/ip/203.0.113.5" {
		t.Fatalf("unexpected RDAP path %q", gotPath)
	}
	orgs, err := d.ListIOCEntities(taskID, "org", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(orgs) != 1 || orgs[0].Value != "EXAMPLE-NET-1" {
		t.Fatalf("org entity = %#v", orgs)
	}
	if orgs[0].Source != "rdap" || orgs[0].SourceRef != "203.0.113.5" || orgs[0].Confidence != 0.8 {
		t.Fatalf("org provenance = %#v", orgs[0])
	}
	if orgs[0].Attrs["country"] != "US" {
		t.Fatalf("attrs = %#v", orgs[0].Attrs)
	}
	asns, err := d.ListIOCEntities(taskID, "asn", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(asns) != 1 || asns[0].Value != "AS64500" {
		t.Fatalf("asn entity = %#v", asns)
	}
}

func TestProbeRegistrarRecordsRegistrar(t *testing.T) {
	e, d, taskID := rdapTestEngine(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/domain/example.com" {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = w.Write([]byte(rdapDomainFixture))
	}))
	defer srv.Close()
	old := rdapDomainBase
	rdapDomainBase = srv.URL
	t.Cleanup(func() { rdapDomainBase = old })

	e.doRegistrar(taskID, "example.com")

	rows, err := d.ListIOCEntities(taskID, "registrar", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("registrar entity = %#v", rows)
	}
	got := rows[0]
	if got.Value != "RESERVED-Internet Assigned Numbers Authority" {
		t.Fatalf("registrar name = %q", got.Value)
	}
	if got.Source != "rdap" || got.SourceRef != "example.com" || got.Confidence != 0.7 {
		t.Fatalf("registrar provenance = %#v", got)
	}
	if got.Attrs["registered_at"] != "1995-08-14T04:00:00Z" {
		t.Fatalf("attrs = %#v", got.Attrs)
	}
	if got.Attrs["expires_at"] != "2027-08-13T04:00:00Z" {
		t.Fatalf("expiry not captured: %#v", got.Attrs)
	}
}

func TestRDAPFailureRecordsRejectedPivot(t *testing.T) {
	e, d, taskID := rdapTestEngine(t)

	oldDelay := rdapRetryDelay
	rdapRetryDelay = 0
	t.Cleanup(func() { rdapRetryDelay = oldDelay })

	cases := []struct {
		status          int
		registrarReason string
	}{
		{http.StatusNotFound, "registrar_not_derivable"},
		{http.StatusTooManyRequests, "rdap_unavailable"},
	}
	for _, c := range cases {
		status := c.status
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"errorCode": 404}`))
		}))
		oldIP, oldDomain := rdapIPBase, rdapDomainBase
		rdapIPBase, rdapDomainBase = srv.URL, srv.URL

		e.doASN(taskID, "198.51.100.7")
		e.doRegistrar(taskID, "broken.example")

		rdapIPBase, rdapDomainBase = oldIP, oldDomain
		srv.Close()

		rows, err := d.ListRejectedPivots(taskID)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 2 {
			t.Fatalf("status %d should record 2 rejected pivots, got %#v", status, rows)
		}
		reasons := map[string]string{}
		for _, row := range rows {
			reasons[row.EntityType] = row.Reason
		}
		if reasons["asn"] != "rdap_unavailable" {
			t.Fatalf("status %d: asn reason = %q", status, reasons["asn"])
		}
		if reasons["registrar"] != c.registrarReason {
			t.Fatalf("status %d: registrar reason = %q, want %q", status, reasons["registrar"], c.registrarReason)
		}
		entities, err := d.ListIOCEntities(taskID, "", 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(entities) != 0 {
			t.Fatalf("no entity should be written on failure, got %#v", entities)
		}
		if err := d.RecordRejectedPivot(taskID, "x", "cleanup", "test"); err != nil {
			t.Fatal(err)
		}
		wipeRejected(t, d, taskID)
	}
}

func wipeRejected(t *testing.T, d *db.DB, taskID int64) {
	t.Helper()
	if _, err := d.Exec(`DELETE FROM ioc_rejected_pivots WHERE task_id = $1`, taskID); err != nil {
		t.Fatal(err)
	}
}

func TestRDAPRateLimitGap(t *testing.T) {
	old := rdapMinGap
	rdapMinGap = 60 * time.Millisecond
	t.Cleanup(func() { rdapMinGap = old })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	}))
	defer srv.Close()

	var payload struct {
		OK bool `json:"ok"`
	}
	start := time.Now()
	if err := rdapGet(srv.URL, &payload); err != nil {
		t.Fatal(err)
	}
	if !payload.OK {
		t.Fatal("payload not decoded")
	}
	if err := rdapGet(srv.URL, &payload); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < rdapMinGap {
		t.Fatalf("two RDAP requests were not rate limited: %v", elapsed)
	}
}
