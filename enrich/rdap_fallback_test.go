package enrich

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const registrarFixture = `{
  "ldhName": "nus.edu.sg",
  "status": ["active"],
  "events": [{"eventAction": "registration", "eventDate": "1995-01-01T00:00:00Z"}],
  "entities": [
    {"handle": "REG-1", "roles": ["registrar"],
     "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Singnet Pte Ltd"]]]}
  ]
}`

// stubZoneSOA makes candidate generation deterministic (no live DNS in tests).
func stubZoneSOA(t *testing.T, apex, mname string, ok bool) {
	t.Helper()
	old := zoneSOALookup
	zoneSOALookup = func(string) (string, string, bool) { return apex, mname, ok }
	t.Cleanup(func() { zoneSOALookup = old })
}

func TestRegistrarCandidatesIncludeZoneNameserver(t *testing.T) {
	stubZoneSOA(t, "u.nus.edu", "ns1.nus.edu.sg", true)
	got := registrarCandidates("vafs.u.nus.edu")
	want := map[string]bool{"vafs.u.nus.edu": false, "u.nus.edu": false, "ns1.nus.edu.sg": false, "nus.edu.sg": false}
	for _, c := range got {
		if _, tracked := want[c]; tracked {
			want[c] = true
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("candidates %v missing %q", got, name)
		}
	}
}

func TestDoRegistrarFallsBackThroughCandidates(t *testing.T) {
	e, d, taskID := rdapTestEngine(t)
	stubZoneSOA(t, "u.nus.edu", "ns1.nus.edu.sg", true)
	oldDelay := rdapRetryDelay
	rdapRetryDelay = 0
	t.Cleanup(func() { rdapRetryDelay = oldDelay })

	var hits []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.URL.Path)
		if strings.HasSuffix(r.URL.Path, "/nus.edu.sg") {
			w.Header().Set("Content-Type", "application/rdap+json")
			_, _ = w.Write([]byte(registrarFixture))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errorCode":404}`))
	}))
	defer srv.Close()
	oldBase := rdapDomainBase
	rdapDomainBase = srv.URL
	t.Cleanup(func() { rdapDomainBase = oldBase })

	e.doRegistrar(taskID, "vafs.u.nus.edu")

	if len(hits) < 2 {
		t.Fatalf("expected multiple candidate attempts, got %v", hits)
	}
	rows, err := d.ListIOCEntities(taskID, "registrar", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Value != "Singnet Pte Ltd" {
		t.Fatalf("registrar entity = %#v (hits=%v)", rows, hits)
	}
	if rows[0].Attrs["domain"] != "nus.edu.sg" {
		t.Fatalf("attrs should record the queried registrable domain: %#v", rows[0].Attrs)
	}
	rejected, err := d.ListRejectedPivots(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rejected) != 0 {
		t.Fatalf("a successful fallback must not record a rejected pivot: %#v", rejected)
	}
}

func TestDoRegistrarAllNotFoundIsNotTransient(t *testing.T) {
	e, d, taskID := rdapTestEngine(t)
	stubZoneSOA(t, "", "", false)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	oldBase := rdapDomainBase
	rdapDomainBase = srv.URL
	t.Cleanup(func() { rdapDomainBase = oldBase })

	e.doRegistrar(taskID, "vafs.u.nus.edu")

	rejected, err := d.ListRejectedPivots(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rejected) != 1 || rejected[0].Reason != "registrar_not_derivable" {
		t.Fatalf("rejected = %#v, want registrar_not_derivable", rejected)
	}
	rows, _ := d.ListIOCEntities(taskID, "registrar", 10)
	if len(rows) != 0 {
		t.Fatalf("no registrar entity should exist: %#v", rows)
	}
}

func TestDoRegistrarServerErrorRetriesThenRecordsUnavailable(t *testing.T) {
	e, d, taskID := rdapTestEngine(t)
	stubZoneSOA(t, "", "", false)
	oldDelay := rdapRetryDelay
	rdapRetryDelay = 0
	t.Cleanup(func() { rdapRetryDelay = oldDelay })

	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	oldBase := rdapDomainBase
	rdapDomainBase = srv.URL
	t.Cleanup(func() { rdapDomainBase = oldBase })

	e.doRegistrar(taskID, "example.com")

	if got := atomic.LoadInt32(&calls); got < 2 {
		t.Fatalf("expected at least one retry, got %d call(s)", got)
	}
	rejected, err := d.ListRejectedPivots(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rejected) != 1 || rejected[0].Reason != "rdap_unavailable" {
		t.Fatalf("rejected = %#v, want rdap_unavailable", rejected)
	}
}

func TestDoRegistrarRecoversFrom429(t *testing.T) {
	e, d, taskID := rdapTestEngine(t)
	stubZoneSOA(t, "", "", false)
	oldDelay := rdapRetryDelay
	rdapRetryDelay = 0
	t.Cleanup(func() { rdapRetryDelay = oldDelay })

	var first int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.CompareAndSwapInt32(&first, 0, 1) {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = w.Write([]byte(`{"ldhName":"example.com","entities":[{"handle":"R","roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Example Registrar"]]]}]}`))
	}))
	defer srv.Close()
	oldBase := rdapDomainBase
	rdapDomainBase = srv.URL
	t.Cleanup(func() { rdapDomainBase = oldBase })

	e.doRegistrar(taskID, "example.com")

	rows, err := d.ListIOCEntities(taskID, "registrar", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Value != "Example Registrar" {
		t.Fatalf("429 should be retried and then succeed: %#v", rows)
	}
}

func TestRdapGetReturnsTypedStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	var out rdapDomain
	err := rdapGet(srv.URL, &out)
	var se *rdapStatusError
	if !errors.As(err, &se) || se.Code != http.StatusNotFound {
		t.Fatalf("err = %v, want a typed 404", err)
	}
	if rdapTransient(err) {
		t.Fatal("404 must not be classified as transient")
	}
	if !rdapTransient(&rdapStatusError{Code: http.StatusTooManyRequests}) {
		t.Fatal("429 must be transient")
	}
	if !rdapTransient(&rdapStatusError{Code: http.StatusBadGateway}) {
		t.Fatal("5xx must be transient")
	}
	_ = time.Second
}
