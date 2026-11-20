package enrich

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"forge/db"
)

func tlsTestEngine(t *testing.T) (*Engine, *db.DB, int64) {
	t.Helper()
	dsn := db.TestDSN(t)
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	taskID := int64(934567890)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM ioc_entities WHERE task_id = $1`, taskID)
		_, _ = d.Exec(`DELETE FROM ioc_rejected_pivots WHERE task_id = $1`, taskID)
	})
	e := New(d.Assets(), d, func() string { return "" }, 1)
	t.Cleanup(e.Close)
	return e, d, taskID
}

func TestProbeTLSCapturesSAN(t *testing.T) {
	e, d, taskID := tlsTestEngine(t)

	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}

	e.probeTLSAt(taskID, host, port)

	rows, err := d.ListIOCEntities(taskID, "tls_cert", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected 1 tls_cert entity, got %d", len(rows))
	}
	cert := rows[0]
	if len(cert.Value) != 64 {
		t.Fatalf("value should be a sha256 fingerprint, got %q", cert.Value)
	}
	if cert.Source != "tls" {
		t.Fatalf("source = %q", cert.Source)
	}
	if cert.SourceRef != host {
		t.Fatalf("source_ref = %q, want %q", cert.SourceRef, host)
	}
	if cert.Confidence != 0.95 {
		t.Fatalf("confidence = %v", cert.Confidence)
	}
	if cert.Canonical != cert.Value {
		t.Fatalf("canonical should equal the fingerprint: %q vs %q", cert.Canonical, cert.Value)
	}
	dnsNames, _ := cert.Attrs["dns_names"].([]any)
	if len(dnsNames) == 0 {
		t.Fatalf("SAN dns_names should be populated, attrs=%#v", cert.Attrs)
	}
	if cert.Attrs["fingerprint_sha256"] != cert.Value {
		t.Fatalf("attrs fingerprint must match value")
	}
	if nb, _ := cert.Attrs["not_before"].(string); nb == "" {
		t.Fatalf("not_before missing: %#v", cert.Attrs)
	}
	if na, _ := cert.Attrs["not_after"].(string); na == "" {
		t.Fatalf("not_after missing: %#v", cert.Attrs)
	}
	if first, ok := cert.Attrs["not_before"].(string); ok && !strings.HasSuffix(first, "Z") {
		t.Fatalf("not_before should be RFC3339 UTC, got %q", first)
	}
	for _, v := range dnsNames {
		if s, ok := v.(string); ok && s == "" {
			t.Fatalf("empty SAN entry")
		}
	}
}

func TestProbeTLSUnavailableRecordsRejectedPivot(t *testing.T) {
	e, d, taskID := tlsTestEngine(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	host, port := "127.0.0.1", itoa(int64(addr.Port))
	ln.Close()

	e.probeTLSAt(taskID, host, port)

	rows, err := d.ListRejectedPivots(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected 1 rejected pivot, got %d (%#v)", len(rows), rows)
	}
	if rows[0].EntityType != "tls_cert" || rows[0].Reason != "tls_unavailable" {
		t.Fatalf("unexpected rejection: %#v", rows[0])
	}
	entities, err := d.ListIOCEntities(taskID, "tls_cert", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entities) != 0 {
		t.Fatalf("no entity should be written when the handshake fails")
	}
}

func TestProbeTLSNonTLSPortDoesNotPanic(t *testing.T) {
	e, d, taskID := tlsTestEngine(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		_ = conn.Close()
	}()
	addr := ln.Addr().(*net.TCPAddr)

	e.probeTLSAt(taskID, "127.0.0.1", itoa(int64(addr.Port)))

	rows, err := d.ListRejectedPivots(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Reason != "tls_unavailable" {
		t.Fatalf("plain-text listener should be rejected, got %#v", rows)
	}
}

func TestProbeTLSSANEnqueuesHostnames(t *testing.T) {
	e, d, taskID := tlsTestEngine(t)

	var enqueued []struct {
		taskID int64
		kind   string
		target string
	}
	e.SetTargetSink(func(taskID int64, kind, target string) {
		enqueued = append(enqueued, struct {
			taskID int64
			kind   string
			target string
		}{taskID, kind, target})
	})

	oldCapture := captureTLSCertFn
	defer func() { captureTLSCertFn = oldCapture }()

	fakeCert := &x509.Certificate{
		Raw: []byte("fake-cert-raw-bytes-for-test"),
		Subject: pkix.Name{
			CommonName: "probed.example.com",
		},
		Issuer: pkix.Name{
			CommonName:   "Test CA",
			Organization: []string{"Test Org"},
		},
		DNSNames: []string{
			"probed.example.com", // the name just probed -> skipped
			"api.example.com",    // valid hostname -> offered to sink
			"*.example.com",      // wildcard -> skipped
			"",                   // empty name -> skipped
		},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		SerialNumber: big.NewInt(12345),
	}

	captureTLSCertFn = func(host, port string, timeout time.Duration) (*x509.Certificate, error) {
		return fakeCert, nil
	}

	e.probeTLSAt(taskID, "probed.example.com", "443")

	// Both api.example.com and *.example.com record the IOC
	rows, err := d.ListIOCEntities(taskID, "tls_cert", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected 1 tls_cert entity, got %d", len(rows))
	}
	names, _ := rows[0].Attrs["dns_names"].([]any)
	if len(names) != 4 {
		t.Fatalf("expected 4 dns_names in IOC entity attrs, got %d", len(names))
	}

	// Only api.example.com is offered to the sink
	if len(enqueued) != 1 {
		t.Fatalf("expected 1 enqueued target in sink, got %d: %+v", len(enqueued), enqueued)
	}
	if enqueued[0].kind != "subdomain" || enqueued[0].target != "api.example.com" {
		t.Fatalf("enqueued = %+v, want (subdomain, api.example.com)", enqueued[0])
	}
}
