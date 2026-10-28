package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/db"
)

func writeEvidence(t *testing.T, root, rel, body string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestExtractEvidenceIOCsEmailAndAccount(t *testing.T) {
	root := t.TempDir()
	writeEvidence(t, root, "scans/login.txt", "POST /login\nuser: alice\nnote: contact Bob.Smith@Example.COM for access\n")
	writeEvidence(t, root, "scans/notes.md", "escalate via alice and Bob.Smith@example.com\n")

	files := []iocEvidenceFile{
		{Path: "scans/login.txt", Size: 90},
		{Path: "scans/notes.md", Size: 40},
	}
	items := extractEvidenceIOCs(root, files)

	var emails, accounts []extractedIOC
	for _, it := range items {
		switch it.Type {
		case "email":
			emails = append(emails, it)
		case "account":
			accounts = append(accounts, it)
		}
	}
	if len(emails) != 1 {
		t.Fatalf("email should dedupe case-insensitively, got %#v", emails)
	}
	if emails[0].Canonical != "Bob.Smith@example.com" {
		t.Fatalf("email canonical = %q", emails[0].Canonical)
	}
	if emails[0].SourceRef != "scans/login.txt" {
		t.Fatalf("source_ref must be the first evidence file, got %q", emails[0].SourceRef)
	}
	if len(accounts) != 1 || accounts[0].Value != "alice" {
		t.Fatalf("accounts = %#v", accounts)
	}
	if accounts[0].SourceRef != "scans/login.txt" {
		t.Fatalf("account source_ref = %q", accounts[0].SourceRef)
	}
}

func TestExtractEvidenceIOCsSkipsBinaryAndHugeFiles(t *testing.T) {
	root := t.TempDir()
	writeEvidence(t, root, "dump.bin", "bob@example.com\x00\x01\x02")
	writeEvidence(t, root, "big.txt", strings.Repeat("a", 2048)+" bob@example.com")
	writeEvidence(t, root, "keep.txt", "hello bob@example.com\n")
	writeEvidence(t, root, "payload.png", "bob@example.com")

	files := []iocEvidenceFile{
		{Path: "dump.bin", Size: 32},
		{Path: "big.txt", Size: maxIOCEvidenceBytes + 1},
		{Path: "keep.txt", Size: 24},
		{Path: "payload.png", Size: 16},
	}
	items := extractEvidenceIOCs(root, files)
	if len(items) != 1 {
		t.Fatalf("only the text file should yield an entity, got %#v", items)
	}
	if items[0].SourceRef != "keep.txt" {
		t.Fatalf("source_ref = %q", items[0].SourceRef)
	}
}

func TestExtractEvidenceIOCsMissingFileIsIgnored(t *testing.T) {
	root := t.TempDir()
	items := extractEvidenceIOCs(root, []iocEvidenceFile{{Path: "gone.txt", Size: 10}})
	if len(items) != 0 {
		t.Fatalf("missing file should yield nothing, got %#v", items)
	}
}

func TestSyncEvidenceIOCsWritesEntities(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	taskID := int64(956789012)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM ioc_entities WHERE task_id = $1`, taskID)
	})
	root := t.TempDir()
	writeEvidence(t, root, "auth.txt", "username: svc_deploy\nemail: netsoc@example.org\n")

	items := extractEvidenceIOCs(root, []iocEvidenceFile{{Path: "auth.txt", Size: 64}})
	if len(items) != 2 {
		t.Fatalf("expected email + account, got %#v", items)
	}
	for _, it := range items {
		if _, err := d.UpsertIOCEntity(iocEntityInputFor(taskID, it)); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := d.ListIOCEntities(taskID, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("entities = %#v", rows)
	}
	for _, row := range rows {
		if row.Source != "evidence" {
			t.Fatalf("source = %q", row.Source)
		}
		if row.SourceRef != "auth.txt" {
			t.Fatalf("source_ref = %q, want the evidence file path", row.SourceRef)
		}
	}
	emails, err := d.ListIOCEntities(taskID, "email", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(emails) != 1 || emails[0].Canonical != "netsoc@example.org" {
		t.Fatalf("email entity = %#v", emails)
	}
	accounts, err := d.ListIOCEntities(taskID, "account", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 1 || accounts[0].Value != "svc_deploy" {
		t.Fatalf("account entity = %#v", accounts)
	}
}
