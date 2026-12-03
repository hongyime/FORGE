package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"testing/quick"

	"forge/db"
)

// TestPropertyNucleiMatchRecord is
// Feature: finding-verdict-and-outcomes, Property 2: Nuclei match record and zero model calls.
// For any nuclei JSONL record, a non-empty template id with matcher-status true
// is stored as verdict confirmed and verifier_state nuclei-match with zero model
// calls, and a record with matcher-status false inserts no confirmed finding.
// The fake recorder is the model-call boundary: it never enqueues verification
// or calls runFindingVerification, so a recorded match makes zero model calls.
func TestPropertyNucleiMatchRecord(t *testing.T) {
	f := func(tid string, matcher bool) bool {
		rec := &fakeFindingRecorder{}
		line, _ := json.Marshal(map[string]any{
			"template-id":    tid,
			"type":           "http",
			"host":           "10.0.0.5",
			"matched-at":     "http://10.0.0.5/",
			"matcher-status": matcher,
			"info":           map[string]any{"name": "n", "severity": "high"},
		})
		rep, err := recordConfirmedNuclei(context.Background(), rec, 7, "10.0.0.5", []int64{3}, line)
		if err != nil {
			return false
		}
		shouldRecord := matcher && tid != ""
		if !shouldRecord {
			return rep.Confirmed == 0 && len(rec.calls) == 0
		}
		if rep.Confirmed != 1 || len(rec.calls) != 1 {
			return false
		}
		got := rec.calls[0]
		return got.Verdict == db.VerdictConfirmed && got.VerifierState == "nuclei-match"
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 100}); err != nil {
		t.Fatal(err)
	}
}

type fakeFindingRecorder struct {
	calls []db.RecordFindingInput
}

func (f *fakeFindingRecorder) RecordFinding(_ context.Context, in db.RecordFindingInput) (*db.RecordedFinding, error) {
	f.calls = append(f.calls, in)
	return &db.RecordedFinding{FindingID: int64(len(f.calls)) + 98}, nil
}

func TestConfirmedNucleiFindingsDropsUnconfirmedAndTemplateErrors(t *testing.T) {
	raw := []byte(`{"template-id":"cves/2021/CVE-2021-41773.yaml","type":"http","host":"10.0.0.5","matched-at":"http://10.0.0.5/","matcher-status":true,"info":{"name":"Apache RCE","severity":"critical"}}
{"template-id":"cves/2020/CVE-2020-0000.yaml","type":"template-error","error":"could not compile template"}
{"template-id":"cves/2019/CVE-2019-0211.yaml","type":"http","matched-at":"http://10.0.0.5/","matcher-status":false}
not json at all
`)
	hits, ignored := confirmedNucleiFindings(raw)
	if len(hits) != 1 || hits[0].TemplateID != "cves/2021/CVE-2021-41773.yaml" {
		t.Fatalf("hits = %+v, want only the confirmed match", hits)
	}
	if ignored != 3 {
		t.Fatalf("ignored = %d, want 3 (template error, unconfirmed, invalid JSON)", ignored)
	}
}

func TestRecordConfirmedNucleiPersistsNothingForTemplateErrors(t *testing.T) {
	rec := &fakeFindingRecorder{}
	raw := []byte(`{"template-id":"cves/2020/CVE-2020-0000.yaml","type":"template-error","error":"boom"}
{"template-id":"cves/2019/CVE-2019-0211.yaml","type":"http","matched-at":"http://x/","matcher-status":false}
`)
	rep, err := recordConfirmedNuclei(context.Background(), rec, 7, "10.0.0.5", nil, raw)
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	if rep.Confirmed != 0 || len(rep.Recorded) != 0 {
		t.Fatalf("report = %+v, want zero findings", rep)
	}
	if len(rec.calls) != 0 {
		t.Fatalf("recorded %d findings for an unconfirmed run, want 0", len(rec.calls))
	}
}

func TestRecordConfirmedNucleiPersistsConfirmedMatch(t *testing.T) {
	rec := &fakeFindingRecorder{}
	raw := []byte(`{"template-id":"cves/2021/CVE-2021-41773.yaml","type":"http","matched-at":"http://10.0.0.5/","matcher-status":true,"matcher-name":"rce","info":{"name":"Apache path traversal","severity":"high"}}`)
	rep, err := recordConfirmedNuclei(context.Background(), rec, 7, "10.0.0.5", []int64{3}, raw)
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	if rep.Confirmed != 1 || len(rep.Recorded) != 1 || rep.Recorded[0] != 99 {
		t.Fatalf("report = %+v, want one recorded finding 99", rep)
	}
	if len(rec.calls) != 1 {
		t.Fatalf("RecordFinding calls = %d, want 1", len(rec.calls))
	}
	got := rec.calls[0]
	if got.TaskID != 7 || got.VulnClass != bannerConfirmVulnClass || got.Severity != db.SeverityHigh {
		t.Fatalf("record input = %+v", got)
	}
	if len(got.AssetIDs) != 1 || got.AssetIDs[0] != 3 {
		t.Fatalf("asset ids = %v, want [3]", got.AssetIDs)
	}
	if got.Name != "Apache path traversal" {
		t.Fatalf("name = %q, want the nuclei info name", got.Name)
	}
	if got.Verdict != db.VerdictConfirmed {
		t.Fatalf("verdict = %q, want deterministic confirmation", got.Verdict)
	}
	if got.VerifierState != "nuclei-match" {
		t.Fatalf("verifier_state = %q, want nuclei-match for a local matcher hit", got.VerifierState)
	}
}

func TestReadBoundedFileEmptyFileReturnsEmptySlice(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "empty.txt")
	if err := os.WriteFile(tmp, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readBoundedFile(tmp, 1024)
	if err != nil {
		t.Fatalf("readBoundedFile(empty) err = %v, want nil", err)
	}
	if len(got) != 0 {
		t.Fatalf("readBoundedFile(empty) len = %d, want 0", len(got))
	}
}
