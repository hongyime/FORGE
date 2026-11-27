package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"forge/db"
	"forge/evidence"
)

type failingFindingRecorder struct{}

func (failingFindingRecorder) Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error) {
	return nil, errors.New("fixture persistence failed")
}

func TestReportFindingOptionalTrafficWithoutCapture(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("TCP evidence", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	assetID, err := d.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: "tcp-evidence.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	ts.SetFindingRecorder(evidence.New(d, nil, t.TempDir()))
	notices := 0
	ts.notifyFinding = func(int64, string) { notices++ }
	for i, refs := range []string{"", `,"traffic_refs":[]`, `,"traffic_refs":null`} {
		summary := fmt.Sprintf("verified TCP fixture %d", i)
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(fmt.Sprintf(`{"vulnclass":"TCP","severity":"low","summary":%q,"asset_ids":[%d],"evidence":"command output proves the finding"%s}`, summary, assetID, refs)), nil)
		if err != nil || !strings.HasPrefix(res.Flatten(), "finding recorded: ") {
			t.Fatalf("optional traffic rejected: %v %s", err, res.Flatten())
		}
		var out db.RecordedFinding
		if err := json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &out); err != nil {
			t.Fatal(err)
		}
		f, err := d.GetFinding(out.FindingID)
		if err != nil || f == nil || len(out.Traffic.Bindings) != 0 || f.Evidence != "command output proves the finding" || f.Verdict != db.VerdictNeedsValidation || f.VerifierState != "queued" {
			t.Fatalf("lost non-HTTP evidence: %+v %v", f, err)
		}
	}
	if notices != 3 {
		t.Fatalf("successful reports notified %d times", notices)
	}
}

func TestReportFindingAtomicContract(t *testing.T) {
	old := FindingTrafficBindingEnabled
	FindingTrafficBindingEnabled = func() bool { return true }
	t.Cleanup(func() { FindingTrafficBindingEnabled = old })
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("report contract", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	assetID, err := d.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: "report-contract.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "")
	ts.ts = d.Exploration(task.ExplorationID)
	ts.taskID = task.ID
	ts.worker = "fixture"
	notices := 0
	ts.notifyFinding = func(int64, string) { notices++ }
	call := func(body string) string {
		t.Helper()
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	ts.SetFindingRecorder(failingFindingRecorder{})
	if got := call(`{"vulnclass":"TEST","summary":"fail","severity":"low","traffic_refs":[{"traffic_id":"x"}]}`); !strings.Contains(got, "persistence failed") {
		t.Fatal(got)
	}
	if notices != 0 || ts.writes.Findings != 0 {
		t.Fatal("notified before commit")
	}
	ts.SetFindingRecorder(nil)
	got := call(fmt.Sprintf(`{"vulnclass":"TEST","summary":"legacy report","severity":"low","asset_ids":[%d],"evidence":"command output"}`, assetID))
	lines := strings.SplitN(got, "\n", 2)
	if len(lines) != 2 {
		t.Fatal(got)
	}
	var out db.RecordedFinding
	if err = json.Unmarshal([]byte(lines[1]), &out); err != nil {
		t.Fatal(err)
	}
	if lines[0] != fmt.Sprintf("finding recorded: %d", out.NodeID) || out.FindingID <= 0 || notices != 1 {
		t.Fatal(got)
	}
	f, err := d.GetFinding(out.FindingID)
	if err != nil || f == nil || f.NodeID == nil || *f.NodeID != out.NodeID {
		t.Fatalf("wrong finding/node mapping: %+v %v", f, err)
	}
	if got = call(`{"vulnclass":"TEST","summary":"no storage","severity":"low","traffic_refs":[{"traffic_id":"x"}]}`); !strings.Contains(got, "finding not registered") {
		t.Fatal(got)
	}
	if notices != 1 {
		t.Fatal("failed tool triggered reporter")
	}
}

func TestReportFindingRequiresAssetAndEvidenceProvenance(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("provenance tool", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	assetID, err := d.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: "report-provenance.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	call := func(body string) string {
		t.Helper()
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	if got := call(`{"vulnclass":"TEST","severity":"low","summary":"missing asset","evidence":"proof"}`); !strings.Contains(got, "asset_ids is required") {
		t.Fatalf("missing asset result=%q", got)
	}
	if got := call(fmt.Sprintf(`{"vulnclass":"TEST","severity":"low","summary":"missing evidence","asset_ids":[%d]}`, assetID)); !strings.Contains(got, "finding requires non-empty evidence or prepared traffic evidence") {
		t.Fatalf("missing evidence result=%q", got)
	}
	if got := call(fmt.Sprintf(`{"vulnclass":"TEST","severity":"low","summary":"valid raw","asset_ids":[%d],"evidence":"command output"}`, assetID)); !strings.HasPrefix(got, "finding recorded: ") {
		t.Fatalf("valid raw result=%q", got)
	}
}
