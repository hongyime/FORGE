package agent

import (
	"context"
	"errors"
	"iter"
	"testing"

	"forge/db"
	"forge/internal/norma/llm"
)

type verifierProvider struct {
	req   llm.CompletionRequest
	reply string
	err   error
}

func (p *verifierProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.req = req
	if p.err != nil {
		return llm.Message{}, "", llm.Usage{}, p.err
	}
	return llm.UserText(p.reply), "", llm.Usage{}, nil
}
func (p *verifierProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func TestVerifierUsesEvidenceOnlyBoundedCompletion(t *testing.T) {
	p := &verifierProvider{reply: `{"verdict":"confirmed","rationale":"stored proof matches"}`}
	d, err := VerifyFinding(context.Background(), p, &db.DBFinding{ID: 1}, []string{"fact"}, nil)
	if err != nil || d.Verdict != db.VerdictConfirmed || p.req.MaxTokens != VerifierMaxTokens || len(p.req.Tools) != 0 {
		t.Fatalf("decision=%+v request=%+v err=%v", d, p.req, err)
	}
	for _, forbidden := range []string{"bash", "shell_", "webfetch", "websearch"} {
		for _, allowed := range VerifierToolAllowlist {
			if allowed == forbidden {
				t.Fatalf("forbidden verifier tool %q", forbidden)
			}
		}
	}
}

func TestVerifierFailureLeavesFindingQueued(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("verifier failure", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	assetID, err := d.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: "verifier-failure.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	f, err := d.Exploration(task.ExplorationID).RecordFinding(t.Context(), db.RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "xss", Severity: db.SeverityHigh, Summary: "prose", Evidence: "unstructured prose", Worker: "worker", AssetIDs: []int64{assetID}, Verdict: db.VerdictNeedsValidation})
	if err != nil {
		t.Fatal(err)
	}
	if err := RunVerifier(t.Context(), d, &verifierProvider{err: errors.New("quota exhausted")}, f.FindingID, nil); err == nil {
		t.Fatal("expected verifier error")
	}
	got, err := d.GetFinding(f.FindingID)
	if err != nil || got.Verdict != db.VerdictNeedsValidation || got.VerifierState != "queued" || got.Status != db.FindingPending {
		t.Fatalf("finding=%+v err=%v", got, err)
	}
}

func TestRunVerifierUpdatesVerdictWithoutTriage(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("verifier transition", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	assetID, err := d.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: "verifier-transition.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	f, err := d.Exploration(task.ExplorationID).RecordFinding(t.Context(), db.RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "xss", Severity: db.SeverityHigh, Summary: "prose", Evidence: "unstructured prose", Worker: "worker", AssetIDs: []int64{assetID}, Verdict: db.VerdictNeedsValidation})
	if err != nil {
		t.Fatal(err)
	}
	if err := RunVerifier(t.Context(), d, &verifierProvider{reply: `{"verdict":"rejected","rationale":"proof does not establish impact"}`}, f.FindingID, nil); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetFinding(f.FindingID)
	if err != nil || got.Verdict != db.VerdictRejected || got.VerifierState != "completed" || got.VerdictRationale == "" || got.Status != db.FindingPending {
		t.Fatalf("finding=%+v err=%v", got, err)
	}
}
