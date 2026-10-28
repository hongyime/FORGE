package db

import (
	"testing"
	"time"
)

func approvalFixture(t *testing.T) (*DB, int64) {
	t.Helper()
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	taskID := time.Now().UnixNano()
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM task_approvals WHERE task_id = $1`, taskID); err != nil {
			t.Logf("cleanup task_approvals: %v", err)
		}
	})
	return d, taskID
}

func TestApprovalGrantAndHas(t *testing.T) {
	d, taskID := approvalFixture(t)

	if ok, err := d.HasApproval(taskID, ApprovalTargetAuthorization); err != nil || ok {
		t.Fatalf("before grant: ok=%v err=%v", ok, err)
	}
	if err := d.GrantApproval(taskID, ApprovalTargetAuthorization, "operator", "scope signed"); err != nil {
		t.Fatal(err)
	}
	if ok, err := d.HasApproval(taskID, ApprovalTargetAuthorization); err != nil || !ok {
		t.Fatalf("after grant: ok=%v err=%v", ok, err)
	}
	if ok, err := d.HasApproval(taskID, ApprovalExploit); err != nil || ok {
		t.Fatalf("unrelated kind: ok=%v err=%v", ok, err)
	}
	if err := d.GrantApproval(taskID, "not-a-kind", "", ""); err == nil {
		t.Fatal("invalid kind must fail")
	}
}

func TestApprovalListAndRegrant(t *testing.T) {
	d, taskID := approvalFixture(t)

	if err := d.GrantApproval(taskID, ApprovalTargetAuthorization, "first", "initial"); err != nil {
		t.Fatal(err)
	}
	if err := d.GrantApproval(taskID, ApprovalExploit, "second", ""); err != nil {
		t.Fatal(err)
	}
	if err := d.GrantApproval(taskID, ApprovalTargetAuthorization, "operator", "regranted"); err != nil {
		t.Fatal(err)
	}

	list, err := d.ListApprovals(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("approvals=%d, want 2 (one row per kind)", len(list))
	}
	byKind := map[string]*TaskApproval{}
	for _, a := range list {
		byKind[a.Kind] = a
	}
	auth := byKind[ApprovalTargetAuthorization]
	if auth == nil || auth.GrantedBy != "operator" || auth.Note != "regranted" {
		t.Fatalf("regrant did not replace grantor/note: %+v", auth)
	}
	if byKind[ApprovalExploit] == nil {
		t.Fatalf("missing exploit approval: %+v", list)
	}
}
