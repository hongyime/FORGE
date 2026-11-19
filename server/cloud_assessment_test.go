package server

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"forge/db"
)

// mockCapabilityRecorder is an in-memory recorder for hermetic testing.
type mockCapabilityRecorder struct {
	mu     sync.Mutex
	checks []db.CapabilityCheck
	nextID int64
}

func (m *mockCapabilityRecorder) CreateCapabilityCheck(c db.CapabilityCheck) (*db.CapabilityCheck, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextID++
	c.ID = m.nextID
	c.CreatedAt = time.Now()
	m.checks = append(m.checks, c)
	return &c, nil
}

func (m *mockCapabilityRecorder) lastCheck() *db.CapabilityCheck {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.checks) == 0 {
		return nil
	}
	res := m.checks[len(m.checks)-1]
	return &res
}

func (m *mockCapabilityRecorder) allChecks() []db.CapabilityCheck {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]db.CapabilityCheck, len(m.checks))
	copy(out, m.checks)
	return out
}

func TestCloudAssessment_CredentialPresenceChecks(t *testing.T) {
	// Base environment has no credentials configured
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AZURE_CLIENT_ID", "")
	t.Setenv("AZURE_CLIENT_SECRET", "")
	t.Setenv("AZURE_TENANT_ID", "")
	t.Setenv("AZURE_FEDERATED_TOKEN", "")

	if HasAWSCredentials(nil) {
		t.Fatal("expected HasAWSCredentials to be false when env is unset")
	}
	if HasAzureCredentials(nil) {
		t.Fatal("expected HasAzureCredentials to be false when env is unset")
	}

	// Verify presence detection when environment variables are set
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret")
	if !HasAWSCredentials(nil) {
		t.Fatal("expected HasAWSCredentials to be true when env is set")
	}

	t.Setenv("AZURE_CLIENT_ID", "client-123")
	t.Setenv("AZURE_CLIENT_SECRET", "secret-456")
	t.Setenv("AZURE_TENANT_ID", "tenant-789")
	if !HasAzureCredentials(nil) {
		t.Fatal("expected HasAzureCredentials to be true when env is set")
	}
}

func TestAWSSimulatePrincipalPolicy_UnsupportedWhenNoCreds(t *testing.T) {
	rec := &mockCapabilityRecorder{}
	req := AWSSimulatePolicyRequest{
		CheckID:         "check-aws-unsupported-1",
		PolicySourceArn: "arn:aws:iam::123456789012:user/tester",
		ActionNames:     []string{"iam:PassRole", "s3:GetObject"},
	}

	var runnerCalled bool
	runner := func(_ context.Context, _ AWSSimulatePolicyRequest) (*AWSSimulatePolicyResult, error) {
		runnerCalled = true
		return nil, nil
	}

	res, capRow, err := ExecuteAWSSimulatePrincipalPolicy(context.Background(), rec, false, req, runner)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if runnerCalled {
		t.Fatal("runner must NOT be invoked when credentials are not configured")
	}
	if res.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("status = %q, want %q", res.Status, db.CapabilityCheckUnsupported)
	}
	if !res.ReadOnly {
		t.Fatal("expected ReadOnly=true")
	}
	if res.StateChanged {
		t.Fatal("expected StateChanged=false")
	}
	if !strings.Contains(res.Reason, "AWS credentials not configured") {
		t.Fatalf("reason %q does not explain missing credentials", res.Reason)
	}
	if res.EvidenceRef != "cloud:aws:simulate_policy:unsupported" {
		t.Fatalf("evidence ref = %q, want cloud:aws:simulate_policy:unsupported", res.EvidenceRef)
	}

	// Verify recorded CapabilityCheck row
	if capRow == nil {
		t.Fatal("capRow is nil")
	}
	if capRow.Technique != TechniqueAWSSimulatePrincipalPolicy {
		t.Fatalf("technique = %q, want %q", capRow.Technique, TechniqueAWSSimulatePrincipalPolicy)
	}
	if capRow.CheckID != "check-aws-unsupported-1" {
		t.Fatalf("check_id = %q", capRow.CheckID)
	}
	if capRow.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("row status = %q", capRow.Status)
	}
	if !capRow.ReadOnly {
		t.Fatal("row ReadOnly must be true")
	}
	if capRow.FailureReason != res.Reason {
		t.Fatalf("row failure reason mismatch: %q vs %q", capRow.FailureReason, res.Reason)
	}

	recorded := rec.lastCheck()
	if recorded == nil || recorded.ID != capRow.ID {
		t.Fatalf("persisted row ID mismatch: got %#v", recorded)
	}
}

func TestAWSSimulatePrincipalPolicy_DryRunEvaluation(t *testing.T) {
	rec := &mockCapabilityRecorder{}
	req := AWSSimulatePolicyRequest{
		CheckID:         "check-aws-sim-dryrun",
		PolicySourceArn: "arn:aws:iam::123456789012:role/app-role",
		ActionNames:     []string{"iam:PassRole", "s3:GetObject", "ec2:TerminateInstances"},
		ResourceArns:    []string{"arn:aws:s3:::my-test-bucket/*"},
	}

	var invokedReq AWSSimulatePolicyRequest
	runner := func(_ context.Context, r AWSSimulatePolicyRequest) (*AWSSimulatePolicyResult, error) {
		invokedReq = r
		return &AWSSimulatePolicyResult{
			CheckID: r.CheckID,
			Status:  db.CapabilityCheckTested,
			Evaluations: []AWSEvalResult{
				{ActionName: "iam:PassRole", Decision: "explicitDeny", ResourceArn: "*"},
				{ActionName: "s3:GetObject", Decision: "allowed", ResourceArn: "arn:aws:s3:::my-test-bucket/*"},
				{ActionName: "ec2:TerminateInstances", Decision: "explicitDeny", ResourceArn: "*"},
			},
			ReadOnly:     true,
			StateChanged: false,
		}, nil
	}

	res, capRow, err := ExecuteAWSSimulatePrincipalPolicy(context.Background(), rec, true, req, runner)
	if err != nil {
		t.Fatalf("execution failed: %v", err)
	}
	if invokedReq.CheckID != req.CheckID {
		t.Fatalf("invoked check ID = %q, want %q", invokedReq.CheckID, req.CheckID)
	}
	if res.Status != db.CapabilityCheckTested {
		t.Fatalf("status = %q, want tested", res.Status)
	}
	if !res.ReadOnly {
		t.Fatal("dry-run mode must guarantee ReadOnly=true")
	}
	if res.StateChanged {
		t.Fatal("dry-run mode must guarantee StateChanged=false (no live cloud state changed)")
	}
	if len(res.Evaluations) != 3 {
		t.Fatalf("evaluations count = %d, want 3", len(res.Evaluations))
	}
	if res.Evaluations[1].ActionName != "s3:GetObject" || res.Evaluations[1].Decision != "allowed" {
		t.Fatalf("unexpected eval result: %+v", res.Evaluations[1])
	}
	if !strings.Contains(res.EvidenceRef, "allowed=1") {
		t.Fatalf("evidence ref %q should summarize allowed=1", res.EvidenceRef)
	}

	// Verify CapabilityCheck record
	if capRow == nil {
		t.Fatal("capRow is nil")
	}
	if capRow.Technique != TechniqueAWSSimulatePrincipalPolicy {
		t.Fatalf("row technique = %q", capRow.Technique)
	}
	if capRow.Status != db.CapabilityCheckTested {
		t.Fatalf("row status = %q, want tested", capRow.Status)
	}
	if !capRow.ReadOnly {
		t.Fatal("row ReadOnly must be true")
	}
	if capRow.EvidenceRef != res.EvidenceRef {
		t.Fatalf("evidence ref mismatch: %q vs %q", capRow.EvidenceRef, res.EvidenceRef)
	}
}

func TestAzureARMWhatIf_UnsupportedWhenNoCreds(t *testing.T) {
	rec := &mockCapabilityRecorder{}
	req := AzureARMWhatIfRequest{
		CheckID:        "check-azure-unsupported-1",
		SubscriptionID: "00000000-0000-0000-0000-000000000000",
		ResourceGroup:  "rg-security-audit",
		DeploymentName: "dryrun-audit-deployment",
	}

	var runnerCalled bool
	runner := func(_ context.Context, _ AzureARMWhatIfRequest) (*AzureARMWhatIfResult, error) {
		runnerCalled = true
		return nil, nil
	}

	res, capRow, err := ExecuteAzureARMWhatIf(context.Background(), rec, false, req, runner)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if runnerCalled {
		t.Fatal("runner must NOT be called when credentials are not configured")
	}
	if res.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("status = %q, want unsupported", res.Status)
	}
	if !res.ReadOnly {
		t.Fatal("expected ReadOnly=true")
	}
	if res.StateChanged {
		t.Fatal("expected StateChanged=false")
	}
	if !strings.Contains(res.Reason, "Azure credentials not configured") {
		t.Fatalf("reason %q does not explain missing credentials", res.Reason)
	}
	if res.EvidenceRef != "cloud:azure:what-if:unsupported" {
		t.Fatalf("evidence ref = %q, want cloud:azure:what-if:unsupported", res.EvidenceRef)
	}

	// Verify recorded CapabilityCheck row
	if capRow == nil {
		t.Fatal("capRow is nil")
	}
	if capRow.Technique != TechniqueAzureARMWhatIf {
		t.Fatalf("technique = %q, want %q", capRow.Technique, TechniqueAzureARMWhatIf)
	}
	if capRow.CheckID != "check-azure-unsupported-1" {
		t.Fatalf("check_id = %q", capRow.CheckID)
	}
	if capRow.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("row status = %q", capRow.Status)
	}
	if !capRow.ReadOnly {
		t.Fatal("row ReadOnly must be true")
	}
	if capRow.FailureReason != res.Reason {
		t.Fatalf("row failure reason mismatch")
	}
}

func TestAzureARMWhatIf_DryRunEvaluation(t *testing.T) {
	rec := &mockCapabilityRecorder{}
	req := AzureARMWhatIfRequest{
		CheckID:        "check-azure-whatif-dryrun",
		SubscriptionID: "11111111-2222-3333-4444-555555555555",
		ResourceGroup:  "rg-prod-audit",
		DeploymentName: "whatif-test",
		Template: map[string]any{
			"$schema":        "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
			"contentVersion": "1.0.0.0",
		},
	}

	var invokedReq AzureARMWhatIfRequest
	runner := func(_ context.Context, r AzureARMWhatIfRequest) (*AzureARMWhatIfResult, error) {
		invokedReq = r
		return &AzureARMWhatIfResult{
			CheckID: r.CheckID,
			Status:  db.CapabilityCheckTested,
			Changes: []AzureWhatIfChange{
				{
					ResourceID: "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-prod-audit/providers/Microsoft.Storage/storageAccounts/saaudit",
					ChangeType: "NoChange",
					Details:    "resource exists identically in target state",
				},
				{
					ResourceID: "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-prod-audit/providers/Microsoft.Network/virtualNetworks/vnet-audit",
					ChangeType: "Ignore",
					Details:    "resource type not evaluated by what-if",
				},
			},
			ReadOnly:     true,
			StateChanged: false,
		}, nil
	}

	res, capRow, err := ExecuteAzureARMWhatIf(context.Background(), rec, true, req, runner)
	if err != nil {
		t.Fatalf("execution failed: %v", err)
	}
	if invokedReq.CheckID != req.CheckID {
		t.Fatalf("invoked check ID mismatch")
	}
	if res.Status != db.CapabilityCheckTested {
		t.Fatalf("status = %q, want tested", res.Status)
	}
	if !res.ReadOnly {
		t.Fatal("dry-run mode must guarantee ReadOnly=true")
	}
	if res.StateChanged {
		t.Fatal("dry-run mode must guarantee StateChanged=false (no live cloud state changed)")
	}
	if len(res.Changes) != 2 {
		t.Fatalf("changes count = %d, want 2", len(res.Changes))
	}
	if res.Changes[0].ChangeType != "NoChange" {
		t.Fatalf("change type = %q, want NoChange", res.Changes[0].ChangeType)
	}
	if !strings.Contains(res.EvidenceRef, "changes=2") {
		t.Fatalf("evidence ref %q should include changes=2", res.EvidenceRef)
	}

	// Verify CapabilityCheck record
	if capRow == nil {
		t.Fatal("capRow is nil")
	}
	if capRow.Technique != TechniqueAzureARMWhatIf {
		t.Fatalf("row technique = %q", capRow.Technique)
	}
	if capRow.Status != db.CapabilityCheckTested {
		t.Fatalf("row status = %q, want tested", capRow.Status)
	}
	if !capRow.ReadOnly {
		t.Fatal("row ReadOnly must be true")
	}
	if capRow.EvidenceRef != res.EvidenceRef {
		t.Fatalf("evidence ref mismatch")
	}
}

func TestCloudAssessmentTools_RegistrationAndExecution(t *testing.T) {
	s := &Server{}
	tools := s.cloudAssessmentTools()
	if len(tools) != 2 {
		t.Fatalf("tools count = %d, want 2", len(tools))
	}

	toolMap := map[string]bool{}
	for _, tool := range tools {
		toolMap[tool.Name()] = true
	}
	if !toolMap["aws_simulate_policy"] || !toolMap["azure_arm_whatif"] {
		t.Fatalf("expected tools not found: %v", toolMap)
	}

	// Test aws_simulate_policy tool invocation in unconfigured env
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	awsTool := tools[0]
	if awsTool.Name() != "aws_simulate_policy" {
		awsTool = tools[1]
	}
	inPayload, _ := json.Marshal(map[string]any{
		"check_id":     "tool-test-1",
		"action_names": "s3:GetObject,iam:PassRole",
	})
	res, err := awsTool.Call(context.Background(), inPayload, nil)
	if err != nil {
		t.Fatalf("tool run error: %v", err)
	}
	var out AWSSimulatePolicyResult
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("unmarshal tool output: %v, text: %s", err, res.Flatten())
	}
	if out.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("tool output status = %q, want unsupported", out.Status)
	}
	if !out.ReadOnly || out.StateChanged {
		t.Fatalf("dry-run flags incorrect: ReadOnly=%v, StateChanged=%v", out.ReadOnly, out.StateChanged)
	}
}

func TestCloudAssessment_DBPersistenceWhenConfigured(t *testing.T) {
	s, pg, _ := newVaultTestServer(t)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM capability_checks WHERE technique IN ($1,$2)`,
			TechniqueAWSSimulatePrincipalPolicy, TechniqueAzureARMWhatIf)
	})

	// 1. AWS Unsupported test against real DB
	req := AWSSimulatePolicyRequest{
		CheckID:     "db-test-aws-unsupported",
		ActionNames: []string{"s3:GetObject"},
	}
	res, row, err := s.CheckAWSSimulatePrincipalPolicy(context.Background(), req, nil)
	if err != nil {
		t.Fatalf("CheckAWSSimulatePrincipalPolicy error: %v", err)
	}
	if res.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("status = %q, want unsupported", res.Status)
	}
	if row.ID == 0 {
		t.Fatal("expected row ID to be non-zero after DB insertion")
	}

	dbRow, err := pg.CapabilityCheck(row.ID)
	if err != nil {
		t.Fatalf("pg.CapabilityCheck: %v", err)
	}
	if dbRow.Technique != TechniqueAWSSimulatePrincipalPolicy || dbRow.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("dbRow = %#v", dbRow)
	}

	// 2. Azure What-If dry-run simulation against real DB
	azureReq := AzureARMWhatIfRequest{
		CheckID:        "db-test-azure-dryrun",
		SubscriptionID: "sub-123",
		ResourceGroup:  "rg-test",
		DeploymentName: "dep-test",
	}
	dryRunner := func(_ context.Context, r AzureARMWhatIfRequest) (*AzureARMWhatIfResult, error) {
		return &AzureARMWhatIfResult{
			CheckID:      r.CheckID,
			Status:       db.CapabilityCheckTested,
			Changes:      []AzureWhatIfChange{{ResourceID: "/res/1", ChangeType: "NoChange"}},
			ReadOnly:     true,
			StateChanged: false,
		}, nil
	}
	// Execute with hasCreds = true
	azRes, azRow, err := ExecuteAzureARMWhatIf(context.Background(), pg, true, azureReq, dryRunner)
	if err != nil {
		t.Fatalf("ExecuteAzureARMWhatIf: %v", err)
	}
	if azRes.Status != db.CapabilityCheckTested || azRow.ID == 0 {
		t.Fatalf("azRes = %#v, azRow = %#v", azRes, azRow)
	}

	latest, err := pg.LatestCapabilityCheck(TechniqueAzureARMWhatIf, "db-test-azure-dryrun")
	if err != nil {
		t.Fatalf("LatestCapabilityCheck: %v", err)
	}
	if latest.ID != azRow.ID || latest.Status != db.CapabilityCheckTested || !latest.ReadOnly {
		t.Fatalf("latest = %#v", latest)
	}
}
