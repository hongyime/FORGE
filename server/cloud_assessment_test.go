package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"forge/db"
	actool "forge/internal/norma/tool"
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
	t.Setenv("AZURE_ARM_TOKEN", "")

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

func TestAWSSimulatePrincipalPolicy_DefaultRunnerUnsupportedWhenNoCreds(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")

	req := AWSSimulatePolicyRequest{
		CheckID:     "check-aws-default-unsupported",
		ActionNames: []string{"iam:PassRole", "s3:GetObject"},
	}

	res, err := defaultAWSSimulatePolicyRunner(context.Background(), req)
	if err != nil {
		t.Fatalf("defaultAWSSimulatePolicyRunner returned unexpected error: %v", err)
	}
	if res.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("status = %q, want unsupported (MUST NOT be tested)", res.Status)
	}
	if len(res.Evaluations) != 0 {
		t.Fatalf("evaluations count = %d, want 0 (MUST NOT synthesize fake evaluations)", len(res.Evaluations))
	}
	if !strings.Contains(res.Reason, "AWS credentials not configured") {
		t.Fatalf("reason %q does not explain unconfigured credentials", res.Reason)
	}
	if !res.ReadOnly || res.StateChanged {
		t.Fatalf("dry-run flags incorrect: ReadOnly=%v, StateChanged=%v", res.ReadOnly, res.StateChanged)
	}
}

func TestAWSSimulatePrincipalPolicy_RealProviderCall(t *testing.T) {
	// Mock AWS IAM SimulatePrincipalPolicy endpoint
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Errorf("expected POST method, got %s", r.Method)
			http.Error(w, "bad method", http.StatusBadRequest)
			return
		}
		authHeader := r.Header.Get("Authorization")
		if !strings.HasPrefix(authHeader, "AWS4-HMAC-SHA256") {
			t.Errorf("missing or invalid AWS SigV4 Authorization header: %s", authHeader)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !strings.Contains(authHeader, "Credential=AKIAMOCK1234567890/") {
			t.Errorf("unexpected credential in auth header: %s", authHeader)
		}
		if r.Header.Get("X-Amz-Date") == "" {
			t.Errorf("missing required X-Amz-Date header")
		}

		bodyBytes, _ := io.ReadAll(r.Body)
		bodyStr := string(bodyBytes)
		if !strings.Contains(bodyStr, "Action=SimulatePrincipalPolicy") {
			t.Errorf("expected Action=SimulatePrincipalPolicy in body, got: %s", bodyStr)
		}
		if !strings.Contains(bodyStr, "ActionNames.member.1=iam%3APassRole") && !strings.Contains(bodyStr, "ActionNames.member.1=iam:PassRole") {
			t.Errorf("expected ActionNames.member.1 in body: %s", bodyStr)
		}

		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<SimulatePrincipalPolicyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
  <SimulatePrincipalPolicyResult>
    <EvaluationResults>
      <member>
        <EvalActionName>iam:PassRole</EvalActionName>
        <EvalDecision>explicitDeny</EvalDecision>
        <EvalResourceName>*</EvalResourceName>
        <MatchedStatements>
          <member>
            <SourcePolicyId>DenyAllPassRole</SourcePolicyId>
          </member>
        </MatchedStatements>
      </member>
      <member>
        <EvalActionName>s3:GetObject</EvalActionName>
        <EvalDecision>allowed</EvalDecision>
        <EvalResourceName>arn:aws:s3:::my-test-bucket/*</EvalResourceName>
      </member>
    </EvaluationResults>
  </SimulatePrincipalPolicyResult>
</SimulatePrincipalPolicyResponse>`))
	}))
	defer srv.Close()

	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAMOCK1234567890")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secretkey-test-value")
	t.Setenv("AWS_IAM_ENDPOINT", srv.URL)

	rec := &mockCapabilityRecorder{}
	req := AWSSimulatePolicyRequest{
		CheckID:         "check-aws-real-call",
		PolicySourceArn: "arn:aws:iam::123456789012:role/app-role",
		ActionNames:     []string{"iam:PassRole", "s3:GetObject"},
		ResourceArns:    []string{"arn:aws:s3:::my-test-bucket/*"},
	}

	res, capRow, err := ExecuteAWSSimulatePrincipalPolicy(context.Background(), rec, true, req, nil)
	if err != nil {
		t.Fatalf("real provider call failed: %v", err)
	}
	if res.Status != db.CapabilityCheckTested {
		t.Fatalf("status = %q, want tested", res.Status)
	}
	if len(res.Evaluations) != 2 {
		t.Fatalf("evaluations count = %d, want 2", len(res.Evaluations))
	}
	if res.Evaluations[0].ActionName != "iam:PassRole" || res.Evaluations[0].Decision != "explicitDeny" {
		t.Fatalf("evaluation 0 mismatch: %+v", res.Evaluations[0])
	}
	if len(res.Evaluations[0].MatchedStatements) != 1 || res.Evaluations[0].MatchedStatements[0] != "DenyAllPassRole" {
		t.Fatalf("matched statements mismatch: %+v", res.Evaluations[0].MatchedStatements)
	}
	if res.Evaluations[1].ActionName != "s3:GetObject" || res.Evaluations[1].Decision != "allowed" {
		t.Fatalf("evaluation 1 mismatch: %+v", res.Evaluations[1])
	}
	if !res.ReadOnly || res.StateChanged {
		t.Fatalf("dry-run flags incorrect: ReadOnly=%v, StateChanged=%v", res.ReadOnly, res.StateChanged)
	}

	if capRow == nil || capRow.Status != db.CapabilityCheckTested {
		t.Fatalf("capRow = %#v, want tested", capRow)
	}
}

func TestAWSSimulatePrincipalPolicy_RealProviderFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`<?xml version="1.0"?>
<ErrorResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
  <Error>
    <Code>InvalidClientTokenId</Code>
    <Message>The security token included in the request is invalid.</Message>
  </Error>
</ErrorResponse>`))
	}))
	defer srv.Close()

	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAMOCKFAIL")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secretkey-fail")
	t.Setenv("AWS_IAM_ENDPOINT", srv.URL)

	req := AWSSimulatePolicyRequest{
		CheckID:         "check-aws-fail-call",
		PolicySourceArn: "arn:aws:iam::123456789012:user/tester",
		ActionNames:     []string{"s3:GetObject"},
	}

	_, err := defaultAWSSimulatePolicyRunner(context.Background(), req)
	if err == nil {
		t.Fatal("expected error from AWS failure response, got nil")
	}
	if !strings.Contains(err.Error(), "InvalidClientTokenId") && !strings.Contains(err.Error(), "403") {
		t.Fatalf("unexpected error message: %v", err)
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

func TestAzureARMWhatIf_DefaultRunnerUnsupportedWhenNoCreds(t *testing.T) {
	t.Setenv("AZURE_CLIENT_ID", "")
	t.Setenv("AZURE_CLIENT_SECRET", "")
	t.Setenv("AZURE_TENANT_ID", "")
	t.Setenv("AZURE_FEDERATED_TOKEN", "")
	t.Setenv("AZURE_ARM_TOKEN", "")

	req := AzureARMWhatIfRequest{
		CheckID:        "check-azure-default-unsupported",
		SubscriptionID: "00000000-0000-0000-0000-000000000000",
	}

	res, err := defaultAzureARMWhatIfRunner(context.Background(), req)
	if err != nil {
		t.Fatalf("defaultAzureARMWhatIfRunner returned error: %v", err)
	}
	if res.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("status = %q, want unsupported (MUST NOT be tested)", res.Status)
	}
	if len(res.Changes) != 0 {
		t.Fatalf("changes count = %d, want 0 (MUST NOT synthesize fake changes)", len(res.Changes))
	}
	if !strings.Contains(res.Reason, "Azure credentials not configured") {
		t.Fatalf("reason %q does not explain unconfigured credentials", res.Reason)
	}
	if !res.ReadOnly || res.StateChanged {
		t.Fatalf("dry-run flags incorrect: ReadOnly=%v, StateChanged=%v", res.ReadOnly, res.StateChanged)
	}
}

func TestAzureARMWhatIf_RealProviderCall(t *testing.T) {
	// Mock Azure ARM What-If endpoint
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Errorf("expected POST method, got %s", r.Method)
			http.Error(w, "bad method", http.StatusBadRequest)
			return
		}
		authHeader := r.Header.Get("Authorization")
		if authHeader != "Bearer mock-azure-token-xyz" {
			t.Errorf("expected Bearer token in Authorization header, got: %s", authHeader)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !strings.Contains(r.URL.Path, "/providers/Microsoft.Resources/deployments/whatif-test/whatIf") {
			t.Errorf("unexpected URL path: %s", r.URL.Path)
		}

		bodyBytes, _ := io.ReadAll(r.Body)
		var reqPayload struct {
			Properties struct {
				Mode string `json:"mode"`
			} `json:"properties"`
		}
		_ = json.Unmarshal(bodyBytes, &reqPayload)
		if reqPayload.Properties.Mode != "Incremental" {
			t.Errorf("expected mode=Incremental, got: %s", reqPayload.Properties.Mode)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{
  "status": "Succeeded",
  "properties": {
    "changes": [
      {
        "resourceId": "/subscriptions/sub-111/resourceGroups/rg-prod-audit/providers/Microsoft.Storage/storageAccounts/saaudit",
        "changeType": "NoChange",
        "details": "resource matches desired state"
      },
      {
        "resourceId": "/subscriptions/sub-111/resourceGroups/rg-prod-audit/providers/Microsoft.Network/virtualNetworks/vnet-audit",
        "changeType": "Modify",
        "details": "subnets updated"
      }
    ]
  }
}`))
	}))
	defer srv.Close()

	t.Setenv("AZURE_ARM_TOKEN", "mock-azure-token-xyz")
	t.Setenv("AZURE_SUBSCRIPTION_ID", "sub-111")
	t.Setenv("AZURE_ARM_ENDPOINT", srv.URL)

	rec := &mockCapabilityRecorder{}
	req := AzureARMWhatIfRequest{
		CheckID:        "check-azure-real-call",
		SubscriptionID: "sub-111",
		ResourceGroup:  "rg-prod-audit",
		DeploymentName: "whatif-test",
	}

	res, capRow, err := ExecuteAzureARMWhatIf(context.Background(), rec, true, req, nil)
	if err != nil {
		t.Fatalf("real Azure What-If call failed: %v", err)
	}
	if res.Status != db.CapabilityCheckTested {
		t.Fatalf("status = %q, want tested", res.Status)
	}
	if len(res.Changes) != 2 {
		t.Fatalf("changes count = %d, want 2", len(res.Changes))
	}
	if res.Changes[0].ChangeType != "NoChange" || res.Changes[1].ChangeType != "Modify" {
		t.Fatalf("changes mismatch: %+v", res.Changes)
	}
	if !res.ReadOnly || res.StateChanged {
		t.Fatalf("dry-run flags incorrect: ReadOnly=%v, StateChanged=%v", res.ReadOnly, res.StateChanged)
	}

	if capRow == nil || capRow.Status != db.CapabilityCheckTested {
		t.Fatalf("capRow = %#v, want tested", capRow)
	}
}

func TestAzureARMWhatIf_RealProviderFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{
  "error": {
    "code": "InvalidAuthenticationToken",
    "message": "The access token is expired or invalid."
  }
}`))
	}))
	defer srv.Close()

	t.Setenv("AZURE_ARM_TOKEN", "mock-expired-token")
	t.Setenv("AZURE_SUBSCRIPTION_ID", "sub-111")
	t.Setenv("AZURE_ARM_ENDPOINT", srv.URL)

	req := AzureARMWhatIfRequest{
		CheckID:        "check-azure-fail-call",
		SubscriptionID: "sub-111",
		ResourceGroup:  "rg-fail",
		DeploymentName: "whatif-fail",
	}

	_, err := defaultAzureARMWhatIfRunner(context.Background(), req)
	if err == nil {
		t.Fatal("expected error from Azure failure response, got nil")
	}
	if !strings.Contains(err.Error(), "InvalidAuthenticationToken") && !strings.Contains(err.Error(), "401") {
		t.Fatalf("unexpected error message: %v", err)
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

func TestCloudAssessmentTools_RealExecutionWithConfiguredCreds(t *testing.T) {
	// AWS mock
	awsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<SimulatePrincipalPolicyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
  <SimulatePrincipalPolicyResult>
    <EvaluationResults>
      <member>
        <EvalActionName>s3:GetObject</EvalActionName>
        <EvalDecision>allowed</EvalDecision>
      </member>
    </EvaluationResults>
  </SimulatePrincipalPolicyResult>
</SimulatePrincipalPolicyResponse>`))
	}))
	defer awsSrv.Close()

	// Azure mock
	azSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
  "status": "Succeeded",
  "properties": {
    "changes": [
      {
        "resourceId": "/subscriptions/sub-tool/resourceGroups/rg-tool/providers/Microsoft.Storage/storageAccounts/satool",
        "changeType": "NoChange"
      }
    ]
  }
}`))
	}))
	defer azSrv.Close()

	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAMOCKTOOL")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secretkey-tool")
	t.Setenv("AWS_IAM_ENDPOINT", awsSrv.URL)

	t.Setenv("AZURE_ARM_TOKEN", "mock-arm-token-tool")
	t.Setenv("AZURE_SUBSCRIPTION_ID", "sub-tool")
	t.Setenv("AZURE_ARM_ENDPOINT", azSrv.URL)

	s := &Server{}
	tools := s.cloudAssessmentTools()

	var awsTool, azTool actool.CoreTool
	for _, tool := range tools {
		if tool.Name() == "aws_simulate_policy" {
			awsTool = tool
		} else if tool.Name() == "azure_arm_whatif" {
			azTool = tool
		}
	}

	// 1. Run aws_simulate_policy with configured creds
	awsPayload, _ := json.Marshal(map[string]any{
		"check_id":     "tool-aws-real",
		"action_names": "s3:GetObject",
	})
	awsRes, err := awsTool.Call(context.Background(), awsPayload, nil)
	if err != nil {
		t.Fatalf("awsTool call failed: %v", err)
	}
	var awsOut AWSSimulatePolicyResult
	if err := json.Unmarshal([]byte(awsRes.Flatten()), &awsOut); err != nil {
		t.Fatalf("unmarshal aws tool out: %v", err)
	}
	if awsOut.Status != db.CapabilityCheckTested {
		t.Fatalf("aws tool status = %q, want tested", awsOut.Status)
	}
	if len(awsOut.Evaluations) != 1 || awsOut.Evaluations[0].Decision != "allowed" {
		t.Fatalf("aws tool evals = %+v", awsOut.Evaluations)
	}

	// 2. Run azure_arm_whatif with configured creds
	azPayload, _ := json.Marshal(map[string]any{
		"check_id":        "tool-az-real",
		"subscription_id": "sub-tool",
		"resource_group":  "rg-tool",
		"deployment_name": "dep-tool",
	})
	azRes, err := azTool.Call(context.Background(), azPayload, nil)
	if err != nil {
		t.Fatalf("azTool call failed: %v", err)
	}
	var azOut AzureARMWhatIfResult
	if err := json.Unmarshal([]byte(azRes.Flatten()), &azOut); err != nil {
		t.Fatalf("unmarshal az tool out: %v", err)
	}
	if azOut.Status != db.CapabilityCheckTested {
		t.Fatalf("az tool status = %q, want tested", azOut.Status)
	}
	if len(azOut.Changes) != 1 || azOut.Changes[0].ChangeType != "NoChange" {
		t.Fatalf("az tool changes = %+v", azOut.Changes)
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

func TestAWSSimulatePrincipalPolicy_ExecuteProviderFailureRecordsUnsupported(t *testing.T) {
	// 1. Failure via custom runner returning error
	rec := &mockCapabilityRecorder{}
	req := AWSSimulatePolicyRequest{
		CheckID:         "check-aws-fail-records-unsupported",
		PolicySourceArn: "arn:aws:iam::123456789012:user/tester",
		ActionNames:     []string{"s3:GetObject"},
	}

	failingRunner := func(_ context.Context, _ AWSSimulatePolicyRequest) (*AWSSimulatePolicyResult, error) {
		return nil, errors.New("simulated network connection reset by peer")
	}

	res, capRow, err := ExecuteAWSSimulatePrincipalPolicy(context.Background(), rec, true, req, failingRunner)
	if err != nil {
		t.Fatalf("expected nil error (unsupported status recorded instead of bare error), got: %v", err)
	}
	if res == nil {
		t.Fatal("expected non-nil AWSSimulatePolicyResult")
	}
	if res.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("res.Status = %q, want unsupported (MUST NOT be tested)", res.Status)
	}
	if !strings.Contains(res.Reason, "connection reset") {
		t.Fatalf("res.Reason %q does not contain failure description", res.Reason)
	}
	if !res.ReadOnly || res.StateChanged {
		t.Fatalf("dry-run flags incorrect: ReadOnly=%v, StateChanged=%v", res.ReadOnly, res.StateChanged)
	}
	if capRow == nil {
		t.Fatal("expected persisted capability check row, got nil")
	}
	if capRow.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("capRow.Status = %q, want unsupported (MUST NOT be tested)", capRow.Status)
	}
	if !strings.Contains(capRow.FailureReason, "connection reset") {
		t.Fatalf("capRow.FailureReason %q does not contain failure description", capRow.FailureReason)
	}
	recorded := rec.lastCheck()
	if recorded == nil || recorded.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("recorder lastCheck status = %v, want unsupported", recorded)
	}

	// 2. Failure via real provider live runner hitting failing endpoint
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}))
	defer srv.Close()

	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAMOCKFAIL2")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secretkey-fail2")
	t.Setenv("AWS_IAM_ENDPOINT", srv.URL)

	rec2 := &mockCapabilityRecorder{}
	res2, capRow2, err2 := ExecuteAWSSimulatePrincipalPolicy(context.Background(), rec2, true, req, nil)
	if err2 != nil {
		t.Fatalf("expected nil error from ExecuteAWSSimulatePrincipalPolicy on provider HTTP failure, got: %v", err2)
	}
	if res2.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("res2.Status = %q, want unsupported", res2.Status)
	}
	if capRow2.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("capRow2.Status = %q, want unsupported", capRow2.Status)
	}
	if !strings.Contains(capRow2.FailureReason, "AWS SimulatePrincipalPolicy provider call failed") {
		t.Fatalf("capRow2.FailureReason %q does not describe provider failure", capRow2.FailureReason)
	}
	recorded2 := rec2.lastCheck()
	if recorded2 == nil || recorded2.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("recorder lastCheck status = %v, want unsupported", recorded2)
	}
}

func TestAzureARMWhatIf_ExecuteProviderFailureRecordsUnsupported(t *testing.T) {
	// 1. Failure via custom runner returning error
	rec := &mockCapabilityRecorder{}
	req := AzureARMWhatIfRequest{
		CheckID:        "check-azure-fail-records-unsupported",
		SubscriptionID: "00000000-0000-0000-0000-000000000000",
		ResourceGroup:  "rg-fail-test",
		DeploymentName: "whatif-fail-test",
	}

	failingRunner := func(_ context.Context, _ AzureARMWhatIfRequest) (*AzureARMWhatIfResult, error) {
		return nil, errors.New("simulated TLS handshake timeout")
	}

	res, capRow, err := ExecuteAzureARMWhatIf(context.Background(), rec, true, req, failingRunner)
	if err != nil {
		t.Fatalf("expected nil error (unsupported status recorded instead of bare error), got: %v", err)
	}
	if res == nil {
		t.Fatal("expected non-nil AzureARMWhatIfResult")
	}
	if res.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("res.Status = %q, want unsupported (MUST NOT be tested)", res.Status)
	}
	if !strings.Contains(res.Reason, "TLS handshake timeout") {
		t.Fatalf("res.Reason %q does not contain failure description", res.Reason)
	}
	if !res.ReadOnly || res.StateChanged {
		t.Fatalf("dry-run flags incorrect: ReadOnly=%v, StateChanged=%v", res.ReadOnly, res.StateChanged)
	}
	if capRow == nil {
		t.Fatal("expected persisted capability check row, got nil")
	}
	if capRow.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("capRow.Status = %q, want unsupported (MUST NOT be tested)", capRow.Status)
	}
	if !strings.Contains(capRow.FailureReason, "TLS handshake timeout") {
		t.Fatalf("capRow.FailureReason %q does not contain failure description", capRow.FailureReason)
	}
	recorded := rec.lastCheck()
	if recorded == nil || recorded.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("recorder lastCheck status = %v, want unsupported", recorded)
	}

	// 2. Failure via real provider live runner hitting failing endpoint
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "bad gateway", http.StatusBadGateway)
	}))
	defer srv.Close()

	t.Setenv("AZURE_ARM_TOKEN", "mock-arm-token-fail")
	t.Setenv("AZURE_SUBSCRIPTION_ID", "sub-fail-2")
	t.Setenv("AZURE_ARM_ENDPOINT", srv.URL)

	rec2 := &mockCapabilityRecorder{}
	res2, capRow2, err2 := ExecuteAzureARMWhatIf(context.Background(), rec2, true, req, nil)
	if err2 != nil {
		t.Fatalf("expected nil error on provider HTTP failure, got: %v", err2)
	}
	if res2.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("res2.Status = %q, want unsupported", res2.Status)
	}
	if capRow2.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("capRow2.Status = %q, want unsupported", capRow2.Status)
	}
	if !strings.Contains(capRow2.FailureReason, "Azure ARM What-If provider call failed") {
		t.Fatalf("capRow2.FailureReason %q does not describe provider failure", capRow2.FailureReason)
	}
	recorded2 := rec2.lastCheck()
	if recorded2 == nil || recorded2.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("recorder lastCheck status = %v, want unsupported", recorded2)
	}
}

func TestAWSSimulatePrincipalPolicy_EmptyRunnerStatusDefaultsToUnsupported(t *testing.T) {
	rec := &mockCapabilityRecorder{}
	req := AWSSimulatePolicyRequest{
		CheckID:         "check-aws-empty-status",
		PolicySourceArn: "arn:aws:iam::123456789012:user/tester",
		ActionNames:     []string{"s3:GetObject"},
	}

	emptyStatusRunner := func(_ context.Context, r AWSSimulatePolicyRequest) (*AWSSimulatePolicyResult, error) {
		return &AWSSimulatePolicyResult{
			CheckID: r.CheckID,
			Status:  "", // Empty status must NOT default to tested!
		}, nil
	}

	res, capRow, err := ExecuteAWSSimulatePrincipalPolicy(context.Background(), rec, true, req, emptyStatusRunner)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status == db.CapabilityCheckTested {
		t.Fatal("empty runner status must NOT default to tested!")
	}
	if res.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("res.Status = %q, want unsupported", res.Status)
	}
	if res.Reason == "" {
		t.Fatal("expected reason for defaulted unsupported status, got empty")
	}
	if capRow.Status == db.CapabilityCheckTested {
		t.Fatal("persisted capRow status must NOT default to tested!")
	}
	if capRow.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("capRow.Status = %q, want unsupported", capRow.Status)
	}
	recorded := rec.lastCheck()
	if recorded == nil || recorded.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("recorded check status = %v, want unsupported", recorded)
	}
}

func TestAzureARMWhatIf_EmptyRunnerStatusDefaultsToUnsupported(t *testing.T) {
	rec := &mockCapabilityRecorder{}
	req := AzureARMWhatIfRequest{
		CheckID:        "check-azure-empty-status",
		SubscriptionID: "00000000-0000-0000-0000-000000000000",
		ResourceGroup:  "rg-test",
		DeploymentName: "dep-test",
	}

	emptyStatusRunner := func(_ context.Context, r AzureARMWhatIfRequest) (*AzureARMWhatIfResult, error) {
		return &AzureARMWhatIfResult{
			CheckID: r.CheckID,
			Status:  "", // Empty status must NOT default to tested!
		}, nil
	}

	res, capRow, err := ExecuteAzureARMWhatIf(context.Background(), rec, true, req, emptyStatusRunner)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status == db.CapabilityCheckTested {
		t.Fatal("empty runner status must NOT default to tested!")
	}
	if res.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("res.Status = %q, want unsupported", res.Status)
	}
	if res.Reason == "" {
		t.Fatal("expected reason for defaulted unsupported status, got empty")
	}
	if capRow.Status == db.CapabilityCheckTested {
		t.Fatal("persisted capRow status must NOT default to tested!")
	}
	if capRow.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("capRow.Status = %q, want unsupported", capRow.Status)
	}
	recorded := rec.lastCheck()
	if recorded == nil || recorded.Status != db.CapabilityCheckUnsupported {
		t.Fatalf("recorded check status = %v, want unsupported", recorded)
	}
}
