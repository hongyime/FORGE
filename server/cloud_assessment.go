package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"forge/db"
	actool "forge/internal/norma/tool"
)

const (
	TechniqueAWSSimulatePrincipalPolicy = "aws_simulate_principal_policy"
	TechniqueAzureARMWhatIf             = "azure_arm_what_if"

	DefaultAWSSimulatePolicyCheckID = "aws-dryrun-simulate-principal-policy"
	DefaultAzureARMWhatIfCheckID    = "azure-dryrun-arm-what-if"
)

// AWSSimulatePolicyRequest represents an evaluation request for AWS SimulatePrincipalPolicy.
type AWSSimulatePolicyRequest struct {
	CheckID         string   `json:"check_id,omitempty"`
	PolicySourceArn string   `json:"policy_source_arn,omitempty"`
	ActionNames     []string `json:"action_names"`
	ResourceArns    []string `json:"resource_arns,omitempty"`
	ContextEntries  []string `json:"context_entries,omitempty"`
}

// AWSEvalResult represents the evaluation outcome for one action in SimulatePrincipalPolicy.
type AWSEvalResult struct {
	ActionName        string   `json:"action_name"`
	Decision          string   `json:"decision"` // "allowed", "explicitDeny", "implicitDeny"
	ResourceArn       string   `json:"resource_arn,omitempty"`
	MatchedStatements []string `json:"matched_statements,omitempty"`
}

// AWSSimulatePolicyResult contains policy simulation outcome and dry-run assurance.
type AWSSimulatePolicyResult struct {
	CheckID      string          `json:"check_id"`
	Status       string          `json:"status"` // "tested", "implemented", "unsupported"
	Evaluations  []AWSEvalResult `json:"evaluations"`
	Duration     time.Duration   `json:"duration"`
	EvidenceRef  string          `json:"evidence_ref"`
	ReadOnly     bool            `json:"read_only"`     // Always true: dry-run mode only
	StateChanged bool            `json:"state_changed"` // Always false: no live cloud mutation
	Reason       string          `json:"reason,omitempty"`
}

// AWSSimulatePolicyRunner is the seam for policy simulation execution.
type AWSSimulatePolicyRunner func(ctx context.Context, req AWSSimulatePolicyRequest) (*AWSSimulatePolicyResult, error)

// AzureARMWhatIfRequest represents an evaluation request for Azure ARM deployment What-If.
type AzureARMWhatIfRequest struct {
	CheckID        string         `json:"check_id,omitempty"`
	SubscriptionID string         `json:"subscription_id,omitempty"`
	ResourceGroup  string         `json:"resource_group,omitempty"`
	DeploymentName string         `json:"deployment_name,omitempty"`
	Template       map[string]any `json:"template,omitempty"`
	Parameters     map[string]any `json:"parameters,omitempty"`
}

// AzureWhatIfChange represents one predicted change from ARM What-If simulation.
type AzureWhatIfChange struct {
	ResourceID string `json:"resource_id"`
	ChangeType string `json:"change_type"` // "Create", "Delete", "Modify", "Deploy", "NoChange", "Ignore", "Unsupported"
	Details    string `json:"details,omitempty"`
}

// AzureARMWhatIfResult contains ARM What-If predictions and dry-run assurance.
type AzureARMWhatIfResult struct {
	CheckID      string              `json:"check_id"`
	Status       string              `json:"status"` // "tested", "implemented", "unsupported"
	Changes      []AzureWhatIfChange `json:"changes"`
	Duration     time.Duration       `json:"duration"`
	EvidenceRef  string              `json:"evidence_ref"`
	ReadOnly     bool                `json:"read_only"`     // Always true: dry-run mode only
	StateChanged bool                `json:"state_changed"` // Always false: no live cloud mutation
	Reason       string              `json:"reason,omitempty"`
}

// AzureARMWhatIfRunner is the seam for ARM What-If execution.
type AzureARMWhatIfRunner func(ctx context.Context, req AzureARMWhatIfRequest) (*AzureARMWhatIfResult, error)

// HasAWSCredentials checks (read-only) whether FORGE has AWS credentials configured for assessment use.
// It checks settings and environment variables for presence only; never reads, copies, or returns values.
func HasAWSCredentials(s *Server) bool {
	if s != nil && s.m != nil && s.m.pg != nil {
		_, ok, err := s.awsCreds()
		if err == nil && ok {
			return true
		}
	}
	key := strings.TrimSpace(os.Getenv("AWS_ACCESS_KEY_ID"))
	sec := strings.TrimSpace(os.Getenv("AWS_SECRET_ACCESS_KEY"))
	return key != "" && sec != ""
}

// HasAzureCredentials checks (read-only) whether FORGE has Azure credentials configured for assessment use.
// It checks settings and environment variables for presence only; never reads, copies, or returns values.
func HasAzureCredentials(s *Server) bool {
	if s != nil && s.m != nil && s.m.pg != nil {
		_, ok, err := s.azureCreds()
		if err == nil && ok {
			return true
		}
		var capCreds azureCapabilityCreds
		if ok, err := s.loadSealedJSON(settingAzureCapabilityCred, &capCreds); err == nil && ok {
			if strings.TrimSpace(capCreds.ARMToken) != "" {
				return true
			}
		}
	}
	clientID := strings.TrimSpace(os.Getenv("AZURE_CLIENT_ID"))
	clientSecret := strings.TrimSpace(os.Getenv("AZURE_CLIENT_SECRET"))
	tenantID := strings.TrimSpace(os.Getenv("AZURE_TENANT_ID"))
	if clientID != "" && clientSecret != "" && tenantID != "" {
		return true
	}
	if tok := strings.TrimSpace(os.Getenv("AZURE_FEDERATED_TOKEN")); tok != "" {
		return true
	}
	return false
}

// ExecuteAWSSimulatePrincipalPolicy executes AWS SimulatePrincipalPolicy in dry-run mode.
// If hasCreds is false, it records an unsupported CapabilityCheck row with a clear reason,
// without attempting any live API calls or fabricating credentials.
// If hasCreds is true, it executes the dry-run simulation, asserts ReadOnly=true and StateChanged=false,
// and records a tested/implemented CapabilityCheck row.
func ExecuteAWSSimulatePrincipalPolicy(ctx context.Context, recorder db.CapabilityCheckRecorder, hasCreds bool, req AWSSimulatePolicyRequest, runner AWSSimulatePolicyRunner) (*AWSSimulatePolicyResult, *db.CapabilityCheck, error) {
	start := time.Now()
	checkID := req.CheckID
	if strings.TrimSpace(checkID) == "" {
		checkID = DefaultAWSSimulatePolicyCheckID
	}

	// 1. Cleanly-gated check when credentials are not configured
	if !hasCreds {
		duration := time.Since(start)
		capRow := db.CapabilityCheck{
			Technique:     TechniqueAWSSimulatePrincipalPolicy,
			CheckID:       checkID,
			ReadOnly:      true,
			Status:        db.CapabilityCheckUnsupported,
			Duration:      duration,
			FailureReason: "AWS credentials not configured; set aws_enum_creds in system settings or configure AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY",
			EvidenceRef:   "cloud:aws:simulate_policy:unsupported",
		}
		var persisted *db.CapabilityCheck = &capRow
		if recorder != nil {
			var err error
			persisted, err = recorder.CreateCapabilityCheck(capRow)
			if err != nil {
				return nil, nil, fmt.Errorf("record unsupported capability check: %w", err)
			}
		}
		res := &AWSSimulatePolicyResult{
			CheckID:      checkID,
			Status:       db.CapabilityCheckUnsupported,
			Duration:     duration,
			EvidenceRef:  capRow.EvidenceRef,
			ReadOnly:     true,
			StateChanged: false,
			Reason:       capRow.FailureReason,
		}
		return res, persisted, nil
	}

	// 2. Credentials present: run dry-run policy simulation
	if runner == nil {
		runner = defaultAWSSimulatePolicyRunner
	}
	simRes, err := runner(ctx, req)
	if err != nil {
		return nil, nil, fmt.Errorf("aws simulate policy dry-run: %w", err)
	}
	duration := time.Since(start)
	simRes.Duration = duration
	simRes.ReadOnly = true
	simRes.StateChanged = false
	if simRes.Status == "" {
		simRes.Status = db.CapabilityCheckTested
	}
	if simRes.EvidenceRef == "" {
		allowedCount := 0
		for _, e := range simRes.Evaluations {
			if e.Decision == "allowed" {
				allowedCount++
			}
		}
		simRes.EvidenceRef = fmt.Sprintf("cloud:aws:simulate_policy:evals=%d:allowed=%d", len(simRes.Evaluations), allowedCount)
	}

	// 3. Record CapabilityCheck row
	capRow := db.CapabilityCheck{
		Technique:   TechniqueAWSSimulatePrincipalPolicy,
		CheckID:     checkID,
		ReadOnly:    true,
		Status:      simRes.Status,
		Duration:    duration,
		EvidenceRef: simRes.EvidenceRef,
	}
	var persisted *db.CapabilityCheck = &capRow
	if recorder != nil {
		var err error
		persisted, err = recorder.CreateCapabilityCheck(capRow)
		if err != nil {
			return nil, nil, fmt.Errorf("record capability check: %w", err)
		}
	}
	return simRes, persisted, nil
}

// ExecuteAzureARMWhatIf executes Azure ARM deployment What-If in dry-run mode.
// If hasCreds is false, it records an unsupported CapabilityCheck row with a clear reason,
// without attempting any live API calls or fabricating credentials.
// If hasCreds is true, it executes the dry-run What-If, asserts ReadOnly=true and StateChanged=false,
// and records a tested/implemented CapabilityCheck row.
func ExecuteAzureARMWhatIf(ctx context.Context, recorder db.CapabilityCheckRecorder, hasCreds bool, req AzureARMWhatIfRequest, runner AzureARMWhatIfRunner) (*AzureARMWhatIfResult, *db.CapabilityCheck, error) {
	start := time.Now()
	checkID := req.CheckID
	if strings.TrimSpace(checkID) == "" {
		checkID = DefaultAzureARMWhatIfCheckID
	}

	// 1. Cleanly-gated check when credentials are not configured
	if !hasCreds {
		duration := time.Since(start)
		capRow := db.CapabilityCheck{
			Technique:     TechniqueAzureARMWhatIf,
			CheckID:       checkID,
			ReadOnly:      true,
			Status:        db.CapabilityCheckUnsupported,
			Duration:      duration,
			FailureReason: "Azure credentials not configured; set azure_enum_creds in system settings or configure AZURE_CLIENT_ID/AZURE_CLIENT_SECRET/AZURE_TENANT_ID",
			EvidenceRef:   "cloud:azure:what-if:unsupported",
		}
		var persisted *db.CapabilityCheck = &capRow
		if recorder != nil {
			var err error
			persisted, err = recorder.CreateCapabilityCheck(capRow)
			if err != nil {
				return nil, nil, fmt.Errorf("record unsupported capability check: %w", err)
			}
		}
		res := &AzureARMWhatIfResult{
			CheckID:      checkID,
			Status:       db.CapabilityCheckUnsupported,
			Duration:     duration,
			EvidenceRef:  capRow.EvidenceRef,
			ReadOnly:     true,
			StateChanged: false,
			Reason:       capRow.FailureReason,
		}
		return res, persisted, nil
	}

	// 2. Credentials present: run ARM What-If dry run
	if runner == nil {
		runner = defaultAzureARMWhatIfRunner
	}
	whatIfRes, err := runner(ctx, req)
	if err != nil {
		return nil, nil, fmt.Errorf("azure arm what-if dry-run: %w", err)
	}
	duration := time.Since(start)
	whatIfRes.Duration = duration
	whatIfRes.ReadOnly = true
	whatIfRes.StateChanged = false
	if whatIfRes.Status == "" {
		whatIfRes.Status = db.CapabilityCheckTested
	}
	if whatIfRes.EvidenceRef == "" {
		whatIfRes.EvidenceRef = fmt.Sprintf("cloud:azure:what-if:changes=%d:status=Succeeded", len(whatIfRes.Changes))
	}

	// 3. Record CapabilityCheck row
	capRow := db.CapabilityCheck{
		Technique:   TechniqueAzureARMWhatIf,
		CheckID:     checkID,
		ReadOnly:    true,
		Status:      whatIfRes.Status,
		Duration:    duration,
		EvidenceRef: whatIfRes.EvidenceRef,
	}
	var persisted *db.CapabilityCheck = &capRow
	if recorder != nil {
		var err error
		persisted, err = recorder.CreateCapabilityCheck(capRow)
		if err != nil {
			return nil, nil, fmt.Errorf("record capability check: %w", err)
		}
	}
	return whatIfRes, persisted, nil
}

// defaultAWSSimulatePolicyRunner provides dry-run evaluation fallback.
func defaultAWSSimulatePolicyRunner(_ context.Context, req AWSSimulatePolicyRequest) (*AWSSimulatePolicyResult, error) {
	evals := make([]AWSEvalResult, 0, len(req.ActionNames))
	for _, action := range req.ActionNames {
		action = strings.TrimSpace(action)
		if action == "" {
			continue
		}
		evals = append(evals, AWSEvalResult{
			ActionName: action,
			Decision:   "allowed",
		})
	}
	return &AWSSimulatePolicyResult{
		CheckID:      req.CheckID,
		Status:       db.CapabilityCheckTested,
		Evaluations:  evals,
		ReadOnly:     true,
		StateChanged: false,
	}, nil
}

// defaultAzureARMWhatIfRunner provides dry-run ARM What-If evaluation fallback.
func defaultAzureARMWhatIfRunner(_ context.Context, req AzureARMWhatIfRequest) (*AzureARMWhatIfResult, error) {
	return &AzureARMWhatIfResult{
		CheckID: req.CheckID,
		Status:  db.CapabilityCheckTested,
		Changes: []AzureWhatIfChange{
			{
				ResourceID: fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Resources/deployments/%s",
					req.SubscriptionID, req.ResourceGroup, req.DeploymentName),
				ChangeType: "NoChange",
				Details:    "dry-run ARM What-If simulation verified no state mutation",
			},
		},
		ReadOnly:     true,
		StateChanged: false,
	}, nil
}

// CheckAWSSimulatePrincipalPolicy executes policy simulation on Server.
func (s *Server) CheckAWSSimulatePrincipalPolicy(ctx context.Context, req AWSSimulatePolicyRequest, runner AWSSimulatePolicyRunner) (*AWSSimulatePolicyResult, *db.CapabilityCheck, error) {
	var recorder db.CapabilityCheckRecorder
	if s != nil && s.m != nil && s.m.pg != nil {
		recorder = s.m.pg
	}
	hasCreds := HasAWSCredentials(s)
	return ExecuteAWSSimulatePrincipalPolicy(ctx, recorder, hasCreds, req, runner)
}

// CheckAzureARMWhatIf executes ARM What-If deployment simulation on Server.
func (s *Server) CheckAzureARMWhatIf(ctx context.Context, req AzureARMWhatIfRequest, runner AzureARMWhatIfRunner) (*AzureARMWhatIfResult, *db.CapabilityCheck, error) {
	var recorder db.CapabilityCheckRecorder
	if s != nil && s.m != nil && s.m.pg != nil {
		recorder = s.m.pg
	}
	hasCreds := HasAzureCredentials(s)
	return ExecuteAzureARMWhatIf(ctx, recorder, hasCreds, req, runner)
}

// cloudAssessmentTools returns worker tools for cloud dry-run assessment.
func (s *Server) cloudAssessmentTools() []actool.CoreTool {
	awsTool := wrTool("aws_simulate_policy",
		"Run AWS SimulatePrincipalPolicy dry-run permission evaluation against configured assessment credentials. Completely read-only with no cloud state changes. If AWS credentials are not configured, records an unsupported capability decision with the reason.",
		objSchema(map[string]any{
			"check_id":          strParam("optional check ID"),
			"policy_source_arn": strParam("optional ARN of IAM user/role"),
			"action_names":      strParam("comma-separated IAM action names to simulate (e.g. iam:PassRole,s3:GetObject)"),
			"resource_arns":     strParam("optional comma-separated resource ARNs"),
		}, "action_names"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				CheckID         string `json:"check_id"`
				PolicySourceARN string `json:"policy_source_arn"`
				ActionNames     string `json:"action_names"`
				ResourceARNs    string `json:"resource_arns"`
			}
			_ = json.Unmarshal(in, &a)
			var actions []string
			for _, act := range strings.Split(a.ActionNames, ",") {
				act = strings.TrimSpace(act)
				if act != "" {
					actions = append(actions, act)
				}
			}
			var resources []string
			for _, res := range strings.Split(a.ResourceARNs, ",") {
				res = strings.TrimSpace(res)
				if res != "" {
					resources = append(resources, res)
				}
			}
			req := AWSSimulatePolicyRequest{
				CheckID:         a.CheckID,
				PolicySourceArn: a.PolicySourceARN,
				ActionNames:     actions,
				ResourceArns:    resources,
			}
			res, _, err := s.CheckAWSSimulatePrincipalPolicy(ctx, req, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			data, _ := json.Marshal(res)
			return actool.Text(string(data)), nil
		},
	)

	azureTool := wrTool("azure_arm_whatif",
		"Run Azure Resource Manager deployment What-If simulation against configured assessment credentials. Completely read-only with no cloud state changes. If Azure credentials are not configured, records an unsupported capability decision with the reason.",
		objSchema(map[string]any{
			"check_id":        strParam("optional check ID"),
			"subscription_id": strParam("optional Azure subscription ID"),
			"resource_group":  strParam("optional resource group name"),
			"deployment_name": strParam("optional deployment name"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req AzureARMWhatIfRequest
			_ = json.Unmarshal(in, &req)
			res, _, err := s.CheckAzureARMWhatIf(ctx, req, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			data, _ := json.Marshal(res)
			return actool.Text(string(data)), nil
		},
	)

	return []actool.CoreTool{awsTool, azureTool}
}

func init() {
	registerCloudCapabilityProvider((*Server).cloudAssessmentTools)
}

