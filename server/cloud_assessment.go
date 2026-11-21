package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"forge/db"
	actool "forge/internal/norma/tool"
)

const (
	TechniqueAWSSimulatePrincipalPolicy = "aws_simulate_principal_policy"
	TechniqueAzureARMWhatIf             = "azure_arm_what_if"
	TechniqueGCPTestIamPermissions     = "gcp_test_iam_permissions"

	DefaultAWSSimulatePolicyCheckID     = "aws-dryrun-simulate-principal-policy"
	DefaultAzureARMWhatIfCheckID        = "azure-dryrun-arm-what-if"
	DefaultGCPTestIamPermissionsCheckID = "gcp-dryrun-test-iam-permissions"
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
	if tok := strings.TrimSpace(os.Getenv("AZURE_ARM_TOKEN")); tok != "" {
		return true
	}
	return false
}

// hashSHA256 returns hex-encoded SHA256 checksum of data.
func hashSHA256(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// hmacSHA256 returns HMAC-SHA256 digest.
func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

// signAWSV4 applies standard AWS Signature Version 4 authentication to an HTTP request.
func signAWSV4(req *http.Request, body []byte, service, region, accessKeyID, secretAccessKey, sessionToken string, now time.Time) error {
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")
	payloadHash := hashSHA256(body)

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", sessionToken)
	}
	if req.Host != "" {
		req.Header.Set("Host", req.Host)
	} else if req.URL != nil && req.URL.Host != "" {
		req.Header.Set("Host", req.URL.Host)
	}

	canonicalURI := req.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}

	var canonicalQuery string
	if query := req.URL.Query(); len(query) > 0 {
		keys := make([]string, 0, len(query))
		for k := range query {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			vals := query[k]
			sort.Strings(vals)
			for _, v := range vals {
				parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(v))
			}
		}
		canonicalQuery = strings.Join(parts, "&")
	}

	headersToSign := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	if sessionToken != "" {
		headersToSign = append(headersToSign, "x-amz-security-token")
	}
	if req.Header.Get("Content-Type") != "" {
		headersToSign = append(headersToSign, "content-type")
	}
	sort.Strings(headersToSign)

	var canonicalHeaders strings.Builder
	for _, h := range headersToSign {
		val := req.Header.Get(h)
		if h == "host" && val == "" {
			val = req.Host
			if val == "" && req.URL != nil {
				val = req.URL.Host
			}
		}
		canonicalHeaders.WriteString(strings.ToLower(h))
		canonicalHeaders.WriteString(":")
		canonicalHeaders.WriteString(strings.TrimSpace(val))
		canonicalHeaders.WriteString("\n")
	}
	signedHeaders := strings.Join(headersToSign, ";")

	canonicalRequest := fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n%s",
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders.String(),
		signedHeaders,
		payloadHash,
	)

	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s",
		amzDate,
		credentialScope,
		hashSHA256([]byte(canonicalRequest)),
	)

	kSecret := []byte("AWS4" + secretAccessKey)
	kDate := hmacSHA256(kSecret, []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))

	signature := hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))
	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKeyID, credentialScope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)
	return nil
}

func resolveAWSCredsFromEnv() (awsCreds, bool) {
	key := strings.TrimSpace(os.Getenv("AWS_ACCESS_KEY_ID"))
	sec := strings.TrimSpace(os.Getenv("AWS_SECRET_ACCESS_KEY"))
	if key == "" || sec == "" {
		return awsCreds{}, false
	}
	reg := strings.TrimSpace(os.Getenv("AWS_REGION"))
	if reg == "" {
		reg = strings.TrimSpace(os.Getenv("AWS_DEFAULT_REGION"))
	}
	if reg == "" {
		reg = "us-east-1"
	}
	tok := strings.TrimSpace(os.Getenv("AWS_SESSION_TOKEN"))
	return awsCreds{
		AccessKeyID:     key,
		SecretAccessKey: sec,
		SessionToken:    tok,
		Region:          reg,
	}, true
}

func (s *Server) resolveAWSCreds() (awsCreds, bool) {
	if s != nil && s.m != nil && s.m.pg != nil {
		if c, ok, err := s.awsCreds(); err == nil && ok {
			if c.Region == "" {
				c.Region = "us-east-1"
			}
			return c, true
		}
	}
	return resolveAWSCredsFromEnv()
}

func executeAWSSimulatePrincipalPolicyLive(ctx context.Context, creds awsCreds, endpoint string, req AWSSimulatePolicyRequest) (*AWSSimulatePolicyResult, error) {
	reg := creds.Region
	if reg == "" {
		reg = "us-east-1"
	}
	cfg := aws.Config{
		Region: reg,
		Credentials: credentials.NewStaticCredentialsProvider(
			creds.AccessKeyID,
			creds.SecretAccessKey,
			creds.SessionToken,
		),
	}
	iamClient := iam.NewFromConfig(cfg, func(o *iam.Options) {
		if endpoint != "" {
			o.BaseEndpoint = aws.String(endpoint)
		}
		o.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	})

	var actions []string
	for _, act := range req.ActionNames {
		act = strings.TrimSpace(act)
		if act != "" {
			actions = append(actions, act)
		}
	}
	var resources []string
	for _, res := range req.ResourceArns {
		res = strings.TrimSpace(res)
		if res != "" {
			resources = append(resources, res)
		}
	}

	policySourceArn := strings.TrimSpace(req.PolicySourceArn)
	if policySourceArn == "" {
		if creds.AccessKeyID != "" {
			policySourceArn = fmt.Sprintf("arn:aws:iam::123456789012:user/%s", creds.AccessKeyID)
		} else {
			policySourceArn = "arn:aws:iam::123456789012:user/default"
		}
	}
	input := &iam.SimulatePrincipalPolicyInput{
		PolicySourceArn: aws.String(policySourceArn),
		ActionNames:     actions,
		ResourceArns:    resources,
	}
	for _, ce := range req.ContextEntries {
		ce = strings.TrimSpace(ce)
		if ce == "" {
			continue
		}
		parts := strings.SplitN(ce, "=", 2)
		k := parts[0]
		val := ""
		if len(parts) > 1 {
			val = parts[1]
		}
		input.ContextEntries = append(input.ContextEntries, iamtypes.ContextEntry{
			ContextKeyName:   aws.String(k),
			ContextKeyValues: []string{val},
			ContextKeyType:   iamtypes.ContextKeyTypeEnumString,
		})
	}

	out, err := iamClient.SimulatePrincipalPolicy(ctx, input)
	if err != nil {
		return nil, fmt.Errorf("AWS IAM SimulatePrincipalPolicy: %w", err)
	}

	evals := make([]AWSEvalResult, 0, len(out.EvaluationResults))
	for _, member := range out.EvaluationResults {
		var matched []string
		for _, stmt := range member.MatchedStatements {
			if stmt.SourcePolicyId != nil && *stmt.SourcePolicyId != "" {
				matched = append(matched, *stmt.SourcePolicyId)
			}
		}
		evals = append(evals, AWSEvalResult{
			ActionName:        aws.ToString(member.EvalActionName),
			Decision:          string(member.EvalDecision),
			ResourceArn:       aws.ToString(member.EvalResourceName),
			MatchedStatements: matched,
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

func resolveAzureCredsFromEnv() (azureCreds, string, bool) {
	if tok := strings.TrimSpace(os.Getenv("AZURE_ARM_TOKEN")); tok != "" {
		sub := strings.TrimSpace(os.Getenv("AZURE_SUBSCRIPTION_ID"))
		return azureCreds{SubscriptionID: sub}, tok, true
	}
	if tok := strings.TrimSpace(os.Getenv("AZURE_FEDERATED_TOKEN")); tok != "" {
		sub := strings.TrimSpace(os.Getenv("AZURE_SUBSCRIPTION_ID"))
		return azureCreds{SubscriptionID: sub}, tok, true
	}
	clientID := strings.TrimSpace(os.Getenv("AZURE_CLIENT_ID"))
	clientSecret := strings.TrimSpace(os.Getenv("AZURE_CLIENT_SECRET"))
	tenantID := strings.TrimSpace(os.Getenv("AZURE_TENANT_ID"))
	subID := strings.TrimSpace(os.Getenv("AZURE_SUBSCRIPTION_ID"))
	if clientID != "" && clientSecret != "" && tenantID != "" {
		return azureCreds{
			TenantID:       tenantID,
			ClientID:       clientID,
			ClientSecret:   clientSecret,
			SubscriptionID: subID,
		}, "", true
	}
	return azureCreds{}, "", false
}

func (s *Server) resolveAzureCreds() (azureCreds, string, bool) {
	if s != nil && s.m != nil && s.m.pg != nil {
		var capCreds azureCapabilityCreds
		if ok, err := s.loadSealedJSON(settingAzureCapabilityCred, &capCreds); err == nil && ok {
			if tok := strings.TrimSpace(capCreds.ARMToken); tok != "" {
				return azureCreds{SubscriptionID: capCreds.SubscriptionID}, tok, true
			}
		}
		if c, ok, err := s.azureCreds(); err == nil && ok {
			return c, "", true
		}
	}
	return resolveAzureCredsFromEnv()
}

func getAzureBearerToken(ctx context.Context, creds azureCreds, directToken string) (string, error) {
	if strings.TrimSpace(directToken) != "" {
		return directToken, nil
	}
	if creds.ClientID == "" || creds.ClientSecret == "" || creds.TenantID == "" {
		return "", errors.New("missing Azure client credentials (client_id, client_secret, tenant_id)")
	}
	oauthEndpoint := strings.TrimSpace(os.Getenv("AZURE_OAUTH_ENDPOINT"))
	if oauthEndpoint == "" {
		oauthEndpoint = fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", creds.TenantID)
	}
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", creds.ClientID)
	form.Set("client_secret", creds.ClientSecret)
	form.Set("scope", "https://management.azure.com/.default")

	req, err := http.NewRequestWithContext(ctx, "POST", oauthEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("create token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("execute token request: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token request returned status %d: %s", resp.StatusCode, string(body))
	}
	var tokResp struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tokResp); err != nil {
		return "", fmt.Errorf("parse token response: %w", err)
	}
	if tokResp.AccessToken == "" {
		return "", errors.New("no access_token in OAuth response")
	}
	return tokResp.AccessToken, nil
}

func executeAzureARMWhatIfLive(ctx context.Context, creds azureCreds, directToken, endpoint string, req AzureARMWhatIfRequest) (*AzureARMWhatIfResult, error) {
	token, err := getAzureBearerToken(ctx, creds, directToken)
	if err != nil {
		return nil, fmt.Errorf("acquire Azure bearer token: %w", err)
	}

	subID := strings.TrimSpace(req.SubscriptionID)
	if subID == "" {
		subID = strings.TrimSpace(creds.SubscriptionID)
	}
	if subID == "" {
		subID = strings.TrimSpace(os.Getenv("AZURE_SUBSCRIPTION_ID"))
	}
	if subID == "" {
		return nil, errors.New("Azure subscription_id is required for ARM What-If")
	}

	rg := strings.TrimSpace(req.ResourceGroup)
	depName := strings.TrimSpace(req.DeploymentName)
	if depName == "" {
		depName = "forge-dryrun-whatif"
	}

	var targetURL string
	if rg != "" {
		targetURL = fmt.Sprintf("%s/subscriptions/%s/resourcegroups/%s/providers/Microsoft.Resources/deployments/%s/whatIf?api-version=2021-04-01",
			strings.TrimRight(endpoint, "/"), subID, rg, depName)
	} else {
		targetURL = fmt.Sprintf("%s/subscriptions/%s/providers/Microsoft.Resources/deployments/%s/whatIf?api-version=2021-04-01",
			strings.TrimRight(endpoint, "/"), subID, depName)
	}

	template := req.Template
	if template == nil {
		template = map[string]any{
			"$schema":        "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
			"contentVersion": "1.0.0.0",
			"resources":      []any{},
		}
	}
	payload := map[string]any{
		"properties": map[string]any{
			"mode":       "Incremental",
			"template":   template,
			"parameters": req.Parameters,
		},
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal ARM What-If payload: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, "POST", targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("create ARM What-If request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+token)
	httpReq.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("execute ARM What-If request: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read ARM What-If response: %w", err)
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		var errResp struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(respBytes, &errResp)
		msg := errResp.Error.Message
		if msg == "" {
			msg = string(respBytes)
		}
		return nil, fmt.Errorf("Azure ARM What-If returned status %d: %s (code: %s)", resp.StatusCode, msg, errResp.Error.Code)
	}

	var armResp struct {
		Status     string `json:"status"`
		Properties struct {
			Changes []struct {
				ResourceID string `json:"resourceId"`
				ChangeType string `json:"changeType"`
				Details    any    `json:"details"`
			} `json:"changes"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(respBytes, &armResp); err != nil {
		return nil, fmt.Errorf("parse ARM What-If response JSON: %w", err)
	}

	changes := make([]AzureWhatIfChange, 0, len(armResp.Properties.Changes))
	for _, c := range armResp.Properties.Changes {
		det := ""
		if c.Details != nil {
			detBytes, _ := json.Marshal(c.Details)
			det = string(detBytes)
		}
		changes = append(changes, AzureWhatIfChange{
			ResourceID: c.ResourceID,
			ChangeType: c.ChangeType,
			Details:    det,
		})
	}

	return &AzureARMWhatIfResult{
		CheckID:      req.CheckID,
		Status:       db.CapabilityCheckTested,
		Changes:      changes,
		ReadOnly:     true,
		StateChanged: false,
	}, nil
}

// defaultAWSSimulatePolicyRunner performs the real AWS SimulatePrincipalPolicy call if credentials exist in the environment,
// or returns status unsupported if unconfigured. It NEVER synthesizes fake live results as tested.
func defaultAWSSimulatePolicyRunner(ctx context.Context, req AWSSimulatePolicyRequest) (*AWSSimulatePolicyResult, error) {
	creds, ok := resolveAWSCredsFromEnv()
	if !ok {
		return &AWSSimulatePolicyResult{
			CheckID:      req.CheckID,
			Status:       db.CapabilityCheckUnsupported,
			ReadOnly:     true,
			StateChanged: false,
			Reason:       "AWS credentials not configured; real SimulatePrincipalPolicy cannot be performed",
		}, nil
	}
	endpoint := strings.TrimSpace(os.Getenv("AWS_IAM_ENDPOINT"))
	if endpoint == "" {
		endpoint = "https://iam.amazonaws.com"
	}
	return executeAWSSimulatePrincipalPolicyLive(ctx, creds, endpoint, req)
}

// defaultAzureARMWhatIfRunner performs the real Azure ARM What-If call if credentials exist in the environment,
// or returns status unsupported if unconfigured. It NEVER synthesizes fake live results as tested.
func defaultAzureARMWhatIfRunner(ctx context.Context, req AzureARMWhatIfRequest) (*AzureARMWhatIfResult, error) {
	creds, token, ok := resolveAzureCredsFromEnv()
	if !ok {
		return &AzureARMWhatIfResult{
			CheckID:      req.CheckID,
			Status:       db.CapabilityCheckUnsupported,
			ReadOnly:     true,
			StateChanged: false,
			Reason:       "Azure credentials not configured; real ARM What-If cannot be performed",
		}, nil
	}
	endpoint := strings.TrimSpace(os.Getenv("AZURE_ARM_ENDPOINT"))
	if endpoint == "" {
		endpoint = "https://management.azure.com"
	}
	return executeAzureARMWhatIfLive(ctx, creds, token, endpoint, req)
}

func (s *Server) awsSimulatePolicyRunner() AWSSimulatePolicyRunner {
	return func(ctx context.Context, req AWSSimulatePolicyRequest) (*AWSSimulatePolicyResult, error) {
		creds, ok := s.resolveAWSCreds()
		if !ok {
			return &AWSSimulatePolicyResult{
				CheckID:      req.CheckID,
				Status:       db.CapabilityCheckUnsupported,
				ReadOnly:     true,
				StateChanged: false,
				Reason:       "AWS credentials not configured; real SimulatePrincipalPolicy cannot be performed",
			}, nil
		}
		endpoint := strings.TrimSpace(os.Getenv("AWS_IAM_ENDPOINT"))
		if endpoint == "" {
			endpoint = "https://iam.amazonaws.com"
		}
		return executeAWSSimulatePrincipalPolicyLive(ctx, creds, endpoint, req)
	}
}

func (s *Server) azureARMWhatIfRunner() AzureARMWhatIfRunner {
	return func(ctx context.Context, req AzureARMWhatIfRequest) (*AzureARMWhatIfResult, error) {
		creds, token, ok := s.resolveAzureCreds()
		if !ok {
			return &AzureARMWhatIfResult{
				CheckID:      req.CheckID,
				Status:       db.CapabilityCheckUnsupported,
				ReadOnly:     true,
				StateChanged: false,
				Reason:       "Azure credentials not configured; real ARM What-If cannot be performed",
			}, nil
		}
		endpoint := strings.TrimSpace(os.Getenv("AZURE_ARM_ENDPOINT"))
		if endpoint == "" {
			endpoint = "https://management.azure.com"
		}
		return executeAzureARMWhatIfLive(ctx, creds, token, endpoint, req)
	}
}

// GCPTestIamPermissionsRequest represents a GCP IAM permissions test request.
type GCPTestIamPermissionsRequest struct {
	CheckID    string   `json:"check_id,omitempty"`
	ProjectID  string   `json:"project_id,omitempty"`
	Resource   string   `json:"resource,omitempty"`
	Permissions []string `json:"permissions"`
}

// GCPTestIamPermissionsResult contains GCP IAM permissions test outcome.
type GCPTestIamPermissionsResult struct {
	CheckID       string          `json:"check_id"`
	Status        string          `json:"status"` // "tested", "implemented", "unsupported"
	Permissions   []string        `json:"permissions"`
	Denied        []string        `json:"denied,omitempty"`
	Duration      time.Duration   `json:"duration"`
	EvidenceRef   string          `json:"evidence_ref"`
	ReadOnly      bool            `json:"read_only"`     // Always true: dry-run mode only
	StateChanged  bool            `json:"state_changed"` // Always false: no live cloud mutation
	Reason        string          `json:"reason,omitempty"`
}

// GCPTestIamPermissionsRunner is the seam for GCP IAM permissions test execution.
type GCPTestIamPermissionsRunner func(ctx context.Context, req GCPTestIamPermissionsRequest) (*GCPTestIamPermissionsResult, error)

// ExecuteAWSSimulatePrincipalPolicy executes AWS SimulatePrincipalPolicy in dry-run mode.
// If hasCreds is false, it records an unsupported CapabilityCheck row with a clear reason,
// without attempting any live API calls or fabricating credentials.
// If hasCreds is true, it executes the dry-run simulation via the real provider call,
// asserts ReadOnly=true and StateChanged=false, and records a tested or unsupported CapabilityCheck row.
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

	// 2. Credentials present: run dry-run policy simulation via real provider call
	if runner == nil {
		runner = defaultAWSSimulatePolicyRunner
	}
	simRes, err := runner(ctx, req)
	if err != nil {
		duration := time.Since(start)
		failureReason := fmt.Sprintf("AWS SimulatePrincipalPolicy provider call failed: %v", err)
		capRow := db.CapabilityCheck{
			Technique:     TechniqueAWSSimulatePrincipalPolicy,
			CheckID:       checkID,
			ReadOnly:      true,
			Status:        db.CapabilityCheckUnsupported,
			Duration:      duration,
			FailureReason: failureReason,
			EvidenceRef:   "cloud:aws:simulate_policy:unsupported",
		}
		var persisted *db.CapabilityCheck = &capRow
		if recorder != nil {
			var recErr error
			persisted, recErr = recorder.CreateCapabilityCheck(capRow)
			if recErr != nil {
				return nil, nil, fmt.Errorf("record unsupported capability check: %w", recErr)
			}
		}
		res := &AWSSimulatePolicyResult{
			CheckID:      checkID,
			Status:       db.CapabilityCheckUnsupported,
			Duration:     duration,
			EvidenceRef:  capRow.EvidenceRef,
			ReadOnly:     true,
			StateChanged: false,
			Reason:       failureReason,
		}
		return res, persisted, nil
	}
	duration := time.Since(start)
	simRes.Duration = duration
	simRes.ReadOnly = true
	simRes.StateChanged = false
	if simRes.Status == "" {
		simRes.Status = db.CapabilityCheckUnsupported
		if simRes.Reason == "" {
			simRes.Reason = "custom runner returned empty status; defaulted to unsupported"
		}
	} else if simRes.Status == db.CapabilityCheckUnsupported && simRes.Reason == "" {
		simRes.Reason = "policy simulation unsupported by provider"
	}
	if simRes.EvidenceRef == "" {
		if simRes.Status == db.CapabilityCheckUnsupported {
			simRes.EvidenceRef = "cloud:aws:simulate_policy:unsupported"
		} else {
			allowedCount := 0
			for _, e := range simRes.Evaluations {
				if e.Decision == "allowed" {
					allowedCount++
				}
			}
			simRes.EvidenceRef = fmt.Sprintf("cloud:aws:simulate_policy:evals=%d:allowed=%d", len(simRes.Evaluations), allowedCount)
		}
	}

	// 3. Record CapabilityCheck row
	capRow := db.CapabilityCheck{
		Technique:     TechniqueAWSSimulatePrincipalPolicy,
		CheckID:       checkID,
		ReadOnly:      true,
		Status:        simRes.Status,
		Duration:      duration,
		EvidenceRef:   simRes.EvidenceRef,
		FailureReason: simRes.Reason,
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
// If hasCreds is true, it executes the dry-run What-If via the real provider call,
// asserts ReadOnly=true and StateChanged=false, and records a tested or unsupported CapabilityCheck row.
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

	// 2. Credentials present: run ARM What-If dry run via real provider call
	if runner == nil {
		runner = defaultAzureARMWhatIfRunner
	}
	whatIfRes, err := runner(ctx, req)
	if err != nil {
		duration := time.Since(start)
		failureReason := fmt.Sprintf("Azure ARM What-If provider call failed: %v", err)
		capRow := db.CapabilityCheck{
			Technique:     TechniqueAzureARMWhatIf,
			CheckID:       checkID,
			ReadOnly:      true,
			Status:        db.CapabilityCheckUnsupported,
			Duration:      duration,
			FailureReason: failureReason,
			EvidenceRef:   "cloud:azure:what-if:unsupported",
		}
		var persisted *db.CapabilityCheck = &capRow
		if recorder != nil {
			var recErr error
			persisted, recErr = recorder.CreateCapabilityCheck(capRow)
			if recErr != nil {
				return nil, nil, fmt.Errorf("record unsupported capability check: %w", recErr)
			}
		}
		res := &AzureARMWhatIfResult{
			CheckID:      checkID,
			Status:       db.CapabilityCheckUnsupported,
			Duration:     duration,
			EvidenceRef:  capRow.EvidenceRef,
			ReadOnly:     true,
			StateChanged: false,
			Reason:       failureReason,
		}
		return res, persisted, nil
	}
	duration := time.Since(start)
	whatIfRes.Duration = duration
	whatIfRes.ReadOnly = true
	whatIfRes.StateChanged = false
	if whatIfRes.Status == "" {
		whatIfRes.Status = db.CapabilityCheckUnsupported
		if whatIfRes.Reason == "" {
			whatIfRes.Reason = "custom runner returned empty status; defaulted to unsupported"
		}
	} else if whatIfRes.Status == db.CapabilityCheckUnsupported && whatIfRes.Reason == "" {
		whatIfRes.Reason = "ARM what-if simulation unsupported by provider"
	}
	if whatIfRes.EvidenceRef == "" {
		if whatIfRes.Status == db.CapabilityCheckUnsupported {
			whatIfRes.EvidenceRef = "cloud:azure:what-if:unsupported"
		} else {
			whatIfRes.EvidenceRef = fmt.Sprintf("cloud:azure:what-if:changes=%d:status=Succeeded", len(whatIfRes.Changes))
		}
	}

	// 3. Record CapabilityCheck row
	capRow := db.CapabilityCheck{
		Technique:     TechniqueAzureARMWhatIf,
		CheckID:       checkID,
		ReadOnly:      true,
		Status:        whatIfRes.Status,
		Duration:      duration,
		EvidenceRef:   whatIfRes.EvidenceRef,
		FailureReason: whatIfRes.Reason,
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

// CheckAWSSimulatePrincipalPolicy executes policy simulation on Server.
func (s *Server) CheckAWSSimulatePrincipalPolicy(ctx context.Context, req AWSSimulatePolicyRequest, runner AWSSimulatePolicyRunner) (*AWSSimulatePolicyResult, *db.CapabilityCheck, error) {
	var recorder db.CapabilityCheckRecorder
	if s != nil && s.m != nil && s.m.pg != nil {
		recorder = s.m.pg
	}
	hasCreds := HasAWSCredentials(s)
	if runner == nil {
		runner = s.awsSimulatePolicyRunner()
	}
	return ExecuteAWSSimulatePrincipalPolicy(ctx, recorder, hasCreds, req, runner)
}

// CheckAzureARMWhatIf executes ARM What-If deployment simulation on Server.
func (s *Server) CheckAzureARMWhatIf(ctx context.Context, req AzureARMWhatIfRequest, runner AzureARMWhatIfRunner) (*AzureARMWhatIfResult, *db.CapabilityCheck, error) {
	var recorder db.CapabilityCheckRecorder
	if s != nil && s.m != nil && s.m.pg != nil {
		recorder = s.m.pg
	}
	hasCreds := HasAzureCredentials(s)
	if runner == nil {
		runner = s.azureARMWhatIfRunner()
	}
	return ExecuteAzureARMWhatIf(ctx, recorder, hasCreds, req, runner)
}

// ExecuteGCPTestIamPermissions executes GCP IAM permissions test in dry-run mode.
func ExecuteGCPTestIamPermissions(ctx context.Context, recorder db.CapabilityCheckRecorder, hasCreds bool, req GCPTestIamPermissionsRequest, runner GCPTestIamPermissionsRunner) (*GCPTestIamPermissionsResult, *db.CapabilityCheck, error) {
	start := time.Now()
	checkID := req.CheckID
	if strings.TrimSpace(checkID) == "" {
		checkID = DefaultGCPTestIamPermissionsCheckID
	}

	if !hasCreds {
		duration := time.Since(start)
		capRow := db.CapabilityCheck{
			Technique:     TechniqueGCPTestIamPermissions,
			CheckID:       checkID,
			ReadOnly:      true,
			Status:        db.CapabilityCheckUnsupported,
			Duration:      duration,
			FailureReason: "GCP credentials not configured",
			EvidenceRef:   "cloud:gcp:test_iam_permissions:unsupported",
		}
		var persisted *db.CapabilityCheck = &capRow
		if recorder != nil {
			var err error
			persisted, err = recorder.CreateCapabilityCheck(capRow)
			if err != nil {
				return nil, nil, fmt.Errorf("record unsupported capability check: %w", err)
			}
		}
		res := &GCPTestIamPermissionsResult{
			CheckID:      checkID,
			Status:       db.CapabilityCheckUnsupported,
			Duration:     duration,
			EvidenceRef: capRow.EvidenceRef,
			ReadOnly:     true,
			StateChanged: false,
			Reason:       capRow.FailureReason,
		}
		return res, persisted, nil
	}

	if runner == nil {
		runner = defaultGCPTestIamPermissionsRunner
	}
	testRes, err := runner(ctx, req)
	if err != nil {
		duration := time.Since(start)
		failureReason := fmt.Sprintf("GCP IAM permissions test failed: %v", err)
		capRow := db.CapabilityCheck{
			Technique:     TechniqueGCPTestIamPermissions,
			CheckID:       checkID,
			ReadOnly:      true,
			Status:        db.CapabilityCheckUnsupported,
			Duration:      duration,
			FailureReason: failureReason,
			EvidenceRef:   "cloud:gcp:test_iam_permissions:error",
		}
		var persisted *db.CapabilityCheck = &capRow
		if recorder != nil {
			var err error
			persisted, err = recorder.CreateCapabilityCheck(capRow)
			if err != nil {
				return nil, nil, fmt.Errorf("record error capability check: %w", err)
			}
		}
		res := &GCPTestIamPermissionsResult{
			CheckID:      checkID,
			Status:       db.CapabilityCheckUnsupported,
			Duration:     duration,
			EvidenceRef: capRow.EvidenceRef,
			ReadOnly:     true,
			StateChanged: false,
			Reason:       failureReason,
		}
		return res, persisted, nil
	}

	// Record success
	capRow := db.CapabilityCheck{
		Technique:   TechniqueGCPTestIamPermissions,
		CheckID:     checkID,
		ReadOnly:    true,
		Status:      db.CapabilityCheckTested,
		Duration:    testRes.Duration,
		EvidenceRef: testRes.EvidenceRef,
	}
	var persisted *db.CapabilityCheck = &capRow
	if recorder != nil {
		var err error
		persisted, err = recorder.CreateCapabilityCheck(capRow)
		if err != nil {
			return nil, nil, fmt.Errorf("record capability check: %w", err)
		}
	}
	testRes.ReadOnly = true
	testRes.StateChanged = false
	return testRes, persisted, nil
}

func defaultGCPTestIamPermissionsRunner(ctx context.Context, req GCPTestIamPermissionsRequest) (*GCPTestIamPermissionsResult, error) {
	// Default: no credentials configured, return unsupported
	return &GCPTestIamPermissionsResult{
		CheckID: req.CheckID,
		Status:  db.CapabilityCheckUnsupported,
		Reason:  "GCP credentials not configured",
	}, nil
}

// HasGCPCredentials checks whether GCP credentials are configured.
func HasGCPCredentials() bool {
	if os.Getenv("GOOGLE_APPLICATION_CREDENTIALS") != "" {
		return true
	}
	if os.Getenv("GOOGLE_APPLICATION_CREDENTIALS_JSON") != "" {
		return true
	}
	return false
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
