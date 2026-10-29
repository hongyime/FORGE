package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"forge/agent"
	actool "forge/internal/norma/tool"
)

// azureCapabilityToolPayload is the exact shape returned to the model. Raw
// enumerator output, tokens, SAS signatures and key material are absent.
type azureCapabilityToolPayload struct {
	Engine            string                `json:"engine"`
	Tenant            string                `json:"tenant,omitempty"`
	Principal         string                `json:"principal,omitempty"`
	Facts             []azureCapabilityFact `json:"facts"`
	FactIDs           []int64               `json:"fact_ids,omitempty"`
	CredentialFactIDs []int64               `json:"credential_fact_ids,omitempty"`
	Notes             []string              `json:"notes,omitempty"`
}

func buildAzureCapabilityPayload(res azureCapabilityResult, factIDs, credIDs []int64, secrets ...string) azureCapabilityToolPayload {
	notes := make([]string, 0, len(res.Notes))
	for _, n := range res.Notes {
		notes = append(notes, redactAzureCapabilityText(n, secrets...))
	}
	return azureCapabilityToolPayload{
		Engine:            res.Engine,
		Tenant:            res.Tenant,
		Principal:         res.Principal,
		Facts:             res.Facts,
		FactIDs:           factIDs,
		CredentialFactIDs: credIDs,
		Notes:             notes,
	}
}

// azurePEASScript resolves the vendored AzurePEAS.py: setting override, then
// upward discovery from cwd. The reference corpus is never consulted.
func (s *Server) azurePEASScript() (string, error) {
	if s.m != nil && s.m.pg != nil {
		if v, ok, _ := s.m.pg.GetSetting(settingAzurePEASPath); ok && strings.TrimSpace(v) != "" {
			p := strings.TrimSpace(v)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p, nil
			}
			return "", fmt.Errorf("%s %q is not a file", settingAzurePEASPath, p)
		}
	}
	const rel = "capabilities/vendor/cloudpeass/AzurePEAS.py"
	var roots []string
	if wd, err := os.Getwd(); err == nil {
		roots = append(roots, wd)
	}
	if exe, err := os.Executable(); err == nil {
		roots = append(roots, filepath.Dir(exe))
	}
	for _, root := range roots {
		dir := root
		for i := 0; i < 8; i++ {
			p := filepath.Join(dir, rel)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p, nil
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return "", fmt.Errorf("AzurePEAS.py not found under %s; set %s", rel, settingAzurePEASPath)
}

// azureCapabilityCreds loads the optional sealed token setting.
func (s *Server) azureCapabilityCreds() (azureCapabilityCreds, bool, error) {
	var c azureCapabilityCreds
	if s.m == nil || s.m.pg == nil {
		return c, false, nil
	}
	ok, err := s.loadSealedJSON(settingAzureCapabilityCred, &c)
	if err != nil || !ok {
		return c, false, err
	}
	if strings.TrimSpace(c.ARMToken) == "" && strings.TrimSpace(c.GraphToken) == "" &&
		strings.TrimSpace(c.TenantID) == "" && strings.TrimSpace(c.SubscriptionID) == "" {
		return c, false, nil
	}
	return c, true, nil
}

func (s *Server) azureCapabilityTools() []actool.CoreTool {
	return []actool.CoreTool{s.azureCapabilityTool()}
}

func (s *Server) azureCapabilityTool() actool.CoreTool {
	return wrTool("azure_capabilities",
		"Enumerate the target Azure tenant/subscription with CloudFox (`cloudfox azure ... all-checks`), the vendored CloudPEASS AzurePEAS.py and/or ROADtools `roadrecon`, then record the ARM/Graph permission map and Entra identity objects (users, service principals, applications, groups, directory roles) as exploration facts. Read-only: every engine issues Get/List/read calls only, and each run is bounded by a timeout, an output cap and an isolated working directory. Credentials come from the encrypted azure_enum_creds setting (tenant_id/client_id/client_secret/subscription_id) and the optional azure_capability_creds setting (arm_token/graph_token); a token, SAS signature or storage key is never accepted as a parameter, returned or logged. config requires a task context because facts are written to the task graph. Set origin_target (an on-list asset) to also record any token/SAS/key found in the output as a masked credential fact. ROADtools needs graph_token and reads it on stdin, never argv.",
		objSchema(map[string]any{
			"tenant":        strParam("optional Entra tenant id or domain (defaults to tenant_id from azure_enum_creds)"),
			"subscription":  strParam("optional subscription id to scope CloudFox (defaults to subscription_id from azure_enum_creds)"),
			"engine":        map[string]any{"type": "string", "enum": []string{"cloudfox", "azurepeass", "roadrecon", "both", "all"}, "description": "enumeration engine (default cloudfox; both = cloudfox+azurepeass, all = all three)"},
			"origin_target": strParam("optional on-list asset the credentials/output came from; required to record credential facts"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Tenant       string `json:"tenant"`
				Subscription string `json:"subscription"`
				Engine       string `json:"engine"`
				OriginTarget string `json:"origin_target"`
			}
			_ = json.Unmarshal(in, &a)
			engine, err := normalizeAzureCapabilityEngine(a.Engine)
			if err != nil {
				return actool.Errorf("azure_capabilities: " + err.Error()), nil
			}
			taskID := agent.RunInfoFrom(ctx).TaskID
			if taskID <= 0 {
				return actool.Errorf("azure_capabilities: a task context is required (capabilities are recorded as task facts)"), nil
			}
			var rec factRecorder
			var credRec credFactWriter
			var checker OriginChecker
			if s.m != nil {
				if t, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok && t.Store != nil {
					rec = t.Store
					credRec = t.Store
				}
				if as := s.m.Assets(); as != nil {
					checker = func(origin string) (bool, error) { return as.TargetContained(taskID, origin) }
				}
			}
			if rec == nil {
				return actool.Errorf("azure_capabilities: task graph is not available for recording"), nil
			}
			capCreds, _, credErr := s.azureCapabilityCreds()
			if credErr != nil {
				return actool.Errorf("azure_capabilities: " + redactAzureCapabilityText(credErr.Error())), nil
			}
			creds := azureCreds{}
			if s.m != nil && s.m.pg != nil {
				if c, ok, err := s.azureCreds(); err != nil {
					return actool.Errorf("azure_capabilities: " + redactAzureCapabilityText(err.Error())), nil
				} else if ok {
					creds = c
				}
			}
			cfg := azureCapabilityConfig{
				Tenant:       firstNonEmpty(a.Tenant, capCreds.TenantID, creds.TenantID),
				Subscription: firstNonEmpty(a.Subscription, capCreds.SubscriptionID, creds.SubscriptionID),
				Engine:       engine,
				OriginTarget: strings.TrimSpace(a.OriginTarget),
				Creds:        creds,
				ARMToken:     capCreds.ARMToken,
				GraphToken:   capCreds.GraphToken,
			}
			if p, err := s.enumExe(settingCloudFoxPath, "cloudfox"); err == nil {
				cfg.CloudFoxPath = p
			}
			if p, err := s.azurePEASScript(); err == nil {
				cfg.AzurePEASPath = p
			}
			if p, err := s.enumExe(settingAzurePEASPython, "python3"); err == nil {
				cfg.PythonPath = p
			}
			if p, err := s.enumExe(settingRoadReconPath, "roadrecon"); err == nil {
				cfg.RoadReconPath = p
			}
			res, err := runAzureCapabilities(ctx, cfg, nil)
			if err != nil {
				return actool.Errorf("azure_capabilities: " + redactAzureCapabilityText(err.Error(), creds.ClientSecret, cfg.ARMToken, cfg.GraphToken)), nil
			}
			factIDs, err := recordAzureCapabilityFacts(rec, res.Facts, nil)
			if err != nil {
				return actool.Errorf("azure_capabilities: recording capabilities failed: " + err.Error()), nil
			}
			var credIDs []int64
			if len(res.CredFacts) > 0 {
				if checker == nil {
					return actool.Errorf("azure_capabilities: credential facts need the task asset store for containment"), nil
				}
				credIDs, err = recordAWSCapabilityCredFacts(credRec, res.CredFacts, checker, nil)
				if err != nil {
					return actool.Errorf("azure_capabilities: recording credential facts failed: " + err.Error()), nil
				}
			}
			return jsonResult(buildAzureCapabilityPayload(res, factIDs, credIDs, creds.ClientSecret, cfg.ARMToken, cfg.GraphToken))
		})
}
