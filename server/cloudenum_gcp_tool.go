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

// gcpCapabilityToolPayload is the exact shape returned to the model. Raw
// enumerator output, tokens and key material are deliberately absent.
type gcpCapabilityToolPayload struct {
	Engine            string              `json:"engine"`
	Project           string              `json:"project"`
	Principal         string              `json:"principal,omitempty"`
	Facts             []gcpCapabilityFact `json:"facts"`
	FactIDs           []int64             `json:"fact_ids,omitempty"`
	CredentialFactIDs []int64             `json:"credential_fact_ids,omitempty"`
	Notes             []string            `json:"notes,omitempty"`
}

func buildGCPCapabilityPayload(res gcpCapabilityResult, factIDs, credIDs []int64, token string) gcpCapabilityToolPayload {
	notes := make([]string, 0, len(res.Notes))
	for _, n := range res.Notes {
		notes = append(notes, redactGCPCapabilityText(n, token))
	}
	return gcpCapabilityToolPayload{
		Engine:            res.Engine,
		Project:           res.Project,
		Principal:         res.Principal,
		Facts:             res.Facts,
		FactIDs:           factIDs,
		CredentialFactIDs: credIDs,
		Notes:             notes,
	}
}

// gcppeassScript resolves the vendored GCPPEAS.py: setting override, then
// upward discovery from cwd. The reference corpus is never consulted.
func (s *Server) gcppeassScript() (string, error) {
	if s.m != nil && s.m.pg != nil {
		if v, ok, _ := s.m.pg.GetSetting(settingGCPPEASPath); ok && strings.TrimSpace(v) != "" {
			p := strings.TrimSpace(v)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p, nil
			}
			return "", fmt.Errorf("%s %q is not a file", settingGCPPEASPath, p)
		}
	}
	const rel = "capabilities/vendor/cloudpeass/GCPPEAS.py"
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
	return "", fmt.Errorf("GCPPEAS.py not found under %s; set %s", rel, settingGCPPEASPath)
}

func (s *Server) gcpCapabilityTools() []actool.CoreTool {
	return []actool.CoreTool{s.gcpCapabilityTool()}
}

func (s *Server) gcpCapabilityTool() actool.CoreTool {
	return wrTool("gcp_capabilities",
		"Enumerate the target GCP project's effective permissions with CloudFox (`cloudfox gcp --project <p> all-checks`) and/or the vendored CloudPEASS GCPPEAS.py, then record the permission map as exploration facts (principal, service, action, resource, risk). Read-only: both engines issue Get/List/testIamPermissions/getIamPolicy calls only, and each run is bounded by a timeout, an output cap and a 16-project cap. Credentials come from the encrypted gcp_enum_creds setting (access_token + project_id) or an explicitly supplied service-account key path; a raw access token, service-account key, refresh token or client secret is never accepted as a parameter, returned or logged. config requires a task context because facts are written to the task graph. Set origin_target (an on-list asset) to also record any access token found in the output as a masked credential fact.",
		objSchema(map[string]any{
			"project":       strParam("GCP project id to enumerate (comma-separated up to 16; defaults to project_id from gcp_enum_creds)"),
			"engine":        map[string]any{"type": "string", "enum": []string{"cloudfox", "gcppeass", "both"}, "description": "enumeration engine (default cloudfox)"},
			"sa_key_path":   strParam("optional service-account JSON path passed to the child via GOOGLE_APPLICATION_CREDENTIALS; never echoed"),
			"origin_target": strParam("optional on-list asset the credentials/output came from; required to record credential facts"),
		}, "project"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Project      string `json:"project"`
				Engine       string `json:"engine"`
				SAKeyPath    string `json:"sa_key_path"`
				OriginTarget string `json:"origin_target"`
			}
			_ = json.Unmarshal(in, &a)
			engine, err := normalizeGCPCapabilityEngine(a.Engine)
			if err != nil {
				return actool.Errorf("gcp_capabilities: " + err.Error()), nil
			}
			taskID := agent.RunInfoFrom(ctx).TaskID
			if taskID <= 0 {
				return actool.Errorf("gcp_capabilities: a task context is required (capabilities are recorded as task facts)"), nil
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
				return actool.Errorf("gcp_capabilities: task graph is not available for recording"), nil
			}
			creds := gcpCreds{}
			if s.m != nil && s.m.pg != nil {
				if c, ok, credErr := s.gcpCreds(); credErr != nil {
					return actool.Errorf("gcp_capabilities: " + redactGCPCapabilityText(credErr.Error(), "")), nil
				} else if ok {
					creds = c
				}
			}
			project := strings.TrimSpace(a.Project)
			if project == "" {
				project = strings.TrimSpace(creds.ProjectID)
			}
			project, err = normalizeGCPProjects(project)
			if err != nil {
				return actool.Errorf("gcp_capabilities: " + err.Error()), nil
			}
			cfg := gcpCapabilityConfig{
				Project:      project,
				Engine:       engine,
				SAKeyPath:    strings.TrimSpace(a.SAKeyPath),
				OriginTarget: strings.TrimSpace(a.OriginTarget),
				Creds:        creds,
			}
			if p, err := s.enumExe(settingCloudFoxPath, "cloudfox"); err == nil {
				cfg.CloudFoxPath = p
			}
			if p, err := s.gcppeassScript(); err == nil {
				cfg.GCPPEASPath = p
			}
			if p, err := s.enumExe(settingGCPPEASPython, "python3"); err == nil {
				cfg.PythonPath = p
			}
			res, err := runGCPCapabilities(ctx, cfg, nil)
			if err != nil {
				return actool.Errorf("gcp_capabilities: " + redactGCPCapabilityText(err.Error(), creds.AccessToken)), nil
			}
			factIDs, err := recordGCPCapabilityFacts(rec, res.Facts, nil)
			if err != nil {
				return actool.Errorf("gcp_capabilities: recording capabilities failed: " + err.Error()), nil
			}
			var credIDs []int64
			if len(res.CredFacts) > 0 {
				if checker == nil {
					return actool.Errorf("gcp_capabilities: credential facts need the task asset store for containment"), nil
				}
				credIDs, err = recordAWSCapabilityCredFacts(credRec, res.CredFacts, checker, nil)
				if err != nil {
					return actool.Errorf("gcp_capabilities: recording credential facts failed: " + err.Error()), nil
				}
			}
			return jsonResult(buildGCPCapabilityPayload(res, factIDs, credIDs, creds.AccessToken))
		})
}
