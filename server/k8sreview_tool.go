package server

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"forge/agent"
	actool "forge/internal/norma/tool"
)

// k8sReviewToolPayload is the exact shape returned to the model. Raw tool
// output and token values are deliberately absent.
type k8sReviewToolPayload struct {
	Engine            string              `json:"engine"`
	Target            string              `json:"target,omitempty"`
	Namespace         string              `json:"namespace"`
	Subject           string              `json:"subject,omitempty"`
	Facts             []k8sCapabilityFact `json:"facts"`
	FactIDs           []int64             `json:"fact_ids,omitempty"`
	CredentialFactIDs []int64             `json:"credential_fact_ids,omitempty"`
	Notes             []string            `json:"notes,omitempty"`
}

func buildK8sReviewPayload(res k8sReviewResult, factIDs, credIDs []int64) k8sReviewToolPayload {
	notes := make([]string, 0, len(res.Notes))
	for _, n := range res.Notes {
		notes = append(notes, redactK8sText(n))
	}
	return k8sReviewToolPayload{
		Engine:            res.Engine,
		Target:            res.Target,
		Namespace:         res.Namespace,
		Subject:           res.Subject,
		Facts:             res.Facts,
		FactIDs:           factIDs,
		CredentialFactIDs: credIDs,
		Notes:             notes,
	}
}

func (s *Server) k8sCapabilityTools() []actool.CoreTool {
	return []actool.CoreTool{s.k8sReviewTool()}
}

func init() {
	registerCloudCapabilityProvider((*Server).k8sCapabilityTools)
}

func (s *Server) k8sReviewTool() actool.CoreTool {
	return wrTool("k8s_review",
		"Review an authorized Kubernetes control plane: kube-hunter passive remote scan (JSON report) plus `kubectl auth can-i --list`, recorded as exploration facts (subject, verb, resource, namespace, risk, finding). Read-only: no --active scan, no workload mutation, and the only kubectl call is the authorization review. Each run is bounded by a timeout and an output cap. A missing kube-hunter or kubectl degrades to a note; a raw token, kubeconfig or secret value is never accepted as a parameter, returned or logged. config requires a task context because facts are written to the task graph. Set origin_target (an on-list asset) to also record any JWT observed in the output as a masked credential fact.",
		objSchema(map[string]any{
			"target":        strParam("optional API server host or host:port; required for kube-hunter and used as kubectl --server when set"),
			"namespace":     strParam("namespace for the RBAC review (default default)"),
			"subject":       strParam("optional identity to review with --as (for example system:serviceaccount:ns:name)"),
			"engine":        map[string]any{"type": "string", "enum": []string{"kube-hunter", "can-i", "both"}, "description": "review engine (default both)"},
			"kubeconfig":    strParam("optional kubeconfig path passed to kubectl via KUBECONFIG; never read or echoed"),
			"origin_target": strParam("optional on-list asset the output came from; required to record credential facts"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Target       string `json:"target"`
				Namespace    string `json:"namespace"`
				Subject      string `json:"subject"`
				Engine       string `json:"engine"`
				Kubeconfig   string `json:"kubeconfig"`
				OriginTarget string `json:"origin_target"`
			}
			_ = json.Unmarshal(in, &a)
			engine, err := normalizeK8sReviewEngine(a.Engine)
			if err != nil {
				return actool.Errorf("k8s_review: " + err.Error()), nil
			}
			taskID := agent.RunInfoFrom(ctx).TaskID
			if taskID <= 0 {
				return actool.Errorf("k8s_review: a task context is required (capabilities are recorded as task facts)"), nil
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
				return actool.Errorf("k8s_review: task graph is not available for recording"), nil
			}
			kubeconfig, err := k8sReviewKubeconfig(a.Kubeconfig)
			if err != nil {
				return actool.Errorf("k8s_review: " + redactK8sText(err.Error())), nil
			}
			cfg := k8sReviewConfig{
				Target:       a.Target,
				Namespace:    a.Namespace,
				Subject:      a.Subject,
				Engine:       engine,
				Kubeconfig:   kubeconfig,
				OriginTarget: strings.TrimSpace(a.OriginTarget),
			}
			if p, err := s.enumExe(settingKubeHunterPath, "kube-hunter"); err == nil {
				cfg.KubeHunterPath = p
			}
			if p, err := s.enumExe(settingKubectlPath, "kubectl"); err == nil {
				cfg.KubectlPath = p
			}
			res, err := runK8sReview(ctx, cfg, nil)
			if err != nil {
				return actool.Errorf("k8s_review: " + redactK8sText(err.Error())), nil
			}
			factIDs, err := recordK8sCapabilityFacts(rec, res.Facts, nil)
			if err != nil {
				return actool.Errorf("k8s_review: recording capabilities failed: " + err.Error()), nil
			}
			var credIDs []int64
			if len(res.CredFacts) > 0 {
				if checker == nil {
					return actool.Errorf("k8s_review: credential facts need the task asset store for containment"), nil
				}
				credIDs, err = recordAWSCapabilityCredFacts(credRec, res.CredFacts, checker, nil)
				if err != nil {
					return actool.Errorf("k8s_review: recording credential facts failed: " + err.Error()), nil
				}
			}
			return jsonResult(buildK8sReviewPayload(res, factIDs, credIDs))
		})
}
