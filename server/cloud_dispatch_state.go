package server

import (
	"encoding/json"
	"strings"

	"forge/db"
)

// Cloud-provider dispatch tokens. A provider token is emitted only when the
// operator has granted target authorization and is exposed as a derived service
// selector, so the rule can require prior_state: target-authorization-confirmed
// (the matcher has one prior_state predicate and no conjunction) while still
// selecting exactly one provider.
const (
	priorCloudProvider      = "cloud-provider"
	priorCloudProviderAWS   = "cloud-provider-aws"
	priorCloudProviderGCP   = "cloud-provider-gcp"
	priorCloudProviderAzure = "cloud-provider-azure"
	priorCloudProviderK8s   = "cloud-provider-k8s"
)

// cloudProviderPriorState adds the provider tokens derived from the task's
// recorded cloud evidence: provider fields and capability/DNS kinds on facts,
// cloud hostname conventions and kubelet/etcd ports on assets, and cloud
// credential kinds. It is purely local evidence classification; it resolves
// nothing and makes no request.
func cloudProviderPriorState(facts []*db.Node, assets []*db.Asset, authorized bool, prior, services map[string]bool) {
	if !authorized || prior == nil {
		return
	}
	providers := map[string]bool{}
	add := func(provider string) {
		if provider != "" {
			providers[provider] = true
		}
	}
	for _, n := range facts {
		if n == nil || len(n.Payload) == 0 {
			continue
		}
		cloudProvidersFromFact(n.Payload, add)
	}
	for _, a := range assets {
		if a == nil {
			continue
		}
		cloudProvidersFromAsset(a, add)
	}
	for provider := range providers {
		token := "cloud-provider-" + provider
		prior[token] = true
		prior[priorCloudProvider] = true
		if services != nil {
			services[token] = true
		}
	}
}

// cloudProvidersFromFact reads the cloud evidence a fact payload already
// carries. Unknown providers and lookalike values yield no token.
func cloudProvidersFromFact(payload []byte, add func(string)) {
	var p map[string]any
	if json.Unmarshal(payload, &p) != nil {
		return
	}
	for _, key := range []string{"provider", "cloud", "cloud_provider"} {
		if s, ok := p[key].(string); ok {
			cloudProvidersFromLabel(s, add)
		}
	}
	// kind carries the cloud DNS convention (aws-s3-bucket, gcp-gcs-*, azure-blob)
	// and source/cred_kind carry the enumerator or credential family.
	for _, key := range []string{"kind", "cred_kind", "source"} {
		if s, ok := p[key].(string); ok {
			add(cloudProviderFromLabel(s))
		}
	}
	for _, key := range []string{"host", "hostname", "host_name", "url", "endpoint", "domain"} {
		if s, ok := p[key].(string); ok {
			addCloudProvidersFromHost(s, add)
		}
	}
	if ranges, ok := p["ranges"].([]any); ok {
		for _, item := range ranges {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if s, ok := m["provider"].(string); ok {
				cloudProvidersFromLabel(s, add)
			}
		}
	}
	if technologies, ok := p["technologies"].([]any); ok {
		for _, item := range technologies {
			if s, ok := item.(string); ok {
				addCloudProvidersFromHost(s, add)
			}
		}
	}
}

// cloudProvidersFromAsset reads provider fields, host conventions, technology
// hints, service names and kubelet/etcd ports from one asset.
func cloudProvidersFromAsset(a *db.Asset, add func(string)) {
	for _, key := range []string{"provider", "cloud", "cloud_provider"} {
		if s, ok := a.Extra[key].(string); ok {
			cloudProvidersFromLabel(s, add)
		}
	}
	addCloudProvidersFromHost(a.URL, add)
	addCloudProvidersFromHost(a.Domain, add)
	addCloudProvidersFromHost(a.RootDomain, add)
	addCloudProvidersFromHost(a.PageTitle, add)
	addCloudProvidersFromHost(a.ServiceName, add)
	addCloudProvidersFromHost(a.ServiceType, add)
	for _, tech := range a.Technologies {
		addCloudProvidersFromHost(tech, add)
	}
	for _, port := range assetPorts(a) {
		if cloudK8sPorts[port] {
			add("k8s")
		}
	}
}

// cloudK8sPorts are the control-plane ports that only a Kubernetes asset
// normally exposes: API server, kubelet (read/write and read-only) and etcd.
var cloudK8sPorts = map[string]bool{
	"6443": true, "10250": true, "10255": true, "2379": true, "2380": true,
}

// cloudProvidersFromLabel maps an explicit provider/kind/source label. Compound
// managed-service labels also imply Kubernetes.
func cloudProvidersFromLabel(raw string, add func(string)) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "eks":
		add("aws")
		add("k8s")
		return
	case "gke":
		add("gcp")
		add("k8s")
		return
	case "aks":
		add("azure")
		add("k8s")
		return
	}
	add(cloudProviderFromLabel(v))
}

// cloudProviderFromLabel maps one provider-ish label to a token. It is
// deliberately conservative: an unknown label (for example digitalocean) yields
// "" rather than guessing.
func cloudProviderFromLabel(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return ""
	}
	switch {
	case strings.Contains(v, "aws"), strings.Contains(v, "amazon"):
		return "aws"
	case strings.Contains(v, "gcp"), strings.Contains(v, "google"):
		return "gcp"
	case strings.Contains(v, "azure"), strings.Contains(v, "microsoft"):
		return "azure"
	case strings.Contains(v, "k8s"), strings.Contains(v, "kubernetes"), strings.Contains(v, "kube"):
		return "k8s"
	}
	return ""
}

// addCloudProvidersFromHost classifies a hostname, URL or technology string by
// its provider-owned suffix. The match is label-anchored, so a lookalike such as
// nots3.amazonaws.com.evil.test is not flagged.
func addCloudProvidersFromHost(raw string, add func(string)) {
	host := normalizeDNSHost(raw)
	if host == "" {
		return
	}
	if host == "kubernetes" || host == "k8s" || strings.Contains(host, "kubernetes") ||
		strings.Contains(host, "kubernetes-dashboard") ||
		strings.Contains(host, ".k8s.") || strings.Contains(host, ".kube.") ||
		strings.Contains(host, ".kubelet.") || strings.HasPrefix(host, "kubelet") {
		add("k8s")
	}
	switch {
	case hasHostSuffix(host, "amazonaws.com"), hasHostSuffix(host, "aws.amazon.com"),
		hasHostSuffix(host, "cloudfront.net"), hasHostSuffix(host, "elasticbeanstalk.com"):
		add("aws")
	}
	if hasHostSuffix(host, "eks.amazonaws.com") {
		add("k8s")
	}
	switch {
	case hasHostSuffix(host, "googleapis.com"), hasHostSuffix(host, "googleusercontent.com"),
		hasHostSuffix(host, "appspot.com"), hasHostSuffix(host, "run.app"),
		hasHostSuffix(host, "cloudfunctions.net"), hasHostSuffix(host, "firebaseapp.com"):
		add("gcp")
	}
	if hasHostSuffix(host, "container.googleapis.com") ||
		strings.Contains(host, ".gke.") || strings.HasPrefix(host, "gke-") {
		add("k8s")
	}
	switch {
	case hasHostSuffix(host, "blob.core.windows.net"), hasHostSuffix(host, "core.windows.net"),
		hasHostSuffix(host, "azurewebsites.net"), hasHostSuffix(host, "cloudapp.azure.com"),
		hasHostSuffix(host, "azureedge.net"), hasHostSuffix(host, "azure.com"),
		hasHostSuffix(host, "microsoftonline.com"), hasHostSuffix(host, "azmk8s.io"):
		add("azure")
	}
	if hasHostSuffix(host, "azmk8s.io") {
		add("k8s")
	}
}

// hasHostSuffix reports whether host is the suffix itself or a subdomain of it.
func hasHostSuffix(host, suffix string) bool {
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}
