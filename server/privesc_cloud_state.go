package server

import (
	"encoding/json"
	"strings"

	"forge/db"
)

// Prior-state tokens for deterministic cloud identity-privilege dispatch. A
// token exists only when the operator has granted target authorization and the
// task already holds the matching cloud_capability fact, because the rule
// matcher carries one prior_state predicate and no conjunction: authorization
// and the permission fact are preconditions of the token's existence, not two
// separate match fields.
const (
	priorPrivescAWSPassRole      = "cloud-privesc-aws-passrole"
	priorPrivescAWSPolicyVersion = "cloud-privesc-aws-policy-version"
	priorPrivescAWSAttachPolicy  = "cloud-privesc-aws-attach-policy"
	priorPrivescAWSCreateKey     = "cloud-privesc-aws-create-key"
	priorPrivescAWSAssumeRole    = "cloud-privesc-aws-assume-role"
	priorPrivescAWSTrustBackdoor = "cloud-privesc-aws-trust-backdoor"

	priorPrivescGCPTokenMint        = "cloud-privesc-gcp-token-mint"
	priorPrivescGCPSAKey            = "cloud-privesc-gcp-sa-key"
	priorPrivescGCPWorkloadIdentity = "cloud-privesc-gcp-workload-identity"

	priorPrivescAzureKeyVault       = "cloud-privesc-azure-keyvault"
	priorPrivescAzureRoleAssignment = "cloud-privesc-azure-role-assignment"
	priorPrivescAzureAppCredentials = "cloud-privesc-azure-app-credentials"

	priorPrivescK8sClusterAdmin = "cloud-privesc-k8s-cluster-admin"
	priorPrivescK8sSAToken      = "cloud-privesc-k8s-sa-token"
	priorPrivescK8sPodEscape    = "cloud-privesc-k8s-pod-escape"
)

// cloudPrivescFactKind is the shared kind the four capability adapters record.
const cloudPrivescFactKind = "cloud_capability"

// cloudPrivescFact is the union of the payload fields the capability fact
// families carry: AWS/GCP/Azure use service+action, Kubernetes uses verb+
// resource.
type cloudPrivescFact struct {
	Kind     string `json:"kind"`
	Service  string `json:"service"`
	Action   string `json:"action"`
	Verb     string `json:"verb"`
	Resource string `json:"resource"`
}

// cloudPrivescPriorState derives the per-provider identity-privilege tokens from
// the recorded cloud capability facts. It reads facts only; it resolves nothing
// and makes no request.
func cloudPrivescPriorState(facts []*db.Node, authorized bool, prior map[string]bool) {
	if !authorized || prior == nil {
		return
	}
	aws := map[string]bool{}
	gcp := map[string]bool{}
	azure := map[string]bool{}
	var k8s []cloudPrivescFact
	for _, n := range facts {
		if n == nil || len(n.Payload) == 0 {
			continue
		}
		var f cloudPrivescFact
		if json.Unmarshal(n.Payload, &f) != nil {
			continue
		}
		if strings.ToLower(strings.TrimSpace(f.Kind)) != cloudPrivescFactKind {
			continue
		}
		service := strings.ToLower(strings.TrimSpace(f.Service))
		action := strings.ToLower(strings.TrimSpace(f.Action))
		verb := strings.ToLower(strings.TrimSpace(f.Verb))
		resource := strings.ToLower(strings.TrimSpace(f.Resource))
		switch {
		case service == "" && action == "":
			if verb != "" {
				k8s = append(k8s, cloudPrivescFact{Verb: verb, Resource: resource})
			}
		case isAzureCapabilityService(service):
			azure[service+"/"+action] = true
		case strings.Contains(action, "."):
			// GCP splits service.action at the first dot, so every GCP action
			// still carries a dot while AWS actions never do.
			gcp[service+"/"+action] = true
		default:
			aws[service+"/"+action] = true
		}
	}
	awsPrivescPriorState(aws, prior)
	gcpPrivescPriorState(gcp, prior)
	azurePrivescPriorState(azure, prior)
	k8sPrivescPriorState(k8s, prior)
}

// isAzureCapabilityService recognizes ARM resource providers, Graph and the
// Entra identity facts. AWS and GCP service names never contain a dot.
func isAzureCapabilityService(service string) bool {
	if strings.Contains(service, ".") {
		return true
	}
	switch service {
	case "graph", "azure", "entra-id":
		return true
	}
	return false
}

func awsPrivescPriorState(perms map[string]bool, prior map[string]bool) {
	has := func(service, action string) bool { return perms[service+"/"+action] }
	if has("iam", "passrole") &&
		(has("ec2", "runinstances") || has("lambda", "createfunction") ||
			has("ecs", "runtask") || has("cloudformation", "createstack")) {
		prior[priorPrivescAWSPassRole] = true
	}
	if has("iam", "createpolicyversion") {
		prior[priorPrivescAWSPolicyVersion] = true
	}
	for _, action := range []string{
		"attachuserpolicy", "attachrolepolicy", "attachgrouppolicy",
		"putuserpolicy", "putrolepolicy", "putgrouppolicy",
	} {
		if has("iam", action) {
			prior[priorPrivescAWSAttachPolicy] = true
			break
		}
	}
	if has("iam", "createaccesskey") || has("iam", "createloginprofile") {
		prior[priorPrivescAWSCreateKey] = true
	}
	if has("sts", "assumerole") {
		prior[priorPrivescAWSAssumeRole] = true
	}
	if has("iam", "updateassumerolepolicy") {
		prior[priorPrivescAWSTrustBackdoor] = true
	}
}

func gcpPrivescPriorState(perms map[string]bool, prior map[string]bool) {
	list := func(actions ...string) bool {
		for _, action := range actions {
			if perms["iam/"+action] {
				return true
			}
		}
		return false
	}
	if list("serviceaccounts.getaccesstoken", "serviceaccounts.signjwt",
		"serviceaccounts.signblob", "serviceaccounts.generateaccesstoken") {
		prior[priorPrivescGCPTokenMint] = true
	}
	if list("serviceaccountkeys.create") {
		prior[priorPrivescGCPSAKey] = true
	}
	if list("serviceaccounts.setiampolicy") {
		prior[priorPrivescGCPWorkloadIdentity] = true
	}
}

func azurePrivescPriorState(perms map[string]bool, prior map[string]bool) {
	has := func(service, action string) bool { return perms[service+"/"+action] }
	contains := func(service, needle string) bool {
		for key := range perms {
			s, a, ok := strings.Cut(key, "/")
			if ok && s == service && strings.Contains(a, needle) {
				return true
			}
		}
		return false
	}
	writeRole := has("azure", "contributor") || has("azure", "owner") ||
		has("azure", "user access administrator")
	if contains("microsoft.keyvault", "secrets") ||
		(contains("microsoft.keyvault", "vaults") && writeRole) {
		prior[priorPrivescAzureKeyVault] = true
	}
	if has("microsoft.authorization", "roleassignments/write") ||
		has("microsoft.authorization", "elevateaccess") ||
		has("graph", "rolemanagement.readwrite.directory") {
		prior[priorPrivescAzureRoleAssignment] = true
	}
	if has("microsoft.directory", "applications/credentials/update") ||
		has("graph", "application.readwrite.all") ||
		has("graph", "directory.readwrite.all") ||
		has("graph", "application.readwrite.ownedby") {
		prior[priorPrivescAzureAppCredentials] = true
	}
}

func k8sPrivescPriorState(grants []cloudPrivescFact, prior map[string]bool) {
	for _, g := range grants {
		if k8sClusterAdminGrant(g.Verb, g.Resource) {
			prior[priorPrivescK8sClusterAdmin] = true
		}
		if k8sServiceAccountTokenGrant(g.Verb, g.Resource) {
			prior[priorPrivescK8sSAToken] = true
		}
		if k8sPodEscapeGrant(g.Verb, g.Resource) {
			prior[priorPrivescK8sPodEscape] = true
		}
	}
}

func k8sPrivescWrite(verb string) bool {
	switch verb {
	case "create", "update", "patch":
		return true
	}
	return false
}

func k8sClusterAdminGrant(verb, resource string) bool {
	switch verb {
	case "*", "escalate", "bind", "impersonate", "approve":
		return true
	}
	if !k8sPrivescWrite(verb) {
		return false
	}
	for _, prefix := range []string{"clusterrolebindings", "rolebindings", "clusterroles", "roles"} {
		if strings.HasPrefix(resource, prefix) {
			return true
		}
	}
	return false
}

func k8sServiceAccountTokenGrant(verb, resource string) bool {
	switch verb {
	case "get", "list":
		return strings.HasPrefix(resource, "secrets")
	case "create":
		return strings.HasPrefix(resource, "serviceaccounts/token")
	case "*":
		return strings.HasPrefix(resource, "secrets") ||
			strings.HasPrefix(resource, "serviceaccounts/token")
	}
	return false
}

func k8sPodEscapeGrant(verb, resource string) bool {
	if verb == "reported" {
		for _, marker := range []string{
			"privileged", "host mount", "hostpath", "host pid", "hostpid",
			"docker socket", "sys_admin", "sysadmin", "cap_sys_admin", "escape",
		} {
			if strings.Contains(resource, marker) {
				return true
			}
		}
		return false
	}
	if verb != "*" && !k8sPrivescWrite(verb) {
		return false
	}
	return resource == "pods" || strings.HasPrefix(resource, "pods/")
}
