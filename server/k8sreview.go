package server

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Kubernetes capability review: kube-hunter (passive remote scan, JSON report)
// and `kubectl auth can-i --list` (effective RBAC for the current identity or a
// declared subject) are wrapped as one worker-bound host tool. Both run as
// separate processes with argv-only invocation, a timeout, bounded output and a
// strict env whitelist. The adapter records the resulting permission/finding
// map as exploration facts and never returns, logs or prints a token.
const (
	settingKubeHunterPath = "kube_hunter_path"
	settingKubectlPath    = "kubectl_path"

	k8sReviewDefaultEngine = "both"
	k8sReviewMaxFacts      = 200
	k8sReviewTimeout       = 3 * time.Minute
	k8sReviewFactKind      = "cloud_capability"
	k8sReviewMaxCredFacts  = 16
)

var (
	k8sTargetPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:\[\]-]{0,252}$`)
	k8sNamespacePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	k8sSubjectPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._:/+-]{0,252}$`)
)

// k8sReviewConfig is one bounded review run.
type k8sReviewConfig struct {
	Target         string
	Namespace      string
	Subject        string
	Engine         string
	Kubeconfig     string
	OriginTarget   string
	KubeHunterPath string
	KubectlPath    string
	Timeout        time.Duration
}

// k8sReviewResult carries parsed facts; rawOutput stays unexported for
// credential scanning and is never serialised.
type k8sReviewResult struct {
	Engine    string
	Target    string
	Namespace string
	Subject   string
	Facts     []k8sCapabilityFact
	CredFacts []CredFact
	Notes     []string
	rawOutput string
}

// k8sReviewRunner is the process seam. Nil means the production runner.
type k8sReviewRunner func(ctx context.Context, label, exe string, argv, env []string, timeout time.Duration) (string, error)

func normalizeK8sReviewEngine(engine string) (string, error) {
	engine = strings.ToLower(strings.TrimSpace(engine))
	if engine == "" {
		return k8sReviewDefaultEngine, nil
	}
	switch engine {
	case "kube-hunter", "can-i", "both":
		return engine, nil
	}
	return "", fmt.Errorf("engine must be kube-hunter, can-i, or both")
}

// normalizeK8sTarget strips a scheme and rejects flag-like or shell-bearing
// values before the target reaches argv.
func normalizeK8sTarget(target string) (string, error) {
	target = strings.TrimSpace(target)
	target = strings.TrimPrefix(target, "https://")
	target = strings.TrimPrefix(target, "http://")
	target = strings.TrimSuffix(target, "/")
	if target == "" {
		return "", nil
	}
	if !k8sTargetPattern.MatchString(target) {
		return "", fmt.Errorf("invalid Kubernetes target %q", target)
	}
	return target, nil
}

func normalizeK8sNamespace(namespace string) (string, error) {
	namespace = strings.TrimSpace(namespace)
	if namespace == "" {
		return "default", nil
	}
	if !k8sNamespacePattern.MatchString(namespace) {
		return "", fmt.Errorf("invalid namespace %q", namespace)
	}
	return namespace, nil
}

func normalizeK8sSubject(subject string) (string, error) {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return "", nil
	}
	if !k8sSubjectPattern.MatchString(subject) {
		return "", fmt.Errorf("invalid subject %q", subject)
	}
	return subject, nil
}

// runK8sReview runs the selected engines and parses their output. A missing
// binary degrades to a note; malformed output degrades to no facts.
func runK8sReview(ctx context.Context, cfg k8sReviewConfig, run k8sReviewRunner) (k8sReviewResult, error) {
	engine, err := normalizeK8sReviewEngine(cfg.Engine)
	if err != nil {
		return k8sReviewResult{}, err
	}
	namespace, err := normalizeK8sNamespace(cfg.Namespace)
	if err != nil {
		return k8sReviewResult{}, err
	}
	subject, err := normalizeK8sSubject(cfg.Subject)
	if err != nil {
		return k8sReviewResult{}, err
	}
	target, err := normalizeK8sTarget(cfg.Target)
	if err != nil {
		return k8sReviewResult{}, err
	}
	if run == nil {
		run = runEnumBinary
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = k8sReviewTimeout
	}
	res := k8sReviewResult{Engine: engine, Target: target, Namespace: namespace, Subject: subject}
	var raw strings.Builder

	if engine == "kube-hunter" || engine == "both" {
		facts, out, notes := runKubeHunter(ctx, cfg, target, timeout, run)
		res.Facts = append(res.Facts, facts...)
		res.Notes = append(res.Notes, notes...)
		raw.WriteString(out)
	}
	if engine == "can-i" || engine == "both" {
		facts, out, notes := runKubectlCanI(ctx, cfg, target, namespace, subject, timeout, run)
		res.Facts = append(res.Facts, facts...)
		res.Notes = append(res.Notes, notes...)
		raw.WriteString(out)
	}
	res.rawOutput = raw.String()
	res.Facts = dedupeK8sCapabilityFacts(res.Facts)
	if len(res.Facts) > k8sReviewMaxFacts {
		res.Facts = res.Facts[:k8sReviewMaxFacts]
	}
	if strings.TrimSpace(cfg.OriginTarget) != "" {
		res.CredFacts = k8sCredentialFacts(res.rawOutput, cfg.OriginTarget, subject)
		if len(res.CredFacts) > k8sReviewMaxCredFacts {
			res.CredFacts = res.CredFacts[:k8sReviewMaxCredFacts]
		}
	}
	return res, nil
}

// runKubeHunter runs a passive remote scan: no --active, no exploit modules.
func runKubeHunter(ctx context.Context, cfg k8sReviewConfig, target string, timeout time.Duration, run k8sReviewRunner) ([]k8sCapabilityFact, string, []string) {
	if target == "" {
		return nil, "", []string{"kube-hunter skipped: target is required for a remote scan"}
	}
	exe := strings.TrimSpace(cfg.KubeHunterPath)
	if exe == "" {
		found, err := exec.LookPath("kube-hunter")
		if err != nil {
			return nil, "", []string{"kube-hunter not found in PATH; set " + settingKubeHunterPath + " to enable it"}
		}
		exe = found
	}
	out, err := run(ctx, "kube-hunter", exe, []string{"--remote", target, "--report", "json"}, enumBaseEnv(), timeout)
	if err != nil {
		return nil, out, []string{"kube-hunter: " + err.Error()}
	}
	return parseKubeHunterFacts(out, target), out, nil
}

// runKubectlCanI runs the read-only RBAC review. With a target it points
// kubectl at that API server; otherwise the current kubeconfig context is used.
func runKubectlCanI(ctx context.Context, cfg k8sReviewConfig, target, namespace, subject string, timeout time.Duration, run k8sReviewRunner) ([]k8sCapabilityFact, string, []string) {
	exe := strings.TrimSpace(cfg.KubectlPath)
	if exe == "" {
		found, err := exec.LookPath("kubectl")
		if err != nil {
			return nil, "", []string{"kubectl not found in PATH; set " + settingKubectlPath + " to enable it"}
		}
		exe = found
	}
	argv := []string{"auth", "can-i", "--list", "--namespace", namespace}
	if subject != "" {
		argv = append(argv, "--as", subject)
	}
	if target != "" {
		argv = append(argv, "--server=https://"+target, "--insecure-skip-tls-verify")
	}
	env := enumBaseEnv()
	if kubeconfig := strings.TrimSpace(cfg.Kubeconfig); kubeconfig != "" {
		env = append(env, "KUBECONFIG="+kubeconfig)
	}
	out, err := run(ctx, "kubectl", exe, argv, env, timeout)
	if err != nil {
		return parseKubectlCanIFacts(out, subject, namespace), out, []string{"kubectl auth can-i: " + err.Error()}
	}
	return parseKubectlCanIFacts(out, subject, namespace), out, nil
}

// k8sReviewKubeconfig validates an operator-supplied kubeconfig path without
// reading it.
func k8sReviewKubeconfig(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", nil
	}
	if strings.ContainsAny(path, "\r\n") {
		return "", fmt.Errorf("invalid kubeconfig path")
	}
	st, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("kubeconfig %q: %w", path, err)
	}
	if st.IsDir() {
		return "", fmt.Errorf("kubeconfig %q is a directory", path)
	}
	return path, nil
}
