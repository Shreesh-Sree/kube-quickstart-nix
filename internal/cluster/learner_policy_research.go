package cluster

// Research-only pure policy and credential-envelope construction. No caller in
// the runtime: never start a partly restricted cluster or publish admin creds
// under a learner label. Integration must pass the separate acceptance gate.
import (
	"encoding/json"
	"errors"
	"regexp"
	"time"
)

const learnerNamespace = "nixnetes-learner"
const learnerAccount = "learner"
const learnerSubject = "system:serviceaccount:nixnetes-learner:learner"

type learnerRule struct {
	APIGroups []string `json:"apiGroups"`
	Resources []string `json:"resources"`
	Verbs     []string `json:"verbs"`
}

func learnerPolicyVersion(runtime string) (string, error) {
	switch runtime {
	case "1.35.10+k3s1":
		return "v1.35", nil
	case "1.36.6+k3s1":
		return "v1.36", nil
	default:
		return "", errors.New("learner policy requires exact reviewed Kubernetes pin")
	}
}

// Initial apiserver admission configuration, not a late namespace label.
// Only the stock trusted kube-system bootstrap is exempt. Never grant
// learners access to that namespace or changes to admission/namespace labels.
func learnerAdmission(runtime string) ([]byte, error) {
	v, e := learnerPolicyVersion(runtime)
	if e != nil {
		return nil, e
	}
	cfg := map[string]any{"apiVersion": "apiserver.config.k8s.io/v1", "kind": "AdmissionConfiguration",
		"plugins": []any{map[string]any{"name": "PodSecurity", "configuration": map[string]any{
			"apiVersion": "pod-security.admission.config.k8s.io/v1", "kind": "PodSecurityConfiguration",
			"defaults":   map[string]string{"enforce": "restricted", "enforce-version": v, "audit": "restricted", "audit-version": v, "warn": "restricted", "warn-version": v},
			"exemptions": map[string]any{"usernames": []string{}, "runtimeClasses": []string{}, "namespaces": []string{"kube-system"}},
		}}}}
	return json.MarshalIndent(cfg, "", "  ")
}

func learnerRules() []learnerRule {
	read := []string{"get", "list", "watch"}
	edit := []string{"get", "list", "watch", "create", "update", "patch", "delete"}
	return []learnerRule{
		{[]string{""}, []string{"pods", "services", "configmaps"}, edit},
		{[]string{""}, []string{"pods/log", "events"}, read},
		{[]string{"apps"}, []string{"deployments", "replicasets"}, edit},
		{[]string{"apps"}, []string{"deployments/scale"}, []string{"get", "update", "patch"}},
	}
}

// Namespaced role only. No wildcards, secrets, serviceaccounts/token, nodes,
// namespace changes, exec/attach, RBAC, admission or impersonation.
func learnerBootstrap(runtime string) ([]byte, error) {
	v, e := learnerPolicyVersion(runtime)
	if e != nil {
		return nil, e
	}
	ns := map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": learnerNamespace, "labels": map[string]string{"pod-security.kubernetes.io/enforce": "restricted", "pod-security.kubernetes.io/enforce-version": v, "pod-security.kubernetes.io/warn": "restricted", "pod-security.kubernetes.io/warn-version": v, "pod-security.kubernetes.io/audit": "restricted", "pod-security.kubernetes.io/audit-version": v}}}
	meta := func(name string) map[string]string {
		return map[string]string{"name": name, "namespace": learnerNamespace}
	}
	sa := func(name string) map[string]any {
		return map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": meta(name), "automountServiceAccountToken": false}
	}
	role := map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": meta(learnerAccount), "rules": learnerRules()}
	binding := map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": meta(learnerAccount), "roleRef": map[string]string{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": learnerAccount}, "subjects": []any{map[string]string{"kind": "ServiceAccount", "name": learnerAccount, "namespace": learnerNamespace}}}
	return json.MarshalIndent(map[string]any{"apiVersion": "v1", "kind": "List", "items": []any{ns, sa("default"), sa(learnerAccount), role, binding}}, "", "  ")
}

var learnerJWT = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

// These are expected values from a real authenticated SelfSubjectReview using
// the new credential, not claims extracted from an unverified JWT. The actual
// network call and token issuance are deliberately not implemented here.
func learnerIdentityAllowed(username string, groups []string) bool {
	if username != learnerSubject || len(groups) != 3 {
		return false
	}
	expected := map[string]bool{"system:serviceaccounts": true, "system:serviceaccounts:" + learnerNamespace: true, "system:authenticated": true}
	for _, g := range groups {
		if !expected[g] {
			return false
		}
		delete(expected, g)
	}
	return len(expected) == 0
}

// Inputs MUST come from exact owned cluster token issuance (private admin
// transport) and independent token-authenticated identity review. This pure
// function cannot substantiate that origin, so no runtime caller is allowed.
// Unlike admin export it retains only validated loopback CA/endpoint and
// short-lived learner token, never any admin certificate/key.
func learnerKubeconfig(admin []byte, port int, token string, now, expiry time.Time, username string, groups []string) ([]byte, error) {
	if !learnerIdentityAllowed(username, groups) || len(token) > 16384 || !learnerJWT.MatchString(token) || !expiry.After(now) || expiry.Sub(now) > 16*time.Minute {
		return nil, errors.New("learner credential identity or expiry refused")
	}
	safe, e := sanitizeKubeconfig(admin, port)
	if e != nil {
		return nil, e
	}
	var c config
	if e = json.Unmarshal(safe, &c); e != nil {
		return nil, errors.New("invalid validated cluster config")
	}
	return json.MarshalIndent(map[string]any{
		"apiVersion": "v1", "kind": "Config", "current-context": "learner",
		"clusters": []any{map[string]any{"name": "cluster", "cluster": c.Clusters[0].Cluster}},
		"users":    []any{map[string]any{"name": "learner", "user": map[string]string{"token": token}}},
		"contexts": []any{map[string]any{"name": "learner", "context": map[string]string{"cluster": "cluster", "user": "learner", "namespace": learnerNamespace}}},
	}, "", "  ")
}
