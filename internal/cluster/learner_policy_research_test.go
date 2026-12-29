package cluster

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestLearnerPolicyPinnedAndNoBroadExemptions(t *testing.T) {
	for _, runtime := range []string{"1.35.10+k3s1", "1.36.6+k3s1"} {
		raw, e := learnerAdmission(runtime)
		if e != nil {
			t.Fatal(e)
		}
		var x struct {
			Plugins []struct {
				Name          string
				Configuration struct {
					Defaults   map[string]string
					Exemptions struct{ Usernames, RuntimeClasses, Namespaces []string }
				}
			}
		}
		if e = json.Unmarshal(raw, &x); e != nil {
			t.Fatal(e)
		}
		if len(x.Plugins) != 1 || x.Plugins[0].Name != "PodSecurity" {
			t.Fatal("wrong plugin")
		}
		c := x.Plugins[0].Configuration
		v, _ := learnerPolicyVersion(runtime)
		for _, m := range []string{"enforce", "warn", "audit"} {
			if c.Defaults[m] != "restricted" || c.Defaults[m+"-version"] != v {
				t.Fatal("wrong default")
			}
		}
		if len(c.Exemptions.Namespaces) != 1 || c.Exemptions.Namespaces[0] != "kube-system" || len(c.Exemptions.Usernames) != 0 || len(c.Exemptions.RuntimeClasses) != 0 {
			t.Fatal("broad exemption")
		}
	}
	if _, e := learnerAdmission("1.36.7+k3s1"); e == nil {
		t.Fatal("unknown runtime")
	}
}
func TestLearnerRBACNamespaceAndDeniedRules(t *testing.T) {
	raw, e := learnerBootstrap("1.35.10+k3s1")
	if e != nil {
		t.Fatal(e)
	}
	var x struct {
		Items []struct {
			Kind     string
			Metadata struct {
				Name, Namespace string
				Labels          map[string]string
			}
			Rules     []learnerRule
			RoleRef   map[string]string
			Subjects  []map[string]string
			Automount *bool `json:"automountServiceAccountToken"`
		}
	}
	if e = json.Unmarshal(raw, &x); e != nil {
		t.Fatal(e)
	}
	if len(x.Items) != 5 {
		t.Fatal("unexpected objects")
	}
	ns, def, sa, role, binding := x.Items[0], x.Items[1], x.Items[2], x.Items[3], x.Items[4]
	if ns.Kind != "Namespace" || ns.Metadata.Name != learnerNamespace || ns.Metadata.Labels["pod-security.kubernetes.io/enforce"] != "restricted" || ns.Metadata.Labels["pod-security.kubernetes.io/enforce-version"] != "v1.35" {
		t.Fatal("namespace policy mismatch")
	}
	for _, v := range x.Items[1:] {
		if v.Metadata.Namespace != learnerNamespace {
			t.Fatal("wrong namespace")
		}
	}
	if def.Metadata.Name != "default" || sa.Metadata.Name != learnerAccount || def.Automount == nil || *def.Automount || sa.Automount == nil || *sa.Automount {
		t.Fatal("default service account token policy")
	}
	if role.Kind != "Role" || binding.Kind != "RoleBinding" || binding.RoleRef["kind"] != "Role" || binding.RoleRef["name"] != learnerAccount || len(binding.Subjects) != 1 || binding.Subjects[0]["namespace"] != learnerNamespace || binding.Subjects[0]["name"] != learnerAccount || binding.Subjects[0]["kind"] != "ServiceAccount" {
		t.Fatal("scope mismatch")
	}
	for _, r := range role.Rules {
		for _, v := range r.Verbs {
			if v == "*" || v == "impersonate" || v == "escalate" || v == "bind" {
				t.Fatal("unsafe verb")
			}
		}
		for _, g := range r.APIGroups {
			if g != "apps" && g != "" {
				t.Fatal("unsafe API group")
			}
		}
		for _, resource := range r.Resources {
			switch resource {
			case "pods", "services", "configmaps", "pods/log", "events", "deployments", "replicasets", "deployments/scale":
			default:
				t.Fatal("unexpected resource")
			}
		}
	}
}
func TestLearnerKubeconfigNoAdminAndFailClosed(t *testing.T) {
	raw := fixture(t, 16443)
	now := time.Now()
	groups := []string{"system:serviceaccounts", "system:serviceaccounts:" + learnerNamespace, "system:authenticated"}
	b, e := learnerKubeconfig(raw, 16443, "fake.test.token", now, now.Add(15*time.Minute), learnerSubject, groups)
	if e != nil {
		t.Fatal(e)
	}
	for _, forbid := range []string{"client-key-data", "client-certificate-data", "exec", "auth-provider", "insecure-skip-tls-verify"} {
		if bytes.Contains(b, []byte(forbid)) {
			t.Fatal("admin or alternate auth retained")
		}
	}
	if !bytes.Contains(b, []byte("https://127.0.0.1:16443")) || !bytes.Contains(b, []byte(learnerNamespace)) {
		t.Fatal("wrong config")
	}
	for _, tc := range []struct {
		token, user string
		groups      []string
		expiry      time.Time
	}{
		{"bad token", learnerSubject, groups, now.Add(time.Minute)},
		{"fake.test.token", "system:admin", groups, now.Add(time.Minute)},
		{"fake.test.token", learnerSubject, append(append([]string{}, groups...), "system:masters"), now.Add(time.Minute)},
		{"fake.test.token", learnerSubject, groups, now},
		{"fake.test.token", learnerSubject, groups, now.Add(time.Hour)},
	} {
		if _, e = learnerKubeconfig(raw, 16443, tc.token, now, tc.expiry, tc.user, tc.groups); e == nil {
			t.Fatal("invalid input accepted")
		}
	}
	if _, e = learnerKubeconfig([]byte(strings.Replace(string(raw), "127.0.0.1", "evil.invalid", 1)), 16443, "fake.test.token", now, now.Add(time.Minute), learnerSubject, groups); e == nil {
		t.Fatal("untrusted endpoint accepted")
	}
}
