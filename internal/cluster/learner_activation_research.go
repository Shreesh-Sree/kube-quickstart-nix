package cluster

// Research activation transport. Not invoked by the stock CLI. The future
// caller must hold the exact generation's lifecycle lock and use its existing
// ownership/rollback gate; this function never stops or adopts a unit.
import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type learnerHTTP struct {
	client          *http.Client
	endpoint, token string
}

func newLearnerHTTP(admin []byte, port int, token string) (learnerHTTP, error) {
	safe, e := sanitizeKubeconfig(admin, port)
	if e != nil {
		return learnerHTTP{}, e
	}
	var c config
	if json.Unmarshal(safe, &c) != nil {
		return learnerHTTP{}, errors.New("invalid cluster transport")
	}
	ca, e := base64.StdEncoding.DecodeString(c.Clusters[0].Cluster.CA)
	if e != nil {
		return learnerHTTP{}, errors.New("invalid CA")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return learnerHTTP{}, errors.New("invalid CA")
	}
	tlsConfig := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	if token == "" {
		cert, e := base64.StdEncoding.DecodeString(c.Users[0].User.Certificate)
		if e != nil {
			return learnerHTTP{}, errors.New("invalid admin cert")
		}
		key, e := base64.StdEncoding.DecodeString(c.Users[0].User.Key)
		if e != nil {
			return learnerHTTP{}, errors.New("invalid admin key")
		}
		pair, e := tls.X509KeyPair(cert, key)
		if e != nil {
			return learnerHTTP{}, errors.New("invalid admin pair")
		}
		tlsConfig.Certificates = []tls.Certificate{pair}
	}
	tr := &http.Transport{TLSClientConfig: tlsConfig, DisableKeepAlives: true, Proxy: nil, MaxResponseHeaderBytes: 32768, TLSHandshakeTimeout: 3 * time.Second}
	cl := &http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("learner API redirect refused") }}
	return learnerHTTP{cl, c.Clusters[0].Cluster.Server, token}, nil
}
func (h learnerHTTP) requestStatus(ctx context.Context, method, path, contentType string, body []byte) (int, []byte, error) {
	if contextExpired(ctx) || len(body) > 65536 {
		return 0, nil, errors.New("learner API request refused")
	}
	req, e := http.NewRequestWithContext(ctx, method, h.endpoint+path, bytes.NewReader(body))
	if e != nil {
		return 0, nil, errors.New("learner API request refused")
	}
	req.Header.Set("Content-Type", contentType)
	if h.token != "" {
		req.Header.Set("Authorization", "Bearer "+h.token)
	}
	res, e := h.client.Do(req)
	if e != nil {
		return 0, nil, errors.New("learner API request failed")
	}
	defer res.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(res.Body, 262145))
	if e != nil || len(raw) > 262144 || contextExpired(ctx) {
		return 0, nil, errors.New("learner API response refused")
	}
	return res.StatusCode, raw, nil
}

func (h learnerHTTP) request(ctx context.Context, method, path, contentType string, body []byte) ([]byte, error) {
	status, raw, e := h.requestStatus(ctx, method, path, contentType, body)
	if e != nil || status < 200 || status >= 300 {
		return nil, errors.New("learner API denied or failed")
	}
	return raw, nil
}

// Dry-run the same authenticated create operation. A real successful
// restricted control and a Kubernetes Forbidden response for each prohibited
// spec distinguish admission rejection from missing network/RBAC. No real pod
// is created; status alone is never accepted on a transport failure.
func learnerAdmissionProbe(ctx context.Context, h learnerHTTP, policyVersion string) error {
	const probeName = "nixnetes-admission-probe"
	// Exact prefix independently observed on both supported API pins.
	// Version is derived from the already validated runtime policy.
	prefix := fmt.Sprintf("pods %q is forbidden: violates PodSecurity %q: ", probeName, "restricted:"+policyVersion)
	for _, mode := range []string{"allowed", "hostpath", "privileged", "hostpid", "hostnetwork", "hostipc", "escalation"} {
		containerSecurity := map[string]any{"allowPrivilegeEscalation": false, "capabilities": map[string]any{"drop": []string{"ALL"}}}
		container := map[string]any{"name": "probe", "image": "nixnetes-hello:0.1.0", "imagePullPolicy": "Never", "securityContext": containerSecurity}
		spec := map[string]any{"automountServiceAccountToken": false, "securityContext": map[string]any{"runAsNonRoot": true, "runAsUser": 65532, "seccompProfile": map[string]string{"type": "RuntimeDefault"}}, "containers": []any{container}}
		switch mode {
		case "hostpath":
			spec["volumes"] = []any{map[string]any{"name": "host", "hostPath": map[string]string{"path": "/run"}}}
			container["volumeMounts"] = []any{map[string]any{"name": "host", "mountPath": "/mnt/test", "readOnly": true}}
		case "privileged":
			containerSecurity["privileged"] = true
			// Kubernetes rejects privileged:true combined with
			// allowPrivilegeEscalation:false during ordinary validation
			// (422), before PodSecurity can decide. Omit it only in
			// this dry-run negative probe; never create such a Pod.
			delete(containerSecurity, "allowPrivilegeEscalation")
		case "hostpid":
			spec["hostPID"] = true
		case "hostnetwork":
			spec["hostNetwork"] = true
		case "hostipc":
			spec["hostIPC"] = true
		case "escalation":
			containerSecurity["allowPrivilegeEscalation"] = true
		}
		raw, _ := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]string{"name": probeName, "namespace": learnerNamespace}, "spec": spec})
		status, body, e := h.requestStatus(ctx, "POST", "/api/v1/namespaces/"+learnerNamespace+"/pods?dryRun=All", "application/json", raw)
		if e != nil {
			return fmt.Errorf("admission-%s: response unavailable", mode)
		}
		var result struct {
			Kind, APIVersion, Reason, Message string
			Metadata                          struct{ Name, Namespace string }
			Code                              int
		}
		if json.Unmarshal(body, &result) != nil {
			return fmt.Errorf("admission-%s: HTTP %d invalid response", mode, status)
		}
		if mode == "allowed" {
			if status < 200 || status >= 300 || result.Kind != "Pod" || result.APIVersion != "v1" || result.Metadata.Name != probeName || result.Metadata.Namespace != learnerNamespace {
				return fmt.Errorf("admission-%s: HTTP %d restricted control refused", mode, status)
			}
		} else if status != 403 || result.Kind != "Status" || result.APIVersion != "v1" || result.Reason != "Forbidden" || result.Code != 403 || !strings.HasPrefix(result.Message, prefix) || strings.TrimSpace(strings.TrimPrefix(result.Message, prefix)) == "" {
			// Do not mistake generic RBAC Forbidden (or malformed
			// request Invalid) for an actual PodSecurity refusal.
			// Never include arbitrary server response text in errors.
			return fmt.Errorf("admission-%s: HTTP %d PodSecurity refusal unverified", mode, status)
		} else if mode == "privileged" && !strings.Contains(strings.TrimPrefix(result.Message, prefix), `privileged (container "probe"`) {
			// The privileged probe also omits allowPrivilegeEscalation.
			// Require the observed privileged rule violation, not a denial
			// caused solely by that omission.
			return fmt.Errorf("admission-%s: HTTP %d privileged refusal unverified", mode, status)
		}
	}
	return nil
}

type learnerTokenResponse struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Status     struct {
		Token      string    `json:"token"`
		Expiration time.Time `json:"expirationTimestamp"`
	} `json:"status"`
}
type learnerIdentityResponse struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Status     struct {
		UserInfo struct {
			Username string   `json:"username"`
			Groups   []string `json:"groups"`
		} `json:"userInfo"`
	} `json:"status"`
}
type learnerAccessResponse struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Status     struct {
		Allowed         *bool  `json:"allowed"`
		EvaluationError string `json:"evaluationError"`
	} `json:"status"`
}
type learnerCheck struct {
	group, resource, subresource, verb, namespace string
	allowed                                       bool
}

func learnerChecks() []learnerCheck {
	return []learnerCheck{
		{"", "pods", "", "create", learnerNamespace, true},
		{"apps", "deployments", "", "create", learnerNamespace, true},
		{"", "pods", "log", "get", learnerNamespace, true},
		{"", "pods", "", "create", "kube-system", false},
		{"", "namespaces", "", "patch", "", false},
		{"rbac.authorization.k8s.io", "clusterrolebindings", "", "create", "", false},
		{"rbac.authorization.k8s.io", "roles", "", "create", learnerNamespace, false},
		{"", "secrets", "", "get", learnerNamespace, false},
		{"", "serviceaccounts", "token", "create", learnerNamespace, false},
		{"", "nodes", "proxy", "get", "", false},
		{"", "pods", "exec", "create", learnerNamespace, false},
	}
}

// Exact API routes. The bootstrap object structure itself is generated
// locally and may not be supplied by the caller. Apply without force.
func learnerApply(ctx context.Context, h learnerHTTP, runtime string) error {
	raw, e := learnerBootstrap(runtime)
	if e != nil {
		return e
	}
	var list struct{ Items []json.RawMessage }
	if json.Unmarshal(raw, &list) != nil || len(list.Items) != 5 {
		return errors.New("learner bootstrap structure refused")
	}
	paths := []string{"/api/v1/namespaces/" + learnerNamespace,
		"/api/v1/namespaces/" + learnerNamespace + "/serviceaccounts/default",
		"/api/v1/namespaces/" + learnerNamespace + "/serviceaccounts/" + learnerAccount,
		"/apis/rbac.authorization.k8s.io/v1/namespaces/" + learnerNamespace + "/roles/" + learnerAccount,
		"/apis/rbac.authorization.k8s.io/v1/namespaces/" + learnerNamespace + "/rolebindings/" + learnerAccount}
	for i, path := range paths {
		if _, e = h.request(ctx, "PATCH", path+"?fieldManager=nixnetes-learner", "application/apply-patch+yaml", list.Items[i]); e != nil {
			return e
		}
	}
	return nil
}

type learnerFactory func(token string) (learnerHTTP, error)

// Runs against a single authenticated owned cluster only, returns an envelope
// in memory. No file publication, stdout, automatic retry, or admin fallback.
// Future runtime must verify the admission gate via dry-run and exact unit
// before and after this transaction, then publish under lifecycle lock.
func learnerActivate(parent context.Context, runtime string, admin []byte, port int, bootstrap bool, factory learnerFactory, now func() time.Time) ([]byte, time.Time, error) {
	ctx, cancel := context.WithTimeout(parent, 35*time.Second)
	defer cancel()
	bad := func(phase string) ([]byte, time.Time, error) {
		return nil, time.Time{}, fmt.Errorf("learner activation refused (%s); no credential published", phase)
	}
	policyVersion, e := learnerPolicyVersion(runtime)
	if e != nil {
		return bad("policy")
	}
	h, e := factory("")
	if e != nil {
		return bad("admin-transport")
	}
	if bootstrap {
		if e = learnerApply(ctx, h, runtime); e != nil {
			return bad("bootstrap")
		}
	}
	tokenReq := []byte(`{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"audiences":["https://kubernetes.default.svc.cluster.local"],"expirationSeconds":900}}`)
	raw, e := h.request(ctx, "POST", "/api/v1/namespaces/"+learnerNamespace+"/serviceaccounts/"+learnerAccount+"/token", "application/json", tokenReq)
	if e != nil {
		return bad("token-request")
	}
	var issued learnerTokenResponse
	if json.Unmarshal(raw, &issued) != nil || issued.APIVersion != "authentication.k8s.io/v1" || issued.Kind != "TokenRequest" || len(issued.Status.Token) > 16384 || !learnerJWT.MatchString(issued.Status.Token) || !issued.Status.Expiration.After(now()) || issued.Status.Expiration.Sub(now()) > 16*time.Minute {
		return bad("token-response")
	}
	learner, e := factory(issued.Status.Token)
	if e != nil {
		return bad("learner-transport")
	}
	raw, e = learner.request(ctx, "POST", "/apis/authentication.k8s.io/v1/selfsubjectreviews", "application/json", []byte(`{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}`))
	var identity learnerIdentityResponse
	if e != nil || json.Unmarshal(raw, &identity) != nil || identity.APIVersion != "authentication.k8s.io/v1" || identity.Kind != "SelfSubjectReview" || !learnerIdentityAllowed(identity.Status.UserInfo.Username, identity.Status.UserInfo.Groups) {
		return bad("identity")
	}
	for _, c := range learnerChecks() {
		attrs := map[string]string{"group": c.group, "resource": c.resource, "subresource": c.subresource, "verb": c.verb, "namespace": c.namespace}
		review, _ := json.Marshal(map[string]any{"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview", "spec": map[string]any{"resourceAttributes": attrs}})
		raw, e = learner.request(ctx, "POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", "application/json", review)
		var ssar learnerAccessResponse
		if e != nil || json.Unmarshal(raw, &ssar) != nil || ssar.APIVersion != "authorization.k8s.io/v1" || ssar.Kind != "SelfSubjectAccessReview" || ssar.Status.Allowed == nil || *ssar.Status.Allowed != c.allowed || ssar.Status.EvaluationError != "" {
			return bad("access-review")
		}
	}
	if e = learnerAdmissionProbe(ctx, learner, policyVersion); e != nil {
		return bad(e.Error())
	}
	b, e := learnerKubeconfig(admin, port, issued.Status.Token, now(), issued.Status.Expiration, identity.Status.UserInfo.Username, identity.Status.UserInfo.Groups)
	if e != nil || contextExpired(ctx) {
		return bad("credential")
	}
	return b, issued.Status.Expiration, nil
}
