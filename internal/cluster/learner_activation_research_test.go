package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type learnerRoundTrip func(*http.Request) (*http.Response, error)

func (f learnerRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestLearnerActivationTransaction(t *testing.T) {
	for _, mode := range []string{"valid", "valid-v136", "bootstrap-fail", "token-fail", "expired", "admin-identity", "unsafe-access", "missing-allowed", "evaluation-error", "renew", "cancel", "oversize", "admission-open", "admission-unavailable", "admission-invalid", "admission-rbac", "admission-warning", "admission-wrong-name", "admission-wrong-version", "admission-embedded-marker", "admission-empty-violation", "admission-escalation-only"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now().UTC()
			runtime, policyVersion := "1.35.10+k3s1", "v1.35"
			if mode == "valid-v136" {
				runtime, policyVersion = "1.36.6+k3s1", "v1.36"
			}
			admin := fixture(t, 16443)
			patch, review, admission := 0, 0, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "cancel" {
				cancel()
			}
			factory := func(token string) (learnerHTTP, error) {
				tr := learnerRoundTrip(func(r *http.Request) (*http.Response, error) {
					body, _ := io.ReadAll(r.Body)
					status := 200
					out := "{}"
					if token == "" && r.Header.Get("Authorization") != "" {
						t.Fatal("admin unexpectedly bearer")
					}
					if token != "" && r.Header.Get("Authorization") != "Bearer fake.test.token" {
						t.Fatal("wrong learner auth")
					}
					switch {
					case r.Method == "PATCH":
						if token != "" || r.URL.Query().Get("fieldManager") != "nixnetes-learner" || r.URL.Query().Has("force") {
							t.Fatal("wrong apply")
						}
						patch++
						if mode == "bootstrap-fail" && patch == 2 {
							status = 409
						}
					case strings.HasSuffix(r.URL.Path, "/serviceaccounts/learner/token"):
						if token != "" || r.Method != "POST" || !strings.Contains(string(body), "\"expirationSeconds\":900") {
							t.Fatal("wrong token request")
						}
						expiry := now.Add(15 * time.Minute)
						if mode == "expired" {
							expiry = now.Add(-time.Minute)
						}
						out = fmt.Sprintf(`{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","status":{"token":"fake.test.token","expirationTimestamp":%q}}`, expiry.Format(time.RFC3339Nano))
						if mode == "token-fail" {
							status = 403
						}
						if mode == "oversize" {
							out = strings.Repeat("x", 262145)
						}
					case strings.HasSuffix(r.URL.Path, "/selfsubjectreviews"):
						if token == "" {
							t.Fatal("identity used admin")
						}
						user := learnerSubject
						if mode == "admin-identity" {
							user = "system:admin"
						}
						out = fmt.Sprintf(`{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview","status":{"userInfo":{"username":%q,"groups":["system:serviceaccounts","system:serviceaccounts:nixnetes-learner","system:authenticated"]}}}`, user)
					case strings.HasSuffix(r.URL.Path, "/selfsubjectaccessreviews"):
						if token == "" {
							t.Fatal("authorization used admin")
						}
						rules := learnerChecks()
						if review >= len(rules) {
							t.Fatal("too many reviews")
						}
						c := rules[review]
						allowed := c.allowed
						var req struct {
							Spec struct{ ResourceAttributes map[string]string }
						}
						if json.Unmarshal(body, &req) != nil || req.Spec.ResourceAttributes["resource"] != c.resource || req.Spec.ResourceAttributes["namespace"] != c.namespace || req.Spec.ResourceAttributes["verb"] != c.verb {
							t.Fatal("access review mismatch")
						}
						review++
						if mode == "unsafe-access" && !c.allowed {
							allowed = true
						}
						if mode == "missing-allowed" {
							out = `{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectAccessReview","status":{}}`
						} else {
							eval := ""
							if mode == "evaluation-error" {
								eval = "error"
							}
							out = fmt.Sprintf(`{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectAccessReview","status":{"allowed":%t,"evaluationError":%q}}`, allowed, eval)
						}
					case strings.HasSuffix(r.URL.Path, "/pods"):
						if token == "" || r.URL.Query().Get("dryRun") != "All" {
							t.Fatal("unsafe admission probe")
						}
						admission++
						// Validate every negative/control body rather than
						// manufacturing a generic denial for invalid input.
						var pod struct {
							Spec struct {
								Containers []struct {
									SecurityContext map[string]any
								}
							}
						}
						if json.Unmarshal(body, &pod) != nil || len(pod.Spec.Containers) != 1 {
							t.Fatal("invalid dry-run pod body")
						}
						sc := pod.Spec.Containers[0].SecurityContext
						if admission == 3 {
							if sc["privileged"] != true {
								t.Fatal("privileged probe lost its negative condition")
							}
							if _, present := sc["allowPrivilegeEscalation"]; present {
								t.Fatal("privileged probe must omit conflicting escalation field")
							}
						} else {
							want := admission == 7
							if sc["allowPrivilegeEscalation"] != want || sc["privileged"] == true {
								t.Fatal("control or other negative probe changed")
							}
						}
						if admission == 1 || mode == "admission-open" {
							status = 201
							out = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"nixnetes-admission-probe","namespace":"nixnetes-learner"}}`
						} else {
							status = 403
							message := fmt.Sprintf("pods %q is forbidden: violates PodSecurity %q: synthetic policy violation", "nixnetes-admission-probe", "restricted:"+policyVersion)
							if admission == 3 {
								message = strings.Replace(message, "synthetic policy violation", `privileged (container "probe" must not set securityContext.privileged=true), allowPrivilegeEscalation != false (container "probe" must set securityContext.allowPrivilegeEscalation=false)`, 1)
								switch mode {
								case "admission-wrong-name":
									message = strings.Replace(message, "nixnetes-admission-probe", "unrelated-probe", 1)
								case "admission-wrong-version":
									message = strings.Replace(message, policyVersion, "v1.34", 1)
								case "admission-embedded-marker":
									message = "unrelated refusal; " + message
								case "admission-empty-violation":
									message = message[:strings.Index(message, ": privileged")+2]
								case "admission-escalation-only":
									message = strings.Replace(message, `privileged (container "probe" must not set securityContext.privileged=true), `, "", 1)
								}
							}
							out = fmt.Sprintf(`{"apiVersion":"v1","kind":"Status","reason":"Forbidden","code":403,"message":%q}`, message)
							if mode == "admission-invalid" && admission == 3 {
								status = 422
								out = `{"apiVersion":"v1","kind":"Status","reason":"Invalid","code":422,"message":"sensitive-fixture-text"}`
							}
							if mode == "admission-rbac" && admission == 3 {
								out = `{"apiVersion":"v1","kind":"Status","reason":"Forbidden","code":403,"message":"pods is forbidden: User cannot create resource pods; sensitive-fixture-text"}`
							}
							if mode == "admission-warning" && admission == 3 {
								out = `{"apiVersion":"v1","kind":"Status","reason":"Forbidden","code":403,"message":"pods is forbidden: would violate PodSecurity \"restricted:v1.35\": sensitive-fixture-text"}`
							}
							if mode == "admission-unavailable" {
								status = 503
							}
						}
					default:
						t.Fatalf("unexpected API route %s", r.URL.Path)
					}
					return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(out)), Header: make(http.Header)}, nil
				})
				return learnerHTTP{&http.Client{Transport: tr, Timeout: time.Second}, "https://127.0.0.1:16443", token}, nil
			}
			b, expiry, e := learnerActivate(ctx, runtime, admin, 16443, mode != "renew", factory, func() time.Time { return now })
			if mode == "valid" || mode == "valid-v136" || mode == "renew" {
				if e != nil || len(b) == 0 || expiry.IsZero() || review != len(learnerChecks()) || admission != 7 {
					t.Fatal("valid transaction refused", e)
				}
				if mode == "renew" && patch != 0 || (mode == "valid" || mode == "valid-v136") && patch != 5 {
					t.Fatal("wrong bootstrap count")
				}
				if strings.Contains(string(b), "client-key-data") || !strings.Contains(string(b), "fake.test.token") {
					t.Fatal("incorrect credential separation")
				}
			} else if e == nil || len(b) != 0 || !expiry.IsZero() {
				t.Fatal("failed transaction exposes credential")
			} else {
				if strings.Contains(e.Error(), "sensitive-fixture-text") || strings.Contains(e.Error(), "fake.test.token") {
					t.Fatal("diagnostic leaked an API response or token")
				}
				if mode == "admission-invalid" || mode == "admission-rbac" || mode == "admission-warning" || mode == "admission-wrong-name" || mode == "admission-wrong-version" || mode == "admission-embedded-marker" || mode == "admission-empty-violation" {
					want := "admission-privileged: HTTP 403 PodSecurity refusal unverified"
					if mode == "admission-invalid" {
						want = strings.Replace(want, "403", "422", 1)
					}
					if !strings.Contains(e.Error(), want) || admission != 3 {
						t.Fatalf("incorrect bounded failure: %v, admission count %d", e, admission)
					}
				}
			}
		})
	}
}
func TestLearnerTransportSeparatesAuth(t *testing.T) {
	admin := fixture(t, 16443)
	a, e := newLearnerHTTP(admin, 16443, "")
	if e != nil {
		t.Fatal(e)
	}
	l, e := newLearnerHTTP(admin, 16443, "fake.test.token")
	if e != nil {
		t.Fatal(e)
	}
	at, lt := a.client.Transport.(*http.Transport), l.client.Transport.(*http.Transport)
	if len(at.TLSClientConfig.Certificates) != 1 || len(lt.TLSClientConfig.Certificates) != 0 || at.Proxy != nil || lt.Proxy != nil || a.client.CheckRedirect == nil || l.client.CheckRedirect == nil {
		t.Fatal("admin identity or unsafe transport")
	}
}
