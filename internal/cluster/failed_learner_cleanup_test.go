//go:build linux

package cluster

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func failedLearnerFixture(t *testing.T) (*location, *State) {
	t.Helper()
	l, e := openLocation(filepath.Join(t.TempDir(), "state"), "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(l.close)
	s := fixtureState(t, "trial")
	s.Learner = true
	s.Schema = learnerSchema
	if e = recordData(l, s, "fixture-mapping"); e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{"data/kubeconfig", learnerCredentialName, ".learner-stage-0123456789abcdef0123456789abcdef", "kubeconfig.json", "server.log", "data/pki"} {
		if e = writePrivate(l.path(p), []byte("synthetic")); e != nil {
			t.Fatal(e)
		}
	}
	return l, s
}

func TestFailedLearnerCredentialCleanup(t *testing.T) {
	for _, tc := range []struct {
		name            string
		probeFailure    int
		listener        int
		rejectedPath    string
		unknownIdentity bool
		missingCgroup   bool
	}{
		{name: "clear"},
		{name: "api-listener", listener: 1},
		{name: "demo-listener", listener: 2},
		{name: "api-ambiguous", probeFailure: 1},
		{name: "demo-ambiguous", probeFailure: 2},
		{name: "symlink", rejectedPath: "symlink"},
		{name: "hardlink", rejectedPath: "hardlink"},
		{name: "moved-data", rejectedPath: "moved"},
		{name: "missing-data", rejectedPath: "missing"},
		{name: "missing-recorded-cgroup", missingCgroup: true},
		{name: "unknown-identity", unknownIdentity: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, s := failedLearnerFixture(t)
			foreign := filepath.Join(t.TempDir(), "foreign")
			if e := os.WriteFile(foreign, []byte("foreign"), 0600); e != nil {
				t.Fatal(e)
			}
			if tc.rejectedPath == "moved" || tc.rejectedPath == "missing" {
				if e := os.Rename(l.path("data"), l.path("old-data")); e != nil {
					t.Fatal(e)
				}
				if tc.rejectedPath == "moved" {
					if e := os.Mkdir(l.path("data"), 0700); e != nil {
						t.Fatal(e)
					}
				}
			} else if tc.rejectedPath != "" {
				if e := os.Remove(l.path("data/kubeconfig")); e != nil {
					t.Fatal(e)
				}
				var e error
				if tc.rejectedPath == "symlink" {
					e = os.Symlink(foreign, l.path("data/kubeconfig"))
				} else {
					e = os.Link(foreign, l.path("data/kubeconfig"))
				}
				if e != nil {
					t.Fatal(e)
				}
			}
			if tc.unknownIdentity {
				s.ServerInvocation = ""
			}
			if tc.missingCgroup {
				s.ServerCGroup = ""
			}
			calls := 0
			e := failedLearnerCredentialCleanup(l, s, func(port int) (bool, error) {
				calls++
				if calls > 2 || port != []int{s.APIPort, s.DemoPort}[calls-1] {
					t.Fatalf("unexpected port probe %d", port)
				}
				if calls == tc.probeFailure {
					return false, errors.New("synthetic ambiguity")
				}
				return calls == tc.listener, nil
			})
			if (tc.unknownIdentity || tc.missingCgroup) && calls != 0 {
				t.Fatal("port probes ran without recorded identity")
			}
			success := tc.name == "clear"
			if success != (e == nil) {
				t.Fatalf("cleanup outcome: %v", e)
			}
			for _, p := range []string{learnerCredentialName, ".learner-stage-0123456789abcdef0123456789abcdef", "kubeconfig.json"} {
				_, err := os.Lstat(l.path(p))
				if success && !os.IsNotExist(err) || !success && err != nil {
					t.Fatalf("credential %s: %v", p, err)
				}
			}
			if success {
				if _, err := os.Lstat(l.path("data/kubeconfig")); !os.IsNotExist(err) {
					t.Fatal("raw credential retained", err)
				}
			}
			for _, p := range []string{"state.json", ".nixnetes-data-owner", "server.log"} {
				if _, err := os.Stat(l.path(p)); err != nil {
					t.Fatal("lost retained state", p, err)
				}
			}
			pki := "data/pki"
			if tc.rejectedPath == "moved" || tc.rejectedPath == "missing" {
				pki = "old-data/pki"
			}
			if b, err := os.ReadFile(l.path(pki)); err != nil || string(b) != "synthetic" {
				t.Fatal("changed retained PKI", err)
			}
			if b, err := os.ReadFile(foreign); err != nil || string(b) != "foreign" {
				t.Fatal("changed foreign target", err)
			}
		})
	}
}

func TestFailedLearnerReadinessCleanup(t *testing.T) {
	for _, tc := range []struct {
		name                                          string
		newlyLaunched, allowStop, cancel, badIdentity bool
	}{
		{name: "failure", newlyLaunched: true, allowStop: true},
		{name: "cancel", newlyLaunched: true, allowStop: true, cancel: true},
		{name: "not-new", allowStop: true},
		{name: "unsafe", newlyLaunched: true},
		{name: "stop-refused", newlyLaunched: true, allowStop: true, badIdentity: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, s := failedLearnerFixture(t)
			// Avoid assuming the test host's procfs conforms: verify the
			// same listener probe that production uses before asserting
			// successful removal on the real integration path.
			for _, p := range []int{s.APIPort, s.DemoPort} {
				if found, e := loopbackState(p); e != nil || found {
					t.Skipf("test host cannot establish a free selected port: %v", e)
				}
			}
			m, stop := fakeBusyManager(t, s)
			if tc.badIdentity {
				s.ServerInvocation = "00000000000000000000000000000000"
			}
			gate, _ := newReadinessGate(context.Background(), time.Second)
			defer gate.cancel()
			if tc.cancel {
				gate.requestCancel()
			}
			cause := errors.New("original failure")
			closed := false
			e := finishCheckFailure(m, l, s, gate, func() { closed = true }, cause, tc.allowStop, tc.newlyLaunched)
			if !closed || !errors.Is(e, cause) || tc.cancel && !strings.Contains(e.Error(), "canceled") {
				t.Fatal("lost terminal failure", e)
			}
			success := tc.newlyLaunched && tc.allowStop && !tc.badIdentity
			_, err := os.Stat(stop)
			if success && err != nil || !success && !os.IsNotExist(err) {
				t.Fatal("incorrect stop scope", err)
			}
			_, err = os.Stat(l.path(learnerCredentialName))
			if success && !os.IsNotExist(err) || !success && err != nil {
				t.Fatal("wrong cleanup outcome", e, err)
			}
			if success && !strings.Contains(e.Error(), "retained PKI not revoked") {
				t.Fatal("missing scoped disclosure", e)
			}
		})
	}
}

// Integration paths use the same real localhost listener observation as the
// production cleanup. Do not infer absence from an unavailable proc fixture.
func requireCleanupFreePorts(t *testing.T, s *State) {
	t.Helper()
	for _, p := range []int{s.APIPort, s.DemoPort} {
		if found, e := loopbackState(p); e != nil || found {
			t.Skipf("test host cannot establish a free selected port: %v", e)
		}
	}
}
func requireNoManagedExports(t *testing.T, l *location) {
	t.Helper()
	for _, p := range []string{"data/kubeconfig", learnerCredentialName, ".learner-stage-0123456789abcdef0123456789abcdef", "kubeconfig.json"} {
		if _, e := os.Lstat(l.path(p)); !os.IsNotExist(e) {
			t.Fatalf("managed export still exists: %s: %v", p, e)
		}
	}
	for _, p := range []string{"state.json", ".nixnetes-data-owner", "server.log", "data/pki"} {
		if _, e := os.Stat(l.path(p)); e != nil {
			t.Fatalf("retained state missing: %s: %v", p, e)
		}
	}
}

// A refusal after the first successful unlink is neither transactional nor
// proof of revocation. Keep the original error and disclose partial removal.
func TestFailedLearnerCleanupRefusalPreservesCause(t *testing.T) {
	l, s := failedLearnerFixture(t)
	requireCleanupFreePorts(t, s)
	target := filepath.Join(t.TempDir(), "outside")
	if e := os.WriteFile(target, []byte("external"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Remove(l.path(learnerCredentialName)); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(target, l.path(learnerCredentialName)); e != nil {
		t.Fatal(e)
	}
	cause := errors.New("original readiness error")
	e := learnerFailureAfterStop(l, s, "exact unit stopped", cause)
	if !errors.Is(e, cause) || !strings.Contains(e.Error(), "cleanup unconfirmed") || !strings.Contains(e.Error(), "some managed credential files may already be gone") || !strings.Contains(e.Error(), "admin export may remain") {
		t.Fatalf("lost failure or partial cleanup disclosure: %v", e)
	}
	if _, e := os.Lstat(l.path("data/kubeconfig")); !os.IsNotExist(e) {
		t.Fatal("expected first export already absent", e)
	}
	if _, e := os.Lstat(l.path("kubeconfig.json")); e != nil {
		t.Fatal("admin export unexpectedly absent", e)
	}
	if b, e := os.ReadFile(target); e != nil || string(b) != "external" {
		t.Fatal("outside target changed", e)
	}
	for _, p := range []string{".learner-stage-0123456789abcdef0123456789abcdef", "state.json", ".nixnetes-data-owner", "server.log", "data/pki"} {
		if _, e := os.Stat(l.path(p)); e != nil {
			t.Fatal("lost retained state", p, e)
		}
	}
}

func TestFailedLearnerCleanupAlreadyAbsent(t *testing.T) {
	l, s := failedLearnerFixture(t)
	requireCleanupFreePorts(t, s)
	for _, p := range []string{"data/kubeconfig", learnerCredentialName, ".learner-stage-0123456789abcdef0123456789abcdef", "kubeconfig.json"} {
		if e := os.Remove(l.path(p)); e != nil {
			t.Fatal(e)
		}
	}
	cause := errors.New("original cancellation")
	e := learnerFailureAfterStop(l, s, "startup canceled", cause)
	if !errors.Is(e, cause) || !strings.Contains(e.Error(), "no managed learner or admin credential exports remain") || !strings.Contains(e.Error(), "retained PKI not revoked") || strings.Contains(e.Error(), "exports removed") {
		t.Fatalf("incorrect absence report: %v", e)
	}
	requireNoManagedExports(t, l)
}

// Exercise the actual recordLaunched failure path, not just the helper.
// A fake observed canonical unit fails its resource cap verification and
// must be stopped and have its managed credential exports cleaned.
func TestFailedLearnerPostLaunchCapCheckCleanup(t *testing.T) {
	l, s := failedLearnerFixture(t)
	requireCleanupFreePorts(t, s)
	m, stop := fakeBusyManager(t, s)
	m.cgroupRoot = t.TempDir()
	cg := filepath.Join(m.cgroupRoot, s.ServerCGroup)
	if e := os.MkdirAll(cg, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(cg, "memory.swap.max"), []byte("max\n"), 0600); e != nil {
		t.Fatal(e)
	}
	s.ServerCGroup = "" // recordLaunched must persist the actual observed group first.
	e := recordLaunched(m, l, s)
	if e == nil || !strings.Contains(e.Error(), "swap cap differs") || !strings.Contains(e.Error(), "exact owned unit stopped") || !strings.Contains(e.Error(), "no managed learner or admin credential exports remain") {
		t.Fatalf("post-launch failure not cleaned: %v", e)
	}
	if s.ServerCGroup == "" {
		t.Fatal("observed group not recorded")
	}
	if _, e = os.Stat(stop); e != nil {
		t.Fatal("owned fixture not stopped", e)
	}
	requireNoManagedExports(t, l)
}
