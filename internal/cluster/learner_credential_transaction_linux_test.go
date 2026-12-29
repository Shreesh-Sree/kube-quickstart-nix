//go:build linux && amd64

package cluster

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func learnerTestGeneration() generation {
	token := strings.Repeat("a", 32)
	return generation{root: "/private/fixture", name: "learner", token: token, invocation: strings.Repeat("b", 32), cgroup: "/user.slice/user-1000.slice/nixnetes-" + token + "-server.service"}
}
func TestLearnerCredentialTransaction(t *testing.T) {
	for _, mode := range []string{"ready", "cancel-before-stage", "cancel-after-stage", "cancel-during-rename", "expiry-before-commit", "wrong-generation", "rename-failure", "existing-destination", "timeout-during-rename"} {
		t.Run(mode, func(t *testing.T) {
			path := t.TempDir()
			if e := os.Chmod(path, 0700); e != nil {
				t.Fatal(e)
			}
			dir, e := openPrivateDirectory(path)
			if e != nil {
				t.Fatal(e)
			}
			defer dir.Close()
			admin := []byte("admin-is-private-and-unchanged")
			if e = os.WriteFile(filepath.Join(path, "kubeconfig.json"), admin, 0600); e != nil {
				t.Fatal(e)
			}
			now := time.Now()
			expiry := now.Add(15 * time.Minute)
			raw, e := learnerKubeconfig(fixture(t, 16443), 16443, "fake.test.token", now, expiry, learnerSubject, []string{"system:serviceaccounts", "system:serviceaccounts:" + learnerNamespace, "system:authenticated"})
			if e != nil {
				t.Fatal(e)
			}
			interrupt, cancel := context.WithCancel(context.Background())
			defer cancel()
			gate, ctx, join := newInterruptibleReadinessGate(interrupt, 30*time.Second)
			defer join()
			defer gate.cancel()
			g := learnerTestGeneration()
			if mode == "cancel-before-stage" {
				cancel()
				gate.requestCancel()
			}
			stage, e := stageLearnerCredential(ctx, dir, raw, 16443, g, now, expiry)
			if mode == "cancel-before-stage" {
				if e == nil || stage != nil {
					t.Fatal("staged canceled request")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			if _, e = os.Stat(filepath.Join(path, learnerCredentialName)); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("published before terminal commit")
			}
			if st, e := os.Stat(filepath.Join(path, stage.name)); e != nil || st.Mode().Perm() != 0600 {
				t.Fatal("bad staging mode", e)
			}
			switch mode {
			case "cancel-after-stage":
				gate.requestCancel()
			case "cancel-during-rename":
				stage.rename = func(fd int, old, new string) error { e := renameLearnerNoReplace(fd, old, new); cancel(); return e }
			case "expiry-before-commit":
				gate.now = func() time.Time { return expiry }
			case "wrong-generation":
				g.invocation = strings.Repeat("c", 32)
			case "rename-failure":
				stage.rename = func(int, string, string) error { return syscall.EIO }
			case "existing-destination":
				if e = os.WriteFile(filepath.Join(path, learnerCredentialName), []byte("unrelated existing"), 0600); e != nil {
					t.Fatal(e)
				}
			case "timeout-during-rename":
				stage.rename = func(fd int, old, new string) error {
					e := renameLearnerNoReplace(fd, old, new)
					gate.now = func() time.Time { return time.Now().Add(time.Hour) }
					return e
				}
			}
			ok, e := gate.commitLearnerReady(stage, g)
			if mode == "ready" {
				if !ok || e != nil || gate.result() != readyCommitted {
					t.Fatal("valid commit failed", e)
				}
				if ok, e := gate.commitLearnerReady(stage, g); !ok || e != nil {
					t.Fatal("duplicate commit revoked credential", e)
				}
				b, e := readPublishedLearner(dir, 16443, g, now)
				if e != nil || !strings.Contains(string(b), "fake.test.token") || strings.Contains(string(b), "client-key-data") {
					t.Fatal("invalid learner publication", e)
				}
				cutoff, ce := learnerLocalCutoffFromValidated(b)
				if ce != nil || !cutoff.Equal(expiry) {
					t.Fatal("wrong nominal cutoff", ce)
				}
				if _, e = readPublishedLearner(dir, 16443, g, expiry); e == nil {
					t.Fatal("expired credential accepted")
				}
				other := g
				other.invocation = strings.Repeat("d", 32)
				if _, e = readPublishedLearner(dir, 16443, other, now); e == nil {
					t.Fatal("wrong generation accepted")
				}
				if st, e := os.Stat(filepath.Join(path, learnerCredentialName)); e != nil || st.Mode().Perm() != 0600 {
					t.Fatal("bad published permissions", e)
				}
			} else {
				if ok || e == nil || gate.result() == readyCommitted {
					t.Fatal("false ready", e)
				}
				b, e := os.ReadFile(filepath.Join(path, learnerCredentialName))
				if mode == "existing-destination" {
					if e != nil || string(b) != "unrelated existing" {
						t.Fatal("unrelated destination changed")
					}
				} else if !errors.Is(e, os.ErrNotExist) {
					t.Fatal("failed transaction leaked credential")
				}
			}
			if _, e = os.Stat(filepath.Join(path, stage.name)); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("stage leaked")
			}
			if b, e := os.ReadFile(filepath.Join(path, "kubeconfig.json")); e != nil || string(b) != string(admin) {
				t.Fatal("admin file touched")
			}
		})
	}
}
func TestLearnerCredentialRefusesAdminAndBadPermissions(t *testing.T) {
	path := t.TempDir()
	os.Chmod(path, 0700)
	dir, e := openPrivateDirectory(path)
	if e != nil {
		t.Fatal(e)
	}
	defer dir.Close()
	now := time.Now()
	g := learnerTestGeneration()
	if _, e = stageLearnerCredential(context.Background(), dir, fixture(t, 16443), 16443, g, now, now.Add(time.Minute)); e == nil {
		t.Fatal("admin config staged")
	}
	if e = os.WriteFile(filepath.Join(path, learnerCredentialName), []byte("not learner"), 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = readPublishedLearner(dir, 16443, g, now); e == nil {
		t.Fatal("insecure credential accepted")
	}
}

func TestLearnerCanonicalKeysRejectDuplicatesAndAliases(t *testing.T) {
	now := time.Now()
	raw, e := learnerKubeconfig(fixture(t, 16443), 16443, "fake.test.token", now, now.Add(time.Minute), learnerSubject, []string{"system:serviceaccounts", "system:serviceaccounts:" + learnerNamespace, "system:authenticated"})
	if e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{strings.Replace(string(raw), `"token": "fake.test.token"`, `"token":"fake.test.token","token":"fake.test.token"`, 1), strings.Replace(string(raw), `"token":`, `"Token":`, 1), strings.Replace(string(raw), `"clusters":`, `"Clusters":`, 1)} {
		if _, e = learnerCredentialBytes([]byte(bad), 16443, learnerTestGeneration(), now, now.Add(time.Minute)); e == nil {
			t.Fatal("duplicate or alias accepted")
		}
	}
}
