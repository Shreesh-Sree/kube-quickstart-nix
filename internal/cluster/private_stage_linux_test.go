//go:build linux

package cluster

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestInterruptedPrivateStageInventory(t *testing.T) {
	stage := ".nixnetes-" + strings.Repeat("a", 32)
	for _, tc := range []struct {
		name    string
		names   []string
		readErr error
		want    error
	}{
		{"exact", []string{stage}, nil, errInterruptedPrivateStage},
		{"exact before unknown", []string{"unrelated", stage}, io.EOF, errInterruptedPrivateStage},
		{"numeric minimum", []string{".nixnetes-0"}, nil, errInterruptedPrivateStage},
		{"numeric legacy", []string{".nixnetes-123"}, io.EOF, errInterruptedPrivateStage},
		{"numeric maximum", []string{".nixnetes-4294967295"}, nil, errInterruptedPrivateStage},
		{"near miss", []string{".nixnetes-data-owner", ".nixnetes-image-123", ".nixnetes-00", ".nixnetes-4294967296", ".nixnetes-+123", ".nixnetes-123x", ".nixnetes-", stage + "x", ".learner-stage-" + strings.Repeat("a", 32), ".nixnetes-" + strings.Repeat("A", 32)}, io.EOF, nil},
		{"bound", make([]string, 129), nil, errPrivateStageInventory},
		{"read failure", nil, syscall.EIO, errPrivateStageInventory},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := checkInterruptedPrivateStages(tc.names, tc.readErr)
			if !errors.Is(e, tc.want) {
				t.Fatalf("unexpected stage result: %v", e)
			}
			if e != nil && strings.Contains(e.Error(), stage) {
				t.Fatal("stage name leaked")
			}
		})
	}
}

func TestInterruptedPrivateStageRefusesAfterExactStop(t *testing.T) {
	for _, purge := range []bool{false, true} {
		mode := "down/"
		if purge {
			mode = "purge/"
		}
		for _, stageKind := range []string{"hex", "decimal"} {
			for _, kind := range []string{"regular", "symlink", "hardlink", "fifo", "directory"} {
				t.Run(mode+stageKind+"/"+kind, func(t *testing.T) {
					l, s := persistentPurgeFixture(t, true)
					if e := preparePersistent(l, s); e != nil {
						t.Fatal(e)
					}
					for _, p := range []string{"data/persistent/postgres/canary", "data/kubeconfig", "kubeconfig.json", "server.log"} {
						if e := writePrivate(l.path(p), []byte("retain")); e != nil {
							t.Fatal(e)
						}
					}
					stage := ".nixnetes-" + strings.Repeat("a", 32)
					if stageKind == "decimal" {
						stage = ".nixnetes-1234567890"
					}
					foreign := filepath.Join(t.TempDir(), "foreign")
					if e := writePrivate(foreign, []byte("synthetic-private-canary")); e != nil {
						t.Fatal(e)
					}
					var e error
					switch kind {
					case "regular":
						e = writePrivate(l.path(stage), []byte("synthetic-private-canary"))
					case "symlink":
						e = os.Symlink(foreign, l.path(stage))
					case "hardlink":
						e = os.Link(foreign, l.path(stage))
					case "fifo":
						e = syscall.Mkfifo(l.path(stage), 0600)
					case "directory":
						e = os.Mkdir(l.path(stage), 0700)
					}
					if e != nil {
						t.Fatal(e)
					}
					stageBefore, e := os.Lstat(l.path(stage))
					if e != nil {
						t.Fatal(e)
					}
					before, e := os.ReadFile(l.path("state.json"))
					if e != nil {
						t.Fatal(e)
					}
					inv, cg := s.ServerInvocation, s.ServerCGroup
					m, stop := fakeBusyManager(t, s)
					for _, port := range []int{s.APIPort, s.DemoPort} {
						if found, e := loopbackState(port); e != nil || found {
							t.Skipf("cannot establish selected test port absence: %v", e)
						}
					}
					committed := false
					commit := func(*location, *State, *State) error { committed = true; return errors.New("unexpected state commit") }
					ctx, cancel := context.WithTimeout(context.Background(), time.Second)
					defer cancel()
					var out bytes.Buffer
					err := downContextWithCommit(ctx, m, l, s, options{purge: purge}, &out, commit)
					if !errors.Is(err, errInterruptedPrivateStage) || committed || out.Len() != 0 {
						t.Fatalf("unsafe stop result: %v output=%q committed=%v", err, out.String(), committed)
					}
					if _, e = os.Stat(stop); e != nil {
						t.Fatal("stage refusal prevented exact stop", e)
					}
					if strings.Contains(err.Error(), "synthetic-private-canary") || strings.Contains(err.Error(), stage) {
						t.Fatal("stage contents or names exposed")
					}
					if !strings.Contains(err.Error(), "stopped, but") || !strings.Contains(err.Error(), "not revoked") {
						t.Fatal("ambiguous stop/credential outcome", err)
					}
					if s.ServerInvocation != inv || s.ServerCGroup != cg {
						t.Fatal("recorded stop metadata altered")
					}
					after, e := os.ReadFile(l.path("state.json"))
					if e != nil || !bytes.Equal(before, after) {
						t.Fatal("retained state bytes changed", e)
					}
					stageAfter, e := os.Lstat(l.path(stage))
					if e != nil || !os.SameFile(stageBefore, stageAfter) || stageBefore.Mode() != stageAfter.Mode() {
						t.Fatal("stage identity altered", e)
					}
					if kind == "regular" { // synthetic fixture only; runtime never opens stage payload
						got, e := os.ReadFile(l.path(stage))
						if e != nil || string(got) != "synthetic-private-canary" {
							t.Fatal("stage bytes changed", e)
						}
					}
					for _, p := range []string{"data/persistent/postgres/canary", "data/kubeconfig", "kubeconfig.json", "server.log"} {
						got, e := os.ReadFile(l.path(p))
						if e != nil || string(got) != "retain" {
							t.Fatal("retained file changed", p, e)
						}
					}
					got, e := os.ReadFile(foreign)
					if e != nil || string(got) != "synthetic-private-canary" {
						t.Fatal("foreign target changed", e)
					}
					if _, e = os.Lstat(filepath.Join(l.root, purgeIntentName)); !errors.Is(e, os.ErrNotExist) {
						t.Fatal("purge intent created despite preflight refusal", e)
					}
				})
			}
		}
	}
}

func TestInterruptedPrivateStageStockCleanupPreservesUnknown(t *testing.T) {
	l, e := openLocation(filepath.Join(t.TempDir(), "state"), "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	s := &State{Token: "0123456789abcdef0123456789abcdef"}
	if e = writePrivate(l.path("kubeconfig.json"), []byte("synthetic")); e != nil {
		t.Fatal(e)
	}
	stage := ".nixnetes-" + strings.Repeat("f", 32)
	if e = writePrivate(l.path(stage), []byte("synthetic")); e != nil {
		t.Fatal(e)
	}
	for _, f := range []func(*State, bool) error{l.preflightCredentialCleanup, l.removeCredentials} {
		if e = f(s, true); !errors.Is(e, errInterruptedPrivateStage) {
			t.Fatal("stock cleanup ignored stage", e)
		}
		for _, p := range []string{stage, "kubeconfig.json"} {
			if _, e = os.Lstat(l.path(p)); e != nil {
				t.Fatal("credential or stage removed", e)
			}
		}
	}
	// An unrelated near-miss must not be opened or deleted; remove only
	// the known fixture stage to model explicit review completed outside CLI.
	if e = os.Remove(l.path(stage)); e != nil {
		t.Fatal(e)
	}
	near := stage + "x"
	if e = writePrivate(l.path(near), []byte("unrelated")); e != nil {
		t.Fatal(e)
	}
	if e = l.removeCredentials(s, true); e != nil {
		t.Fatal("unrelated file blocked ordinary cleanup", e)
	}
	if _, e = os.Lstat(l.path(near)); e != nil {
		t.Fatal("unrelated file removed", e)
	}
	if _, e = os.Lstat(l.path("kubeconfig.json")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("known credential remained", e)
	}
}
