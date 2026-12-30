//go:build linux

package cluster

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPurgeMetadataPreflightRefusesBeforeMutation(t *testing.T) {
	for _, mode := range []string{"unknown-file", "unknown-directory", "unknown-symlink", "known-hardlink", "known-symlink", "known-directory", "known-fifo", "known-unsafe-mode", "too-many-entries"} {
		t.Run(mode, func(t *testing.T) {
			l, s := persistentPurgeFixture(t, true)
			if err := preparePersistent(l, s); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"data/persistent/postgres/canary", "data/kubeconfig", "kubeconfig.json"} {
				if err := writePrivate(l.path(name), []byte("retain")); err != nil {
					t.Fatal(err)
				}
			}
			foreign := filepath.Join(t.TempDir(), "outside")
			if err := writePrivate(foreign, []byte("foreign")); err != nil {
				t.Fatal(err)
			}
			var err error
			switch mode {
			case "unknown-file":
				err = writePrivate(l.path("unknown"), []byte("retain"))
			case "unknown-directory":
				err = os.Mkdir(l.path("unknown"), 0700)
			case "unknown-symlink":
				err = os.Symlink(foreign, l.path("unknown"))
			case "known-hardlink":
				err = os.Link(foreign, l.path("server.log"))
			case "known-symlink":
				err = os.Symlink(foreign, l.path("server.log"))
			case "known-directory":
				err = os.Mkdir(l.path("server.log"), 0700)
			case "known-fifo":
				err = syscall.Mkfifo(l.path("server.log"), 0600)
			case "known-unsafe-mode":
				err = os.WriteFile(l.path("server.log"), []byte("unsafe"), 0644)
				if err == nil {
					err = os.Chmod(l.path("server.log"), 0644)
				}
			case "too-many-entries":
				for i := 0; i < 129; i++ {
					var f *os.File
					f, err = os.CreateTemp(l.dir, "unrecognized-")
					if err != nil {
						break
					}
					err = f.Close()
					if err != nil {
						break
					}
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = preflightPurgeMetadata(l, s, true, true); err == nil {
				t.Fatal("unknown or unsafe metadata accepted")
			}
			// Direct internal helper must refuse before namespace cleanup,
			// even apart from downContext's earlier authorization check.
			if err = purgeManagedDataContext(context.Background(), l, s); err == nil || !strings.Contains(err.Error(), "metadata recheck refused") {
				t.Fatalf("destructive helper missed metadata guard: %v", err)
			}
			before, err := os.ReadFile(l.path("state.json"))
			if err != nil {
				t.Fatal(err)
			}
			m, _ := fakeBusyManager(t, s)
			for _, port := range []int{s.APIPort, s.DemoPort} {
				if found, err := loopbackState(port); err != nil || found {
					t.Skipf("cannot establish free selected test ports: %v", err)
				}
			}
			err = down(m, l, s, options{purge: true, timeout: time.Second}, io.Discard)
			if err == nil || !strings.Contains(err.Error(), "metadata preflight refused") {
				t.Fatalf("missing metadata refusal: %v", err)
			}
			after, err := os.ReadFile(l.path("state.json"))
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("state changed", err)
			}
			for _, name := range []string{"data/persistent/postgres/canary", "data/kubeconfig", "kubeconfig.json"} {
				if got, err := os.ReadFile(l.path(name)); err != nil || string(got) != "retain" {
					t.Fatal("entry changed", name, err)
				}
			}
			if got, err := os.ReadFile(foreign); err != nil || string(got) != "foreign" {
				t.Fatal("foreign target changed", err)
			}
		})
	}
}

func TestPurgeMetadataPreflightPhaseRules(t *testing.T) {
	l, s := persistentPurgeFixture(t, true)
	if err := preparePersistent(l, s); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"kubeconfig.json", "server.log"} {
		if err := writePrivate(l.path(name), []byte("retain")); err != nil {
			t.Fatal(err)
		}
	}
	if err := preflightPurgeMetadata(l, s, true, true); err != nil {
		t.Fatal(err)
	}
	if err := preflightPurgeMetadata(l, s, true, false); err == nil {
		t.Fatal("export allowed after credential cleanup")
	}
	if err := os.Remove(l.path("kubeconfig.json")); err != nil {
		t.Fatal(err)
	}
	if err := preflightPurgeMetadata(l, s, true, false); err != nil {
		t.Fatal(err)
	}
	if err := preflightPurgeMetadata(l, s, false, false); err == nil {
		t.Fatal("data allowed after cleanup")
	}
	// Deliberately move only the synthetic fixture data to another private
	// temporary path; no real recursive deletion or namespace helper.
	outside := filepath.Join(t.TempDir(), "retained")
	if err := os.Rename(l.path("data"), outside); err != nil {
		t.Fatal(err)
	}
	if err := preflightPurgeMetadata(l, s, false, false); err != nil {
		t.Fatal(err)
	}
}

func TestPurgeMetadataLearnerAllowlist(t *testing.T) {
	l, err := openLocation(filepath.Join(t.TempDir(), "state"), "trial", true)
	if err != nil {
		t.Fatal(err)
	}
	defer l.close()
	s := fixtureState(t, "trial")
	s.Schema, s.Learner = learnerSchema, true
	if err = l.save(s); err != nil {
		t.Fatal(err)
	}
	if err = recordData(l, s, "fixture-mapping"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{learnerCredentialName, ".learner-stage-0123456789abcdef0123456789abcdef"} {
		if err = writePrivate(l.path(name), []byte("fixture")); err != nil {
			t.Fatal(err)
		}
	}
	if err = preflightPurgeMetadata(l, s, true, true); err != nil {
		t.Fatal(err)
	}
	if err = preflightPurgeMetadata(l, s, true, false); err == nil {
		t.Fatal("learner export permitted after credential cleanup")
	}
	s.Learner = false
	if err = preflightPurgeMetadata(l, s, true, true); err == nil {
		t.Fatal("learner file accepted for stock profile")
	}
	s.Learner = true
	if err = writePrivate(l.path(".learner-stage-malformed"), []byte("unknown")); err != nil {
		t.Fatal(err)
	}
	if err = preflightPurgeMetadata(l, s, true, true); err == nil {
		t.Fatal("malformed learner stage accepted")
	}
}
