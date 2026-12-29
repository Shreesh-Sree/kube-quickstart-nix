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
	"testing"
	"time"
)

func persistentPurgeFixture(t *testing.T, data bool) (*location, *State) {
	t.Helper()
	l, err := openLocation(filepath.Join(t.TempDir(), "state"), "trial", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.close)
	s := fixtureState(t, "trial")
	s.Schema, s.Persistent = persistentSchema, true
	if err = l.save(s); err != nil {
		t.Fatal(err)
	}
	if data {
		if err = recordData(l, s, "fixture-mapping"); err != nil {
			t.Fatal(err)
		}
		setFixturePersistentMapping(t, l, s)
	}
	return l, s
}

func TestPersistentPurgeIdentity(t *testing.T) {
	for _, mode := range []string{
		"pre-prepare", "pre-volume", "unrecorded-parent", "unrecorded-file",
		"unrecorded-link", "incomplete", "verified", "root-replaced",
		"root-linked", "root-missing", "data-missing",
	} {
		t.Run(mode, func(t *testing.T) {
			l, s := persistentPurgeFixture(t, mode != "pre-prepare")
			foreign := filepath.Join(t.TempDir(), "outside")
			if err := os.Mkdir(foreign, 0700); err != nil {
				t.Fatal(err)
			}
			sentinel := filepath.Join(foreign, "sentinel")
			if err := writePrivate(sentinel, []byte("foreign")); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "unrecorded-parent":
				if err := os.Mkdir(l.path("data/persistent"), 0700); err != nil {
					t.Fatal(err)
				}
			case "unrecorded-file":
				if err := writePrivate(l.path("data/persistent"), []byte("unknown")); err != nil {
					t.Fatal(err)
				}
			case "unrecorded-link":
				if err := os.Symlink(foreign, l.path("data/persistent")); err != nil {
					t.Fatal(err)
				}
			case "incomplete":
				s.PersistentDev = 1
			case "verified", "root-replaced", "root-linked", "root-missing", "data-missing":
				if err := preparePersistent(l, s); err != nil {
					t.Fatal(err)
				}
				if err := writePrivate(l.path("data/persistent/postgres/canary"), []byte("saved")); err != nil {
					t.Fatal(err)
				}
				if mode == "data-missing" {
					if err := os.Rename(l.path("data"), l.path("retained-data")); err != nil {
						t.Fatal(err)
					}
				} else if mode != "verified" {
					if err := os.Rename(l.path("data/persistent/postgres"), l.path("data/persistent/retained-postgres")); err != nil {
						t.Fatal(err)
					}
					if mode == "root-replaced" {
						if err := os.Mkdir(l.path("data/persistent/postgres"), 0700); err != nil {
							t.Fatal(err)
						}
					} else if mode == "root-linked" {
						if err := os.Symlink(foreign, l.path("data/persistent/postgres")); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
			err := verifyPersistentPurge(l, s)
			ok := mode == "pre-prepare" || mode == "pre-volume" || mode == "verified"
			if ok != (err == nil) {
				t.Fatalf("unexpected purge authorization: %v", err)
			}
			// Verify the direct internal destructive path refuses these
			// same cases before any external namespace helper is invoked.
			if !ok {
				if err := purgeManagedDataContext(context.Background(), l, s); err == nil {
					t.Fatal("direct purge accepted unverified persistent state")
				}
			}
			if got, err := os.ReadFile(sentinel); err != nil || string(got) != "foreign" {
				t.Fatal("foreign target modified", err)
			}
			var saved string
			switch mode {
			case "verified":
				saved = "data/persistent/postgres/canary"
			case "root-replaced", "root-linked", "root-missing":
				saved = "data/persistent/retained-postgres/canary"
			case "data-missing":
				saved = "retained-data/persistent/postgres/canary"
			}
			if saved != "" {
				if got, err := os.ReadFile(l.path(saved)); err != nil || string(got) != "saved" {
					t.Fatal("persistent data modified", err)
				}
			}
		})
	}
}

func TestPersistentPurgePreflightRetainsMetadataAndExports(t *testing.T) {
	l, s := persistentPurgeFixture(t, true)
	if err := os.MkdirAll(l.path("data/persistent/postgres"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"data/persistent/postgres/canary", "data/kubeconfig", "kubeconfig.json", "server.log"} {
		if err := writePrivate(l.path(name), []byte("retain")); err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.ReadFile(l.path("state.json"))
	if err != nil {
		t.Fatal(err)
	}
	m, _ := fakeBusyManager(t, s)
	for _, port := range []int{s.APIPort, s.DemoPort} {
		if found, err := loopbackState(port); err != nil || found {
			t.Skipf("test host cannot establish free selected ports: %v", err)
		}
	}
	err = down(m, l, s, options{purge: true, timeout: time.Second}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "persistent purge refused") {
		t.Fatalf("missing explicit refusal: %v", err)
	}
	after, err := os.ReadFile(l.path("state.json"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("state changed before purge authorization", err)
	}
	for _, name := range []string{"data/persistent/postgres/canary", "data/kubeconfig", "kubeconfig.json", "server.log"} {
		if got, err := os.ReadFile(l.path(name)); err != nil || string(got) != "retain" {
			t.Fatal("entry changed before purge authorization", name, err)
		}
	}
}

func TestPersistentOrdinaryDownRetainsPostgres(t *testing.T) {
	l, s := persistentPurgeFixture(t, true)
	if err := preparePersistent(l, s); err != nil {
		t.Fatal(err)
	}
	canary := l.path("data/persistent/postgres/canary")
	if err := writePrivate(canary, []byte("retain")); err != nil {
		t.Fatal(err)
	}
	m, _ := fakeBusyManager(t, s)
	for _, port := range []int{s.APIPort, s.DemoPort} {
		if found, err := loopbackState(port); err != nil || found {
			t.Skipf("test host cannot establish free selected ports: %v", err)
		}
	}
	if err := down(m, l, s, options{timeout: time.Second}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(canary); err != nil || string(got) != "retain" {
		t.Fatal("ordinary down removed volume", err)
	}
	if err := verifyPersistentVolume(l, s); err != nil {
		t.Fatal("ordinary down lost persistent identity", err)
	}
	// Existing canceled purge never reaches destructive helpers.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := purgeManagedDataContext(ctx, l, s); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("canceled purge did not preserve deadline outcome", err)
	}
	if got, err := os.ReadFile(canary); err != nil || string(got) != "retain" {
		t.Fatal("canceled purge removed volume", err)
	}
}
