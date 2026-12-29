//go:build linux

package cluster

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func rebootIdentityFixture(t *testing.T, persistent bool) (*location, *State) {
	t.Helper()
	var l *location
	var s *State
	if persistent {
		l, s = persistentPurgeFixture(t, true)
		if err := preparePersistent(l, s); err != nil {
			t.Fatal(err)
		}
	} else {
		var err error
		l, err = openLocation(filepath.Join(t.TempDir(), "state"), "trial", true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(l.close)
		s = fixtureState(t, "trial")
		if err = recordData(l, s, "fixture-mapping"); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"data/kubeconfig", "kubeconfig.json", "server.log", "data/canary"} {
		if err := writePrivate(l.path(p), []byte("retain")); err != nil {
			t.Fatal(err)
		}
	}
	if persistent {
		if err := writePrivate(l.path("data/persistent/postgres/canary"), []byte("retain")); err != nil {
			t.Fatal(err)
		}
	}
	return l, s
}

func TestRebootIdentityRefusesDeviceShiftAndTamper(t *testing.T) {
	for _, mode := range []string{"stock", "persistent"} {
		for _, mismatch := range []string{"device", "inode", "marker", "mode"} {
			for _, purge := range []bool{false, true} {
				command := "down"
				if purge {
					command = "purge"
				}
				t.Run(mode+"/"+mismatch+"/"+command, func(t *testing.T) {
					l, s := rebootIdentityFixture(t, mode == "persistent")
					want := []string{"managed data"}
					switch mismatch {
					case "device":
						// Simulate a different persisted device number while
						// the current inode, marker and files are unchanged.
						// No mount or host mutation is used.
						s.DataDev++
						if s.Persistent {
							s.PersistentDev = s.DataDev
						}
						want = []string{"device identity changed", "no automatic rebind"}
					case "inode":
						s.DataInode++
						want = []string{"inode changed"}
					case "marker":
						if err := writePrivate(l.path(".nixnetes-data-owner"), []byte("other")); err != nil {
							t.Fatal(err)
						}
						want = []string{"marker missing/mismatched"}
					case "mode":
						if err := os.Chmod(l.path("data"), 0750); err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() { _ = os.Chmod(l.path("data"), 0700) })
						want = []string{"managed directory"}
					}
					if err := l.save(s); err != nil {
						t.Fatal(err)
					}
					before, err := os.ReadFile(l.path("state.json"))
					if err != nil {
						t.Fatal(err)
					}
					// Neither reusable identity nor credential export may
					// adopt the shifted/tampered fixture. No credential values
					// are read or written by the refused export.
					if err = recordData(l, s, s.MappingDigest); err == nil {
						t.Fatal("refused data accepted for reuse")
					}
					if err = l.exportKubeconfig(s); err == nil {
						t.Fatal("refused data accepted for credential export")
					} else {
						for _, fragment := range want {
							if !strings.Contains(err.Error(), fragment) {
								t.Fatalf("missing refusal diagnostic %q: %v", fragment, err)
							}
						}
					}
					if s.Persistent && (verifyPersistentVolume(l, s) == nil || preparePersistent(l, s) == nil) {
						t.Fatal("persistent root accepted after data identity change")
					}
					m, stop := fakeBusyManager(t, s)
					for _, port := range []int{s.APIPort, s.DemoPort} {
						if found, err := loopbackState(port); err != nil || found {
							t.Fatalf("test host cannot establish free selected ports: %v", err)
						}
					}
					err = down(m, l, s, options{purge: purge, timeout: time.Second}, io.Discard)
					if err == nil || !strings.Contains(err.Error(), "credential exports may remain (not revoked)") {
						t.Fatalf("stop refusal must disclose possible retained exports: %v", err)
					}
					if _, err = os.Stat(stop); err != nil {
						t.Fatal("identity refusal did not allow exact stop", err)
					}
					after, err := os.ReadFile(l.path("state.json"))
					if err != nil || !bytes.Equal(before, after) {
						t.Fatal("identity refusal rewrote ownership state", err)
					}
					paths := []string{"data/kubeconfig", "kubeconfig.json", "server.log", "data/canary"}
					if s.Persistent {
						paths = append(paths, "data/persistent/postgres/canary")
					}
					for _, p := range paths {
						if b, err := os.ReadFile(l.path(p)); err != nil || string(b) != "retain" {
							t.Fatal("identity refusal mutated retained file", p, err)
						}
					}
					if _, err = os.Lstat(filepath.Join(l.root, purgeIntentName)); !os.IsNotExist(err) {
						t.Fatal("identity refusal proceeded to purge intent", err)
					}
				})
			}
		}
	}
}

func TestRebootIdentityPersistentVolumeModeRefusal(t *testing.T) {
	for _, purge := range []bool{false, true} {
		name := "ordinary-down"
		if purge {
			name = "purge"
		}
		t.Run(name, func(t *testing.T) {
			l, s := rebootIdentityFixture(t, true)
			// The data directory itself remains verified. Only the
			// recorded PostgreSQL root no longer has a supported mode.
			if err := os.Chmod(l.path("data/persistent/postgres"), 0750); err != nil {
				t.Fatal(err)
			}
			if err := verifyPersistentVolume(l, s); err == nil || !strings.Contains(err.Error(), "root owner, mode or stat") {
				t.Fatal("persistent mode refusal lost detail", err)
			}
			before, err := os.ReadFile(l.path("state.json"))
			if err != nil {
				t.Fatal(err)
			}
			m, stop := fakeBusyManager(t, s)
			for _, port := range []int{s.APIPort, s.DemoPort} {
				if found, err := loopbackState(port); err != nil || found {
					t.Fatalf("test host cannot establish free selected ports: %v", err)
				}
			}
			err = down(m, l, s, options{purge: purge, timeout: time.Second}, io.Discard)
			if purge {
				if err == nil || !strings.Contains(err.Error(), "credential exports may remain") {
					t.Fatal("purge accepted invalid volume mode", err)
				}
				after, err := os.ReadFile(l.path("state.json"))
				if err != nil || !bytes.Equal(before, after) {
					t.Fatal("purge refusal rewrote state", err)
				}
			} else if err != nil {
				t.Fatal("ordinary exact stop should retain invalid volume without adopting it", err)
			}
			if _, err := os.Stat(stop); err != nil {
				t.Fatal("exact stop lost", err)
			}
			if b, err := os.ReadFile(l.path("data/persistent/postgres/canary")); err != nil || string(b) != "retain" {
				t.Fatal("volume canary changed", err)
			}
			for _, p := range []string{"data/kubeconfig", "kubeconfig.json"} {
				_, err := os.Lstat(l.path(p))
				if purge && err != nil || !purge && !os.IsNotExist(err) {
					t.Fatal("unexpected export retention", p, err)
				}
			}
		})
	}
}
