//go:build linux

package cluster

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func persistentFixture(t *testing.T) (*location, *State) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "root")
	if e := os.Mkdir(root, 0700); e != nil {
		t.Fatal(e)
	}
	l, e := openLocation(root, "pgtest", true)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(l.close)
	limits := defaultPIDLimits
	swap := 0
	s := &State{Schema: persistentSchema, Persistent: true, Name: "pgtest", Runtime: "1.36.6+k3s1", Client: "/nix/store/fixture/bin/kubectl", Launcher: "/nix/store/fixture/launcher", Backend: "outer-stock-experimental", APIPort: 16443, DemoPort: 18080, Memory: 4096, Cores: 4, SwapMiB: &swap, PIDLimits: &limits, Token: strings.Repeat("a", 32)}
	if e = recordData(l, s, "fixture"); e != nil {
		t.Fatal(e)
	}
	setFixturePersistentMapping(t, l, s)
	return l, s
}

func TestPersistentVolumeRecordReuseAndSubstitution(t *testing.T) {
	l, s := persistentFixture(t)
	if e := preparePersistent(l, s); e != nil {
		t.Fatal(e)
	}
	if s.PersistentInode == 0 || s.PersistentDev != s.DataDev {
		t.Fatal("identity missing")
	}
	if e := verifyPersistentVolume(l, s); e != nil {
		t.Fatal(e)
	}
	prior := s.PersistentInode
	if e := preparePersistent(l, s); e != nil || s.PersistentInode != prior {
		t.Fatal("reuse changed identity")
	}
	v := l.path("data/persistent/postgres")
	if e := os.Rename(v, v+"-original"); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(v, 0700); e != nil {
		t.Fatal(e)
	}
	if verifyPersistentVolume(l, s) == nil || preparePersistent(l, s) == nil {
		t.Fatal("adopted replacement")
	}
}

func TestPersistentRefusesUnrecordedPath(t *testing.T) {
	l, s := persistentFixture(t)
	if e := os.Mkdir(l.path("data/persistent"), 0700); e != nil {
		t.Fatal(e)
	}
	if preparePersistent(l, s) == nil || verifyPersistentVolume(l, s) == nil {
		t.Fatal("adopted unrecorded directory")
	}
}

func TestPersistentModeAndManifests(t *testing.T) {
	_, _, e := parse("up", []string{"--state-dir", "/home/fixture/state", "--experimental-persistent", "--experimental-learner"}, bytes.NewBuffer(nil))
	if e == nil {
		t.Fatal("combined modes accepted")
	}
	_, _, e = parse("up", []string{"--state-dir", "/var/lib/fixture", "--experimental-persistent"}, bytes.NewBuffer(nil))
	if e == nil {
		t.Fatal("masked path accepted")
	}
	o, _, e := parse("up", []string{"--state-dir", "/home/fixture/state", "--experimental-persistent"}, bytes.NewBuffer(nil))
	if e != nil || !o.persistent {
		t.Fatal(e)
	}
	l, s := persistentFixture(t)
	if e := preparePersistent(l, s); e != nil {
		t.Fatal(e)
	}
	a, b, e := persistentManifests(s)
	if e != nil {
		t.Fatal(e)
	}
	if !json.Valid(a) || !json.Valid(b) || !bytes.Contains(a, []byte("WaitForFirstConsumer")) || !bytes.Contains(a, []byte("kubernetes.io/no-provisioner")) || !bytes.Contains(b, []byte("Retain")) || !bytes.Contains(b, []byte(persistentMount)) || !bytes.Contains(b, []byte("nn-aaaaaaaaaaaa")) || bytes.Contains(b, []byte("hostPath")) {
		t.Fatal("unsafe static manifests")
	}
	args := serverArgs(l, s, "/private/rk")
	if len(args) != 13 || args[9] != "persistent" || args[12] != s.PersistentMapDigest {
		t.Fatalf("unexpected mode args: %d", len(args))
	}
	if e := os.Mkdir(l.path("data/k3s"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(l.path("data/k3s/server"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(l.path("data/k3s/server/manifests"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := stagePersistentManifests(l, s); e != nil {
		t.Fatal(e)
	}
	if e := stagePersistentManifests(l, s); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(l.path("data/k3s/server/manifests/nixnetes-static-pv.yaml"), []byte("tampered"), 0600); e != nil {
		t.Fatal(e)
	}
	if stagePersistentManifests(l, s) == nil {
		t.Fatal("changed PV declaration overwritten")
	}
	s.Learner = true
	if _, _, e = persistentManifests(s); e == nil {
		t.Fatal("learner storage declaration accepted")
	}
}

func TestPersistentDeclarationReadback(t *testing.T) {
	_, s := persistentFixture(t)
	class, pv, e := persistentManifests(s)
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range []struct {
		body []byte
		pv   bool
	}{{class, false}, {pv, true}} {
		var m map[string]any
		if e = json.Unmarshal(v.body, &m); e != nil {
			t.Fatal(e)
		}
		meta := m["metadata"].(map[string]any)
		meta["uid"] = "fixture"
		if v.pv {
			m["spec"].(map[string]any)["claimRef"] = map[string]any{"name": "pg", "namespace": "default", "uid": "fixture-claim"}
		}
		raw, _ := json.Marshal(m)
		if !validatePersistentDeclaration(raw, v.body, v.pv) {
			t.Fatal("expected exact declaration declined")
		}
		if v.pv {
			m["spec"].(map[string]any)["local"].(map[string]any)["path"] = "/host/other"
		} else {
			meta["annotations"] = map[string]any{"storageclass.kubernetes.io/is-default-class": "true"}
		}
		raw, _ = json.Marshal(m)
		if validatePersistentDeclaration(raw, v.body, v.pv) {
			t.Fatal("changed declaration accepted")
		}
	}
}

// Fixed vocabulary must identify the blocked API object and never echo
// values from untrusted readback (including a controller claim or timestamp).
func TestPersistentDeclarationRecoveryDiagnostics(t *testing.T) {
	_, s := persistentFixture(t)
	class, pv, e := persistentManifests(s)
	if e != nil {
		t.Fatal(e)
	}
	tests := []struct {
		name   string
		want   []byte
		pv     bool
		mutate func(map[string]any)
		reason string
	}{
		{"pv deletion", pv, true, func(m map[string]any) {
			m["metadata"].(map[string]any)["deletionTimestamp"] = "private-canary"
		}, "static PersistentVolume deletion is incomplete; retain data for inspection; no automatic repair"},
		{"class deletion", class, false, func(m map[string]any) {
			m["metadata"].(map[string]any)["deletionTimestamp"] = "private-canary"
		}, "static StorageClass deletion is incomplete; retain data for inspection; no automatic repair"},
		{"default class", class, false, func(m map[string]any) {
			m["metadata"].(map[string]any)["annotations"] = map[string]any{"storageclass.kubernetes.io/is-default-class": "private-canary"}
		}, "static StorageClass default annotation differs from exact nondefault profile; retain data for inspection; no automatic repair"},
		{"legacy default class", class, false, func(m map[string]any) {
			m["metadata"].(map[string]any)["annotations"] = map[string]any{"storageclass.beta.kubernetes.io/is-default-class": "true"}
		}, "static StorageClass default annotation differs from exact nondefault profile; retain data for inspection; no automatic repair"},
		{"changed class", class, false, func(m map[string]any) {
			m["provisioner"] = "private-canary"
		}, "static StorageClass declaration differs from exact profile; retain data for inspection"},
		{"changed pv", pv, true, func(m map[string]any) {
			m["spec"].(map[string]any)["local"].(map[string]any)["path"] = "private-canary"
		}, "static PersistentVolume declaration differs from exact profile; retain data for inspection"},
		{"controller claim not recycled", pv, true, func(m map[string]any) {
			m["spec"].(map[string]any)["claimRef"] = map[string]any{"name": "private-canary", "namespace": "default", "uid": "prior-claim"}
			m["status"] = map[string]any{"phase": "Released"}
		}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var m map[string]any
			if err := json.Unmarshal(tt.want, &m); err != nil {
				t.Fatal(err)
			}
			m["metadata"].(map[string]any)["uid"] = "fixture"
			tt.mutate(m)
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			original := append([]byte(nil), raw...)
			msg := persistentDeclarationIssue(raw, tt.want, tt.pv)
			if msg != tt.reason || strings.Contains(msg, "private-canary") {
				t.Fatalf("unexpected diagnostic %q", msg)
			}
			if validatePersistentDeclaration(raw, tt.want, tt.pv) != (tt.reason == "") {
				t.Fatal("readiness predicate changed")
			}
			if !bytes.Equal(raw, original) {
				t.Fatal("readback bytes mutated")
			}
		})
	}
}

func TestPersistentProfileReuseRefusalDiagnostics(t *testing.T) {
	_, s := persistentFixture(t)
	o := options{persistent: true, api: s.APIPort, demo: s.DemoPort, memory: s.Memory, cores: s.Cores, swapMiB: *s.SwapMiB, pidLimits: *s.PIDLimits}
	r := runtimeConfig{client: s.Client, launcher: s.Launcher, version: s.Runtime}
	if e := profileReuseRefusal(s, o, r); e != nil {
		t.Fatalf("matching profile refused: %v", e)
	}
	for _, tt := range []struct {
		name   string
		mutate func(*options, *runtimeConfig)
		prefix string
	}{
		{"launcher changed", func(_ *options, r *runtimeConfig) { r.launcher += "-private-canary" }, "persistent runtime/client/launcher identity differs"},
		{"runtime changed", func(_ *options, r *runtimeConfig) { r.version += "-private-canary" }, "persistent runtime/client/launcher identity differs"},
		{"client changed", func(_ *options, r *runtimeConfig) { r.client += "-private-canary" }, "persistent runtime/client/launcher identity differs"},
		{"resource changed", func(o *options, _ *runtimeConfig) { o.memory++ }, "persistent profile/resources differ"},
		{"mode changed", func(o *options, _ *runtimeConfig) { o.persistent = false }, "persistent profile/resources differ"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a, b := o, r
			tt.mutate(&a, &b)
			e := profileReuseRefusal(s, a, b)
			if e == nil || !strings.HasPrefix(e.Error(), tt.prefix) || !strings.Contains(e.Error(), "retain data") || !strings.Contains(e.Error(), "do not purge") || strings.Contains(e.Error(), "private-canary") {
				t.Fatalf("unsafe diagnostic %v", e)
			}
		})
	}
	// Preserve the existing non-persistent diagnostic and acceptance predicate.
	s.Persistent = false
	o.persistent = false
	if e := profileReuseRefusal(s, o, r); e != nil {
		t.Fatal(e)
	}
	o.memory++
	if e := profileReuseRefusal(s, o, r); e == nil || e.Error() != "reuse same profile/resources or choose a new name; legacy uncapped state must be stopped and purged before reuse" {
		t.Fatalf("nonpersistent behavior changed: %v", e)
	}
}

// A durable intent is ambiguous even if no directory currently exists.
// Retain evidence rather than guessing whether a volume was ever created.
func TestPersistentCreationIntentRetainsInterruptedGeneration(t *testing.T) {
	for _, step := range []string{"before-mkdir", "parent-only", "postgres-with-data"} {
		t.Run(step, func(t *testing.T) {
			l, s := persistentFixture(t)
			s.PersistentCreating = true
			cluster, data, err := l.credentialDirectories(s, false)
			if err != nil {
				t.Fatal(err)
			}
			if err = savePersistentCreationState(cluster, s); err != nil {
				t.Fatal(err)
			}
			cluster.Close()
			data.Close()
			volume := l.path("data/persistent/postgres")
			if step != "before-mkdir" {
				if err = os.Mkdir(filepath.Dir(volume), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if step == "postgres-with-data" {
				if err = os.Mkdir(volume, 0700); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(volume, "sentinel"), []byte("retain me"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			recorded, err := l.read()
			if err != nil || !recorded.PersistentCreating {
				t.Fatalf("intent not recorded: %v", err)
			}
			if preparePersistent(l, recorded) == nil || verifyPersistentVolume(l, recorded) == nil || verifyPersistentPurge(l, recorded) == nil {
				t.Fatal("ambiguous intent accepted")
			}
			if step == "before-mkdir" {
				if _, err = os.Stat(filepath.Dir(volume)); !os.IsNotExist(err) {
					t.Fatal("interrupted generation created new volume")
				}
			}
			if step == "postgres-with-data" {
				b, err := os.ReadFile(filepath.Join(volume, "sentinel"))
				if err != nil || string(b) != "retain me" {
					t.Fatal("existing data not preserved")
				}
			}
		})
	}
}

func TestPersistentCreationIntentClearedOnlyOnRecordedIdentity(t *testing.T) {
	l, s := persistentFixture(t)
	if err := preparePersistent(l, s); err != nil {
		t.Fatal(err)
	}
	recorded, err := l.read()
	if err != nil || recorded.PersistentCreating || recorded.PersistentInode == 0 || recorded.PersistentDev != recorded.DataDev {
		t.Fatalf("incomplete final identity: %v", err)
	}
	if err = verifyPersistentVolume(l, recorded); err != nil {
		t.Fatal(err)
	}
	recorded.PersistentCreating = true
	if err = l.save(recorded); err != nil {
		t.Fatal(err)
	}
	if _, err = l.read(); err == nil {
		t.Fatal("impossible pending and committed identity accepted")
	}
}

func TestPersistentBindingState(t *testing.T) {
	cases := []struct {
		name         string
		phase        any
		ref          any
		bound, ready bool
		issue        string
	}{
		{"available unbound", "Available", nil, false, true, ""},
		{"initial pending", "Pending", nil, false, false, ""},
		{"missing phase", nil, nil, false, false, ""},
		{"bound absent ref", "Bound", nil, false, false, persistentBindingMismatch},
		{"released", "Released", map[string]any{"name": "private-canary"}, false, false, persistentBindingTerminal},
		{"failed", "Failed", nil, false, false, persistentBindingTerminal},
		{"unknown phase", "private-canary", nil, false, false, persistentBindingMismatch},
		{"invalid phase type", []any{"Bound"}, nil, false, false, persistentBindingMismatch},
		{"prebinding", "Available", map[string]any{"name": "postgres-data", "namespace": "team-a"}, false, false, ""},
		{"pending with ref", "Pending", map[string]any{"name": "postgres-data", "namespace": "team-a", "uid": "claim-1"}, false, false, ""},
		{"valid bound arbitrary name", "Bound", map[string]any{"name": "pg-data.v2", "namespace": "team-a", "uid": "claim-1", "kind": "PersistentVolumeClaim", "apiVersion": "v1"}, true, true, ""},
		{"bound missing uid", "Bound", map[string]any{"name": "pg", "namespace": "default"}, false, false, persistentBindingMismatch},
		{"invalid uid type", "Bound", map[string]any{"name": "pg", "namespace": "default", "uid": 12}, false, false, persistentBindingMismatch},
		{"invalid namespace", "Bound", map[string]any{"name": "pg", "namespace": "../private-canary", "uid": "claim-1"}, false, false, persistentBindingMismatch},
		{"invalid name", "Bound", map[string]any{"name": "pg/other", "namespace": "default", "uid": "claim-1"}, false, false, persistentBindingMismatch},
		{"other kind", "Bound", map[string]any{"name": "pg", "namespace": "default", "uid": "claim-1", "kind": "Secret"}, false, false, persistentBindingMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, _ := json.Marshal(map[string]any{"spec": map[string]any{"claimRef": tc.ref}, "status": map[string]any{"phase": tc.phase}})
			binding, ready, issue := persistentBindingState(body)
			if (binding != nil) != tc.bound || ready != tc.ready || issue != tc.issue || strings.Contains(issue, "private-canary") {
				t.Fatalf("unexpected binding state: %v, %v, %s", binding != nil, ready, issue)
			}
			if binding != nil && (binding.name != "pg-data.v2" || binding.namespace != "team-a" || binding.uid != "claim-1") {
				t.Fatal("claim identity not exact")
			}
		})
	}
}

func TestPersistentReciprocalClaimState(t *testing.T) {
	want := persistentBinding{"arbitrary-claim", "team-a", "claim-1"}
	type mutation func(map[string]any)
	tests := []struct {
		name   string
		mutate mutation
		ready  bool
		issue  string
	}{
		{"valid bound", func(m map[string]any) {}, true, ""},
		{"pending transition", func(m map[string]any) { m["status"].(map[string]any)["phase"] = "Pending" }, false, ""},
		{"unrecognized phase", func(m map[string]any) { m["status"].(map[string]any)["phase"] = "Unknown" }, false, persistentBindingMismatch},
		{"released uid replaced", func(m map[string]any) { m["metadata"].(map[string]any)["uid"] = "different" }, false, persistentBindingMismatch},
		{"namespace mismatch", func(m map[string]any) { m["metadata"].(map[string]any)["namespace"] = "other" }, false, persistentBindingMismatch},
		{"name mismatch", func(m map[string]any) { m["metadata"].(map[string]any)["name"] = "other" }, false, persistentBindingMismatch},
		{"deleting", func(m map[string]any) { m["metadata"].(map[string]any)["deletionTimestamp"] = "private-canary" }, false, persistentBindingMismatch},
		{"volume mismatch", func(m map[string]any) { m["spec"].(map[string]any)["volumeName"] = "other" }, false, persistentBindingMismatch},
		{"class mismatch", func(m map[string]any) { m["spec"].(map[string]any)["storageClassName"] = "other" }, false, persistentBindingMismatch},
		{"mode mismatch", func(m map[string]any) { m["spec"].(map[string]any)["volumeMode"] = "Block" }, false, persistentBindingMismatch},
		{"access mismatch", func(m map[string]any) { m["spec"].(map[string]any)["accessModes"] = []any{"ReadWriteMany"} }, false, persistentBindingMismatch},
		{"wrong object", func(m map[string]any) { m["kind"] = "Secret" }, false, persistentBindingMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := map[string]any{"apiVersion": "v1", "kind": "PersistentVolumeClaim",
				"metadata": map[string]any{"name": want.name, "namespace": want.namespace, "uid": want.uid},
				"spec":     map[string]any{"storageClassName": persistentClass, "volumeName": persistentPV, "volumeMode": "Filesystem", "accessModes": []any{"ReadWriteOnce"}},
				"status":   map[string]any{"phase": "Bound"}}
			tt.mutate(m)
			body, _ := json.Marshal(m)
			ready, issue := persistentClaimState(body, want)
			if ready != tt.ready || issue != tt.issue || strings.Contains(issue, "private-canary") {
				t.Fatalf("unexpected result: %v, %q", ready, issue)
			}
		})
	}
}
