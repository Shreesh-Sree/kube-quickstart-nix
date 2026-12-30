//go:build linux

package cluster

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/AlgoQX/nixnetes/internal/volumeguard"
)

func fixturePersistentMapping() volumeguard.Mapping {
	return volumeguard.Mapping{
		UID: volumeguard.IDMap{Owner: 1000, Start: 200000, Count: 65536},
		GID: volumeguard.IDMap{Owner: 1001, Start: 300000, Count: 65536},
	}
}

func setFixturePersistentMapping(t *testing.T, l *location, s *State) {
	t.Helper()
	if err := recordPersistentMapping(l, s, fixturePersistentMapping()); err != nil {
		t.Fatal(err)
	}
}

func TestPersistentMappingRecordAndMismatch(t *testing.T) {
	l, s := persistentFixture(t)
	before, err := os.ReadFile(l.path("state.json"))
	if err != nil {
		t.Fatal(err)
	}
	m := fixturePersistentMapping()
	if err = recordPersistentMapping(l, s, m); err != nil {
		t.Fatal(err)
	}
	m.GID.Start++
	if err = recordPersistentMapping(l, s, m); err == nil {
		t.Fatal("changed mapping accepted")
	}
	after, err := os.ReadFile(l.path("state.json"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("mapping refusal rewrote state")
	}
	if err = preparePersistent(l, s); err != nil {
		t.Fatal(err)
	}
	s.PersistentMapDigest = ""
	s.PersistentMappedUID = 0
	s.PersistentMappedGID = 0
	if err = recordPersistentMapping(l, s, fixturePersistentMapping()); err == nil || verifyPersistentPurge(l, s) == nil {
		t.Fatal("unrecorded legacy allocated volume adopted or purge allowed")
	}
}

func TestLivePersistentMappingRefusalRetainsData(t *testing.T) {
	l, s := persistentFixture(t)
	if err := preparePersistent(l, s); err != nil {
		t.Fatal(err)
	}
	canary := l.path("data/persistent/postgres/canary")
	if err := writePrivate(canary, []byte("retain")); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(l.path("state.json"))
	if err != nil {
		t.Fatal(err)
	}
	expected := fixturePersistentMapping()
	if err := verifyLivePersistentVolume(l, s, func() (volumeguard.Mapping, error) { return expected, nil }); err != nil {
		t.Fatalf("unchanged mapping refused: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*volumeguard.Mapping) error
	}{
		{"UID range changed", func(m *volumeguard.Mapping) error { m.UID.Start++; return nil }},
		{"GID range changed", func(m *volumeguard.Mapping) error { m.GID.Start++; return nil }},
		{"UID count changed", func(m *volumeguard.Mapping) error { m.UID.Count++; return nil }},
		{"invalid map", func(m *volumeguard.Mapping) error { m.UID.Count = 1; return nil }},
		{"unavailable allocation", func(m *volumeguard.Mapping) error { return errors.New("fixture unavailable") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := expected
			err := verifyLivePersistentVolume(l, s, func() (volumeguard.Mapping, error) {
				e := tc.edit(&changed)
				return changed, e
			})
			if err == nil {
				t.Fatal("live credential/client gate accepted changed map")
			}
			got, err := os.ReadFile(l.path("state.json"))
			if err != nil || !bytes.Equal(before, got) {
				t.Fatal("mapping refusal changed state", err)
			}
			got, err = os.ReadFile(canary)
			if err != nil || string(got) != "retain" {
				t.Fatal("mapping refusal changed data", err)
			}
			// Ordinary stop relies on the recorded ownership, not this live comparison.
			if err = verifyPersistentVolume(l, s); err != nil {
				t.Fatal("recorded identities became inaccessible", err)
			}
		})
	}
	// Stock never needs to load the persistent mapping.
	s.Persistent = false
	if err := verifyLivePersistentVolume(l, s, func() (volumeguard.Mapping, error) {
		t.Fatal("nonpersistent operation consulted persistent mapping")
		return volumeguard.Mapping{}, nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPersistentTemporaryPathsRefused(t *testing.T) {
	for _, p := range []string{"/tmp/owned", "/dev/shm/owned", "/var/tmp/owned", "/etc/owned", "/run/owned", "/var/lib/owned", "/var/log/owned"} {
		if _, _, err := parse("up", []string{"--state-dir", p, "--experimental-persistent"}, bytes.NewBuffer(nil)); err == nil {
			t.Fatalf("unsafe persistent backing accepted: %s", p)
		}
	}
	if _, _, err := parse("up", []string{"--state-dir", "/tmp/ordinary"}, bytes.NewBuffer(nil)); err != nil {
		t.Fatal("stock path restriction changed", err)
	}
	if _, _, err := parse("up", []string{"--state-dir", "/home/owner/private", "--experimental-persistent"}, bytes.NewBuffer(nil)); err != nil {
		t.Fatal("persistent candidate path not accepted", err)
	}
}

func TestPersistentCleanupCommandUsesExactGuard(t *testing.T) {
	m := fixturePersistentMapping()
	digest, _ := m.Digest()
	uid, gid, _ := m.WorkloadIDs()
	s := &State{PersistentMapDigest: digest, PersistentMappedUID: uid, PersistentMappedGID: gid, DataDev: 10, DataInode: 20, PersistentDev: 10, PersistentInode: 30}
	guard, rm, target := "/nix/store/fixture/bin/nixnetes-volume-guard", "/nix/store/fixture/bin/rm", "/home/owner/private/data"
	want := []string{"--user", "--map-root-user", "--map-users=1:200000:65536", "--map-groups=1:300000:65536", "--", guard, "cleanup", target, rm, s.PersistentMapDigest, "10", "20", "10", "30"}
	if got, err := persistentCleanupArgs(guard, rm, target, s, m); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("persistent cleanup mapping proof bypassed")
	}
	m.GID.Start++
	if got, err := persistentCleanupArgs(guard, rm, target, s, m); err == nil || got != nil {
		t.Fatal("cleanup command generated for a different actual mapping")
	}
	// Stock's direct exec remains unchanged, avoiding a separate mutating PID.
	if got := cleanupArgs(rm, target); !reflect.DeepEqual(got, []string{"--user", "--map-root-user", "--map-auto", "--", rm, "--one-file-system", "-rf", "--", target}) {
		t.Fatal("stock cleanup changed")
	}
}

// Exercise only the pure production predicate; no mount, rootlesskit, K3s,
// host paths or other commands are executed.
func TestPersistentMountOptions(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash unavailable")
	}
	src, err := os.ReadFile("../../scripts/inner.sh")
	if err != nil {
		t.Fatal(err)
	}
	const start, end = "# BEGIN persistent-mount-options", "# END persistent-mount-options"
	parts := strings.SplitN(string(src), start, 2)
	if len(parts) != 2 {
		t.Fatal("missing mount option predicate")
	}
	parts = strings.SplitN(parts[1], end, 2)
	if len(parts) != 2 {
		t.Fatal("missing mount option predicate terminator")
	}
	for _, tc := range []struct {
		opts string
		ok   bool
	}{
		{"rw,nosuid,nodev,noexec,relatime", true},
		{"noexec,rw,nodev,nosuid", true},
		{"ro,nosuid,nodev,noexec", false},
		{"rw,ro,nosuid,nodev,noexec", false},
		{"rwx,nosuid,nodev,noexec", false},
		{"rw,nosuid,nodev", false},
		{"rw,nosuid,noexec", false},
		{"rw,nodev,noexec", false},
		{"rw,nosuid,nodev,noexecx", false},
	} {
		cmd := exec.Command(bash, "--noprofile", "--norc", "-c", parts[0]+"\npersistent_mount_options \"$1\"", "fixture", tc.opts)
		if got := cmd.Run() == nil; got != tc.ok {
			t.Fatalf("unexpected mount flags result for %q", tc.opts)
		}
	}
}

// The complete mapping digest is part of startup/reuse identity, even if
// namespace workload UID/GID 999 still translate to the same host IDs.
// No location or filesystem is needed: an already recorded mapping must
// never be rewritten; a wrong map must return a refusal.
func TestPersistentMappingRecordFullDigestIdentity(t *testing.T) {
	m := fixturePersistentMapping()
	digest, err := m.Digest()
	if err != nil {
		t.Fatal(err)
	}
	uid, gid, err := m.WorkloadIDs()
	if err != nil {
		t.Fatal(err)
	}
	original := State{Persistent: true, PersistentInode: 42, PersistentMapDigest: digest, PersistentMappedUID: uid, PersistentMappedGID: gid}
	for _, tc := range []struct {
		name    string
		edit    func(*State, *volumeguard.Mapping)
		wantErr bool
	}{
		{"exact", func(*State, *volumeguard.Mapping) {}, false},
		{"UID-count", func(_ *State, m *volumeguard.Mapping) { m.UID.Count++ }, true},
		{"GID-count", func(_ *State, m *volumeguard.Mapping) { m.GID.Count++ }, true},
		{"UID-owner", func(_ *State, m *volumeguard.Mapping) { m.UID.Owner++ }, true},
		{"GID-owner", func(_ *State, m *volumeguard.Mapping) { m.GID.Owner++ }, true},
		{"invalid-record-digest", func(s *State, _ *volumeguard.Mapping) { s.PersistentMapDigest = "bad" }, true},
		{"missing-record-digest", func(s *State, _ *volumeguard.Mapping) { s.PersistentMapDigest = "" }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, actual := original, m
			tc.edit(&s, &actual)
			before := s
			gotUID, gotGID, e := actual.WorkloadIDs()
			if e != nil || gotUID != uid || gotGID != gid {
				t.Fatal("fixture changed workload IDs", e)
			}
			e = recordPersistentMapping(nil, &s, actual)
			if (e != nil) != tc.wantErr {
				t.Fatalf("recorded full mapping change result: %v; want error=%v", e, tc.wantErr)
			}
			if !reflect.DeepEqual(before, s) {
				t.Fatal("mapping check modified state")
			}
		})
	}
}
