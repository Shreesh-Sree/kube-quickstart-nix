//go:build linux

package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"syscall"

	"github.com/AlgoQX/nixnetes/internal/volumeguard"
)

const persistentSchema = 6
const persistentClass = "nixnetes-static"
const persistentPV = "nixnetes-postgres"
const persistentMount = "/var/lib/nixnetes-postgres"

func persistentVolumeIdentity(data *os.File, s *State) (syscall.Stat_t, error) {
	var zero syscall.Stat_t
	p, e := openPrivateChild(data, "persistent", false)
	if e != nil {
		return zero, e
	}
	defer p.Close()
	if e = volumeguard.SameMount(data, p); e != nil {
		return zero, e
	}
	v, e := volumeguard.OpenChild(p, "postgres")
	if e != nil {
		return zero, e
	}
	defer v.Close()
	if e = volumeguard.SameMount(p, v); e != nil {
		return zero, e
	}
	st, e := volumeguard.Identity(v)
	if e != nil || st.Ino == 0 || st.Uid != uint32(os.Getuid()) || (st.Mode&07777 != 0700 && st.Mode&07777 != 02770) {
		return zero, errors.New("invalid persistent volume root owner, mode or stat; retain data")
	}
	if uint64(st.Dev) != s.DataDev {
		return zero, errors.New("persistent volume device identity changed; retain data; no automatic rebind")
	}
	if !s.mappingRecorded() ||
		(st.Mode&07777 == 0700 && st.Gid != uint32(os.Getgid())) ||
		(st.Mode&07777 == 02770 && st.Gid != s.PersistentMappedGID) {
		return zero, errors.New("persistent volume group or recorded mapping mismatch")
	}
	return st, nil
}

func verifyPersistentVolume(l *location, s *State) error {
	if !s.Persistent {
		return nil
	}
	if s.PersistentCreating || s.PersistentInode == 0 {
		return errors.New("persistent volume identity unrecorded; retain for inspection")
	}
	cluster, data, e := l.credentialDirectories(s, false)
	if e != nil {
		return e
	}
	defer cluster.Close()
	defer data.Close()
	st, e := persistentVolumeIdentity(data, s)
	if e != nil {
		return fmt.Errorf("persistent volume root verification refused; retain data for inspection: %w", e)
	}
	if st.Ino != s.PersistentInode || uint64(st.Dev) != s.PersistentDev {
		return errors.New("persistent volume root identity changed; retain data for inspection")
	}
	return nil
}

// New operations against a running persistent generation must still match the
// host allocation recorded before startup. A stopped/ordinary down deliberately
// skips this check: it must remain possible to stop and retain old data after a
// host mapping change. The lookup argument permits synthetic verification
// without changing the host's subordinate ID files.
func verifyLivePersistentVolume(l *location, s *State, lookup func() (volumeguard.Mapping, error)) error {
	if !s.Persistent {
		return nil
	}
	mapping, err := lookup()
	if err != nil {
		return errors.New("current persistent namespace mapping unavailable; stop and retain data")
	}
	digest, err := mapping.Digest()
	if err != nil {
		return errors.New("current persistent namespace mapping invalid; stop and retain data")
	}
	uid, gid, err := mapping.WorkloadIDs()
	if err != nil || !s.mappingRecorded() || digest != s.PersistentMapDigest || uid != s.PersistentMappedUID || gid != s.PersistentMappedGID {
		return errors.New("live persistent namespace mapping changed; stop and retain data")
	}
	return verifyPersistentVolume(l, s)
}

// Persist the first-volume transaction using the validated cluster descriptor.
// The parent directory is synchronized so an interrupted start cannot silently
// treat a previous creation attempt as a fresh volume.
func savePersistentCreationState(cluster *os.File, s *State) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err = privateWriteAt(cluster, "state.json", append(b, '\n')); err != nil {
		return err
	}
	return cluster.Sync()
}

// Called only during stopped/exact-generation preparation under lifecycle lock.
func preparePersistent(l *location, s *State) error {
	if !s.Persistent {
		return nil
	}
	if s.PersistentCreating {
		return errors.New("interrupted persistent volume creation; retain data for inspection")
	}
	if !s.mappingRecorded() {
		return errors.New("persistent namespace mapping unavailable; retain data")
	}
	cluster, data, e := l.credentialDirectories(s, false)
	if e != nil {
		return e
	}
	defer cluster.Close()
	defer data.Close()
	if s.PersistentInode == 0 {
		// Never adopt an existing path without a durable recorded identity;
		// interrupted creation requires inspection instead of overwriting.
		// Persist the intent before any mkdir, including synchronization of
		// the generation directory's entry in its parent.
		s.PersistentCreating = true
		if e = savePersistentCreationState(cluster, s); e != nil {
			return fmt.Errorf("cannot commit persistent creation intent; retain state: %w", e)
		}
		if e = l.rootDir.Sync(); e != nil {
			return fmt.Errorf("cannot sync persistent generation parent; retain state: %w", e)
		}
		if e = syscall.Mkdirat(int(data.Fd()), "persistent", 0700); e != nil {
			return errors.New("unrecorded persistent path exists or creation refused")
		}
		p, e := openPrivateChild(data, "persistent", false)
		if e != nil {
			return e
		}
		if e = volumeguard.SameMount(data, p); e == nil {
			e = syscall.Mkdirat(int(p.Fd()), "postgres", 0700)
		}
		if e == nil {
			e = p.Sync()
		}
		if e == nil {
			e = data.Sync()
		}
		p.Close()
		if e != nil {
			return e
		}
		st, e := persistentVolumeIdentity(data, s)
		if e != nil {
			return e
		}
		// Sync the new volume itself before committing its durable identity.
		p, e = openPrivateChild(data, "persistent", false)
		if e != nil {
			return e
		}
		v, e := volumeguard.OpenChild(p, "postgres")
		p.Close()
		if e != nil {
			return e
		}
		e = v.Sync()
		v.Close()
		if e != nil {
			return e
		}
		final := *s
		final.PersistentDev = uint64(st.Dev)
		final.PersistentInode = st.Ino
		final.PersistentCreating = false
		if e = savePersistentCreationState(cluster, &final); e != nil {
			return fmt.Errorf("cannot confirm persistent volume identity; retain data: %w", e)
		}
		*s = final
	}
	st, e := persistentVolumeIdentity(data, s)
	if e != nil {
		return fmt.Errorf("persistent volume verification refused; retain data for inspection: %w", e)
	}
	if st.Ino != s.PersistentInode || uint64(st.Dev) != s.PersistentDev {
		return errors.New("persistent volume identity changed; retain data for inspection")
	}
	return nil
}

func persistentManifests(s *State) ([]byte, []byte, error) {
	if !s.Persistent || s.Learner || s.Schema != persistentSchema || !validToken.MatchString(s.Token) {
		return nil, nil, errors.New("invalid persistent mode")
	}
	sc := map[string]any{
		"apiVersion": "storage.k8s.io/v1", "kind": "StorageClass",
		"metadata":      map[string]any{"name": persistentClass},
		"provisioner":   "kubernetes.io/no-provisioner",
		"reclaimPolicy": "Retain", "volumeBindingMode": "WaitForFirstConsumer",
		"allowVolumeExpansion": false,
	}
	pv := map[string]any{
		"apiVersion": "v1", "kind": "PersistentVolume",
		"metadata": map[string]any{"name": persistentPV},
		"spec": map[string]any{
			"capacity":                      map[string]string{"storage": "1Gi"},
			"volumeMode":                    "Filesystem",
			"accessModes":                   []string{"ReadWriteOnce"},
			"persistentVolumeReclaimPolicy": "Retain",
			"storageClassName":              persistentClass,
			"local":                         map[string]any{"path": persistentMount},
			"nodeAffinity": map[string]any{"required": map[string]any{"nodeSelectorTerms": []any{
				map[string]any{"matchExpressions": []any{map[string]any{"key": "kubernetes.io/hostname", "operator": "In", "values": []string{"nn-" + s.Token[:12]}}}},
			}}},
		},
	}
	a, e := json.MarshalIndent(sc, "", "  ")
	if e != nil {
		return nil, nil, e
	}
	b, e := json.MarshalIndent(pv, "", "  ")
	if e != nil {
		return nil, nil, e
	}
	return append(a, '\n'), append(b, '\n'), nil
}

// K3s may make its own nested directories readable (the managed data
// ancestor is still 0700). Match existing prepare's ownership/write checks
// while anchoring every traversal and verifying the mount identity.
func persistentManifestDir(parent *os.File, name string) (*os.File, error) {
	f, e := volumeguard.OpenChild(parent, name)
	if e != nil {
		return nil, e
	}
	st, e := volumeguard.Identity(f)
	if e != nil || st.Uid != uint32(os.Getuid()) || st.Mode&07022 != 0 {
		f.Close()
		return nil, errors.New("invalid persistent manifest directory")
	}
	if e = volumeguard.SameMount(parent, f); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}

// Persistent declarations are deterministic and immutable; do not overwrite
// a changed existing manifest (could otherwise change PV reclaim semantics).
func stagePersistentManifests(l *location, s *State) error {
	if !s.Persistent {
		return nil
	}
	a, b, e := persistentManifests(s)
	if e != nil {
		return e
	}
	cluster, data, e := l.credentialDirectories(s, false)
	if e != nil {
		return e
	}
	defer cluster.Close()
	defer data.Close()
	k3s, e := persistentManifestDir(data, "k3s")
	if e != nil {
		return e
	}
	defer k3s.Close()
	server, e := persistentManifestDir(k3s, "server")
	if e != nil {
		return e
	}
	defer server.Close()
	manifests, e := persistentManifestDir(server, "manifests")
	if e != nil {
		return e
	}
	defer manifests.Close()
	for _, entry := range []struct {
		name string
		body []byte
	}{{"nixnetes-static-class.yaml", a}, {"nixnetes-static-pv.yaml", b}} {
		old, e := privateReadAt(manifests, entry.name, 16384)
		if e == nil {
			if !bytes.Equal(old, entry.body) {
				return errors.New("persistent declaration changed; retain for inspection")
			}
			continue
		}
		if !errors.Is(e, os.ErrNotExist) {
			return e
		}
		if e = privateWriteAt(manifests, entry.name, entry.body); e != nil {
			return e
		}
	}
	return nil
}

// Observe only the exact static declarations with the existing redacted,
// certificate-only loopback API transport. No privilege addition or mutation.
// Existence/spec verification and read-only reciprocal Bound claim identity
// are not workload authorization or proof that a PVC can bind or persist.
func persistentReady(ctx context.Context, l *location, s *State) (bool, error) {
	if !s.Persistent {
		return true, nil
	}
	if e := verifyPersistentVolume(l, s); e != nil {
		return false, &localReadinessFailure{"persistent volume root identity unavailable"}
	}
	cluster, data, e := l.credentialDirectories(s, false)
	if e != nil {
		return false, &localReadinessFailure{"persistent cluster credentials unavailable"}
	}
	defer cluster.Close()
	data.Close()
	admin, e := privateReadAt(cluster, "kubeconfig.json", 262144)
	if e != nil {
		return false, &localReadinessFailure{"persistent cluster credentials unavailable"}
	}
	h, e := newLearnerHTTP(admin, s.APIPort, "")
	if e != nil {
		return false, &localReadinessFailure{"persistent cluster transport unavailable"}
	}
	a, b, e := persistentManifests(s)
	if e != nil {
		return false, e
	}
	for _, x := range []struct {
		path string
		want []byte
		pv   bool
	}{
		{"/apis/storage.k8s.io/v1/storageclasses/" + persistentClass, a, false},
		{"/api/v1/persistentvolumes/" + persistentPV, b, true},
	} {
		status, body, e := h.requestStatus(ctx, "GET", x.path, "application/json", nil)
		if e != nil || status == 404 || status == 429 || status >= 500 {
			return false, nil
		}
		if status != 200 {
			return false, &localReadinessFailure{"static volume declaration readback refused; retain data for inspection"}
		}
		if issue := persistentDeclarationIssue(body, x.want, x.pv); issue != "" {
			return false, &localReadinessFailure{issue}
		}
		if x.pv {
			binding, ready, issue := persistentBindingState(body)
			if issue != "" {
				return false, &localReadinessFailure{issue}
			}
			if !ready {
				return false, nil
			}
			if binding != nil {
				path := "/api/v1/namespaces/" + binding.namespace + "/persistentvolumeclaims/" + binding.name
				status, body, e := h.requestStatus(ctx, "GET", path, "application/json", nil)
				if e != nil || status == 404 || status == 429 || status >= 500 {
					return false, nil
				}
				if status != 200 {
					return false, &localReadinessFailure{persistentBindingMismatch}
				}
				ready, issue = persistentClaimState(body, *binding)
				if issue != "" {
					return false, &localReadinessFailure{issue}
				}
				if !ready {
					return false, nil
				}
			}
		}
	}
	return !contextExpired(ctx), nil
}

// validatePersistentDeclaration remains the exact-profile predicate. The
// corresponding reason is fixed vocabulary: never print an untrusted API
// body, object value, claim identity or credential in a diagnostic.
func validatePersistentDeclaration(body, want []byte, pv bool) bool {
	return persistentDeclarationIssue(body, want, pv) == ""
}

func persistentDeclarationIssue(body, want []byte, pv bool) string {
	kind := "StorageClass"
	if pv {
		kind = "PersistentVolume"
	}
	mismatch := "static " + kind + " declaration differs from exact profile; retain data for inspection"
	var actual, expected map[string]any
	if json.Unmarshal(body, &actual) != nil || json.Unmarshal(want, &expected) != nil {
		return mismatch
	}
	if actual["apiVersion"] != expected["apiVersion"] || actual["kind"] != expected["kind"] {
		return mismatch
	}
	meta, ok := actual["metadata"].(map[string]any)
	if !ok {
		return mismatch
	}
	expMeta, ok := expected["metadata"].(map[string]any)
	if !ok {
		return mismatch
	}
	uid, ok := meta["uid"].(string)
	if !ok || uid == "" || meta["name"] != expMeta["name"] {
		return mismatch
	}
	if meta["deletionTimestamp"] != nil {
		return "static " + kind + " deletion is incomplete; retain data for inspection; no automatic repair"
	}
	if pv {
		spec, ok := actual["spec"].(map[string]any)
		if !ok {
			return mismatch
		}
		// Controller adds claimRef independently; never reset an existing bound
		// claim or recycle a released volume through this readiness probe.
		delete(spec, "claimRef")
		if !reflect.DeepEqual(spec, expected["spec"]) {
			return mismatch
		}
		return ""
	}
	annotations, _ := meta["annotations"].(map[string]any)
	for _, key := range []string{"storageclass.kubernetes.io/is-default-class", "storageclass.beta.kubernetes.io/is-default-class"} {
		if annotations[key] != nil && annotations[key] != "false" {
			return "static StorageClass default annotation differs from exact nondefault profile; retain data for inspection; no automatic repair"
		}
	}
	for _, key := range []string{"provisioner", "reclaimPolicy", "volumeBindingMode", "allowVolumeExpansion"} {
		if !reflect.DeepEqual(actual[key], expected[key]) {
			return mismatch
		}
	}
	// No parameters, mount options or topology constraints should be
	// admitted/added for the static no-provisioner class.
	for _, key := range []string{"parameters", "mountOptions", "allowedTopologies"} {
		if v, exists := actual[key]; exists && v != nil {
			switch typed := v.(type) {
			case map[string]any:
				if len(typed) != 0 {
					return mismatch
				}
			case []any:
				if len(typed) != 0 {
					return mismatch
				}
			default:
				return mismatch
			}
		}
	}
	return ""
}

// Readiness remains a declaration check, with reciprocal identity verification
// if the controller reports a Bound PV. It never authorizes a workload or
// guarantees single-writer fencing. All diagnostic strings are fixed.
const persistentBindingMismatch = "static PersistentVolume claim binding differs from reciprocal claim identity; retain data for inspection"
const persistentBindingTerminal = "static PersistentVolume is released or failed; retain data for inspection; no automatic repair"

type persistentBinding struct {
	name, namespace, uid string
}

var persistentDNSLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

func persistentClaimName(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) > 63 || !persistentDNSLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// The PV's declaration has already been checked; return a binding to verify,
// readiness to continue, or a fixed local failure. Unbound Pending/Available
// transitions must not be mistaken for a verified Bound claim.
func persistentBindingState(body []byte) (*persistentBinding, bool, string) {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return nil, false, persistentBindingMismatch
	}
	spec, ok := m["spec"].(map[string]any)
	if !ok {
		return nil, false, persistentBindingMismatch
	}
	status, statusOK := m["status"].(map[string]any)
	phase, phaseOK := status["phase"].(string)
	if (m["status"] != nil && !statusOK) || (status["phase"] != nil && !phaseOK) {
		return nil, false, persistentBindingMismatch
	}
	if phase == "Released" || phase == "Failed" {
		return nil, false, persistentBindingTerminal
	}
	if phase != "" && phase != "Pending" && phase != "Available" && phase != "Bound" {
		return nil, false, persistentBindingMismatch
	}
	if spec["claimRef"] == nil {
		switch phase {
		case "Available":
			return nil, true, ""
		case "Bound":
			return nil, false, persistentBindingMismatch
		default:
			return nil, false, ""
		}
	}
	ref, ok := spec["claimRef"].(map[string]any)
	if !ok {
		return nil, false, persistentBindingMismatch
	}
	name, _ := ref["name"].(string)
	namespace, _ := ref["namespace"].(string)
	uid, uidString := ref["uid"].(string)
	if !persistentClaimName(name) || len(namespace) > 63 || !persistentDNSLabel.MatchString(namespace) ||
		(ref["uid"] != nil && !uidString) || len(uid) > 128 ||
		(ref["kind"] != nil && ref["kind"] != "PersistentVolumeClaim") ||
		(ref["apiVersion"] != nil && ref["apiVersion"] != "v1") {
		return nil, false, persistentBindingMismatch
	}
	if phase != "Bound" {
		// Pre-binding may legitimately precede a UID; wait for the controller.
		return nil, false, ""
	}
	if uid == "" {
		return nil, false, persistentBindingMismatch
	}
	return &persistentBinding{name, namespace, uid}, true, ""
}

func persistentClaimState(body []byte, want persistentBinding) (bool, string) {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil || m["apiVersion"] != "v1" || m["kind"] != "PersistentVolumeClaim" {
		return false, persistentBindingMismatch
	}
	meta, ok := m["metadata"].(map[string]any)
	if !ok || meta["name"] != want.name || meta["namespace"] != want.namespace || meta["uid"] != want.uid || meta["deletionTimestamp"] != nil {
		return false, persistentBindingMismatch
	}
	spec, ok := m["spec"].(map[string]any)
	if !ok || spec["storageClassName"] != persistentClass || spec["volumeName"] != persistentPV ||
		spec["volumeMode"] != "Filesystem" || !reflect.DeepEqual(spec["accessModes"], []any{"ReadWriteOnce"}) {
		return false, persistentBindingMismatch
	}
	status, statusOK := m["status"].(map[string]any)
	if m["status"] != nil && !statusOK {
		return false, persistentBindingMismatch
	}
	switch status["phase"] {
	case "Bound":
		return true, ""
	case "Pending", nil, "":
		return false, ""
	default:
		return false, persistentBindingMismatch
	}
}
