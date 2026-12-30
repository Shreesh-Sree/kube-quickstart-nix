//go:build linux && amd64

package cluster

// Research-only atomic credential transaction. The stock runtime has no
// caller. Actual launch/rollback must retain its existing root-wide lock.
import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const learnerCredentialName = "learner-kubeconfig.json"
const learnerExtensionName = "nixnetes.io/learner-credential"

type learnerCredentialMeta struct {
	Generation string    `json:"generation"`
	Expires    time.Time `json:"expires"`
}

func learnerGenerationDigest(g generation) (string, error) {
	addr, e := g.address()
	if e != nil {
		return "", e
	}
	sum := sha256.Sum256([]byte("nixnetes/learner/v1\x00" + addr + "\x00" + g.cgroup))
	return hex.EncodeToString(sum[:]), nil
}

type learnerConfigShape struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Current    string `json:"current-context"`
	Clusters   []struct {
		Name    string
		Cluster kubeCluster
	}
	Users []struct {
		Name string
		User struct {
			Token string `json:"token"`
		}
	}
	Contexts []struct {
		Name    string
		Context struct{ Cluster, User, Namespace string }
	}
}

// Reject duplicate object keys before decoding typed values. JSON field
// matching in encoding/json is case-insensitive; a separate exact-key
// comparison with the reconstructed object below prevents aliases.
func learnerUniqueJSON(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	count := 0
	var value func(int) bool
	value = func(depth int) bool {
		if depth > 16 || count > 256 {
			return false
		}
		count++
		t, e := d.Token()
		if e != nil {
			return false
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return true
		}
		switch delim {
		case '{':
			keys := map[string]bool{}
			for d.More() {
				k, e := d.Token()
				key, ok := k.(string)
				if e != nil || !ok || keys[key] {
					return false
				}
				keys[key] = true
				if !value(depth + 1) {
					return false
				}
			}
			t, e = d.Token()
			return e == nil && t == json.Delim('}')
		case '[':
			for d.More() {
				if !value(depth + 1) {
					return false
				}
			}
			t, e = d.Token()
			return e == nil && t == json.Delim(']')
		default:
			return false
		}
	}
	if !value(0) {
		return false
	}
	_, e := d.Token()
	return e == io.EOF
}
func checkedLearnerConfig(raw []byte, port int) (map[string]any, error) {
	bad := errors.New("learner config refused")
	if len(raw) == 0 || len(raw) > 262144 || !validPort(port) || !learnerUniqueJSON(raw) {
		return nil, bad
	}
	var typed learnerConfigShape
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&typed) != nil || typed.Kind != "Config" || typed.APIVersion != "v1" || typed.Current != "learner" || len(typed.Clusters) != 1 || len(typed.Users) != 1 || len(typed.Contexts) != 1 {
		return nil, bad
	}
	cl, u, c := typed.Clusters[0], typed.Users[0], typed.Contexts[0]
	if cl.Name != "cluster" || cl.Cluster.Server != "https://127.0.0.1:"+strconv.Itoa(port) || u.Name != "learner" || len(u.User.Token) > 16384 || !learnerJWT.MatchString(u.User.Token) || c.Name != "learner" || c.Context.Cluster != "cluster" || c.Context.User != "learner" || c.Context.Namespace != learnerNamespace {
		return nil, bad
	}
	ca, e := base64.StdEncoding.DecodeString(cl.Cluster.CA)
	if e != nil || len(ca) > 65536 || !x509.NewCertPool().AppendCertsFromPEM(ca) {
		return nil, bad
	}
	// Build entirely from checked typed fields. Compare exact key spellings
	// against this independently reconstructed structure, regardless of order.
	checked := map[string]any{"apiVersion": "v1", "kind": "Config", "current-context": "learner",
		"clusters": []any{map[string]any{"name": "cluster", "cluster": map[string]string{"server": cl.Cluster.Server, "certificate-authority-data": cl.Cluster.CA}}},
		"users":    []any{map[string]any{"name": "learner", "user": map[string]string{"token": u.User.Token}}},
		"contexts": []any{map[string]any{"name": "learner", "context": map[string]string{"cluster": "cluster", "user": "learner", "namespace": learnerNamespace}}}}
	var actual map[string]any
	if json.Unmarshal(raw, &actual) != nil {
		return nil, bad
	}
	a, e := json.Marshal(actual)
	b, e2 := json.Marshal(checked)
	if e != nil || e2 != nil || !bytes.Equal(a, b) {
		return nil, bad
	}
	return checked, nil
}
func validateLearnerConfig(raw []byte, port int) error {
	_, e := checkedLearnerConfig(raw, port)
	return e
}
func learnerCredentialBytes(raw []byte, port int, g generation, now, expiry time.Time) ([]byte, error) {
	obj, checkErr := checkedLearnerConfig(raw, port)
	if checkErr != nil || !expiry.After(now) || expiry.Sub(now) > 16*time.Minute {
		return nil, errors.New("learner credential refused")
	}
	digest, e := learnerGenerationDigest(g)
	if e != nil {
		return nil, e
	}
	obj["extensions"] = []any{map[string]any{"name": learnerExtensionName, "extension": map[string]any{"generation": digest, "expires": expiry.UTC()}}}
	return json.MarshalIndent(obj, "", "  ")
}
func readPublishedLearner(d *os.File, port int, g generation, now time.Time) ([]byte, error) {
	b, e := privateReadAt(d, learnerCredentialName, 262144)
	if e != nil {
		return nil, e
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(b, &obj) != nil {
		return nil, errors.New("learner published config invalid")
	}
	var normalized map[string]any
	if json.Unmarshal(b, &normalized) != nil {
		return nil, errors.New("learner published config invalid")
	}
	canon, e := json.MarshalIndent(normalized, "", "  ")
	if e != nil || !bytes.Equal(canon, b) {
		return nil, errors.New("learner config noncanonical")
	}
	var extensions []struct {
		Name      string
		Extension learnerCredentialMeta
	}
	dec := json.NewDecoder(bytes.NewReader(obj["extensions"]))
	dec.DisallowUnknownFields()
	expected, e := learnerGenerationDigest(g)
	if e != nil || dec.Decode(&extensions) != nil || len(extensions) != 1 || extensions[0].Name != learnerExtensionName || extensions[0].Extension.Generation != expected || !extensions[0].Extension.Expires.After(now) || extensions[0].Extension.Expires.Sub(now) > 16*time.Minute {
		return nil, errors.New("learner credential generation or expiry invalid")
	}
	expectedExt := []any{map[string]any{"name": learnerExtensionName, "extension": map[string]any{"generation": expected, "expires": extensions[0].Extension.Expires.UTC()}}}
	var actualExt any
	if json.Unmarshal(obj["extensions"], &actualExt) != nil {
		return nil, errors.New("learner extension invalid")
	}
	actualBytes, e := json.Marshal(actualExt)
	expectedBytes, e2 := json.Marshal(expectedExt)
	if e != nil || e2 != nil || !bytes.Equal(actualBytes, expectedBytes) {
		return nil, errors.New("learner extension keys invalid")
	}
	delete(obj, "extensions")
	raw, e := json.MarshalIndent(obj, "", "  ")
	if e != nil || validateLearnerConfig(raw, port) != nil {
		return nil, errors.New("learner published config refused")
	}
	return b, nil
}

type learnerStaged struct {
	dir        *os.File
	name       string
	dev, ino   uint64
	generation generation
	expiry     time.Time
	published  bool
	rename     func(int, string, string) error
}

func renameLearnerNoReplace(fd int, old, new string) error {
	a, e := syscall.BytePtrFromString(old)
	if e != nil {
		return e
	}
	b, e := syscall.BytePtrFromString(new)
	if e != nil {
		return e
	}
	// x86_64 Linux renameat2, RENAME_NOREPLACE; no compatibility fallback.
	_, _, errno := syscall.Syscall6(316, uintptr(fd), uintptr(unsafe.Pointer(a)), uintptr(fd), uintptr(unsafe.Pointer(b)), 1, 0)
	runtime.KeepAlive(a)
	runtime.KeepAlive(b)
	if errno != 0 {
		return errno
	}
	return nil
}
func stageLearnerCredential(ctx context.Context, d *os.File, raw []byte, port int, g generation, now, expiry time.Time) (*learnerStaged, error) {
	if contextExpired(ctx) {
		return nil, context.Canceled
	}
	if _, e := privateDirIdentity(d); e != nil {
		return nil, e
	}
	// Initial-only publication: never replace any existing config.
	if f, e := privateOpenAt(d, learnerCredentialName); e == nil {
		f.Close()
		return nil, errors.New("learner credential already published")
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	data, e := learnerCredentialBytes(raw, port, g, now, expiry)
	if e != nil {
		return nil, e
	}
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return nil, e
	}
	name := ".learner-stage-" + hex.EncodeToString(nonce[:])
	fd, e := syscall.Openat(int(d.Fd()), name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), name)
	var st syscall.Stat_t
	if e = syscall.Fstat(fd, &st); e == nil {
		var n int
		n, e = f.Write(data)
		if e == nil && n != len(data) {
			e = io.ErrShortWrite
		}
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		syscall.Unlinkat(int(d.Fd()), name)
		return nil, e
	}
	s := &learnerStaged{dir: d, name: name, dev: uint64(st.Dev), ino: st.Ino, generation: g, expiry: expiry, rename: renameLearnerNoReplace}
	if contextExpired(ctx) {
		if e = s.discard(); e != nil {
			return nil, e
		}
		return nil, context.Canceled
	}
	return s, nil
}
func (s *learnerStaged) same(name string) error {
	f, e := privateOpenAt(s.dir, name)
	if e != nil {
		return e
	}
	defer f.Close()
	var st syscall.Stat_t
	if e = syscall.Fstat(int(f.Fd()), &st); e != nil {
		return e
	}
	if uint64(st.Dev) != s.dev || st.Ino != s.ino {
		return errors.New("learner credential inode mismatch")
	}
	return nil
}
func (s *learnerStaged) discard() error {
	name := s.name
	if s.published {
		name = learnerCredentialName
	}
	if e := s.same(name); e != nil {
		return fmt.Errorf("learner credential cleanup unconfirmed: %w", e)
	}
	if e := syscall.Unlinkat(int(s.dir.Fd()), name); e != nil {
		return fmt.Errorf("learner credential cleanup unconfirmed: %w", e)
	}
	if e := s.dir.Sync(); e != nil {
		return fmt.Errorf("learner credential cleanup durability unconfirmed: %w", e)
	}
	return nil
}

// Caller must hold existing root-wide lock and reverify exact unit generation
// and caps immediately before entering. No underlying service action: caller
// invokes existing finishCheckFailure only with its actual allowStop verdict.
func (g *readinessGate) commitLearnerReady(s *learnerStaged, expected generation) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.expireLocked()
	if g.state == readyCommitted {
		// Already committed: never invoke rollback/discard on the live
		// same staged object. A duplicate terminal call cannot revoke it.
		if s.published && s.generation.matches(expected) && expected.known() && s.same(learnerCredentialName) == nil {
			return true, nil
		}
		if !s.published {
			if e := s.discard(); e != nil {
				return false, e
			}
		}
		return false, errors.New("learner terminal result already committed")
	}
	fail := func(cause error) (bool, error) {
		if g.state == waiting {
			g.state = timedOut
		}
		g.cancel()
		if e := s.discard(); e != nil {
			return false, e
		}
		return false, cause
	}
	if g.state != waiting || !s.generation.matches(expected) || !expected.known() || !s.expiry.After(g.now()) {
		return fail(errors.New("learner terminal generation, expiry or cancellation refused"))
	}
	if e := s.same(s.name); e != nil {
		return fail(e)
	}
	if e := s.rename(int(s.dir.Fd()), s.name, learnerCredentialName); e != nil {
		return fail(e)
	}
	s.published = true
	if e := s.same(learnerCredentialName); e != nil {
		return fail(e)
	}
	if e := s.dir.Sync(); e != nil {
		return fail(e)
	}
	g.expireLocked()
	if g.state != waiting || !s.expiry.After(g.now()) {
		return fail(errors.New("learner readiness expired during publication"))
	}
	g.state = readyCommitted
	return true, nil
}

// Nominal server-reported expiry is a local CLI refusal threshold, not
// a promise that copies of the bearer stop authenticating at that instant.
func learnerLocalCutoffFromValidated(raw []byte) (time.Time, error) {
	var meta struct {
		Extensions []struct {
			Name      string
			Extension learnerCredentialMeta
		}
	}
	if json.Unmarshal(raw, &meta) != nil || len(meta.Extensions) != 1 || meta.Extensions[0].Name != learnerExtensionName || meta.Extensions[0].Extension.Expires.IsZero() {
		return time.Time{}, errors.New("learner local cutoff unavailable")
	}
	return meta.Extensions[0].Extension.Expires.UTC(), nil
}
func (l *location) learnerLocalCutoff(s *State) (time.Time, error) {
	if !s.Learner || s.Schema != learnerSchema {
		return time.Time{}, errors.New("not the learner profile")
	}
	cluster, data, e := l.credentialDirectories(s, false)
	if e != nil {
		return time.Time{}, e
	}
	defer cluster.Close()
	defer data.Close()
	raw, e := readPublishedLearner(cluster, s.APIPort, generationOf(l.root, l.name, s), time.Now())
	if e != nil {
		return time.Time{}, e
	}
	return learnerLocalCutoffFromValidated(raw)
}
func (l *location) checkLearnerCredential(s *State) error {
	_, e := l.learnerLocalCutoff(s)
	return e
}
func (l *location) learnerClientArgs(args ...string) []string {
	return append([]string{"--kubeconfig", l.path(learnerCredentialName), "--cache-dir", l.path("data/learner-client-home/cache"), "--request-timeout=5s"}, args...)
}
func validateLearnerClientArgs(args []string) error {
	if len(args) == 0 {
		return errors.New("learner subcommand required")
	}
	switch args[0] {
	case "proxy", "port-forward", "exec", "attach", "debug", "cp":
		return errors.New("learner client subcommand not permitted")
	}
	for _, a := range args {
		for _, f := range []string{"--as", "--as-group", "--as-uid", "--namespace", "-n", "--all-namespaces", "-A"} {
			if a == f || strings.HasPrefix(a, f+"=") {
				return errors.New("learner identity or namespace override refused")
			}
		}
	}
	return nil
}
