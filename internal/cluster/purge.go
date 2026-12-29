//go:build linux

package cluster

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// Hash only the current user's subordinate-ID map; never persist the raw ranges.
func mappingDigest() (string, error) {
	u, e := user.Current()
	if e != nil {
		return "", e
	}
	h := sha256.New()
	fmt.Fprintf(h, "%s:%s\n", u.Uid, u.Gid)
	for _, p := range []string{"/etc/subuid", "/etc/subgid"} {
		b, e := os.ReadFile(p)
		if e != nil {
			return "", e
		}
		found := false
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Split(line, ":")
			if len(f) == 3 && (f[0] == u.Username || f[0] == u.Uid) {
				fmt.Fprintf(h, "%s:%s\n", p, line)
				found = true
			}
		}
		if !found {
			return "", errors.New("subordinate mapping unavailable")
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func dataIdentity(l *location) (uint64, uint64, error) {
	path := l.path("data")
	canonical, e := filepath.EvalSymlinks(path)
	if e != nil {
		return 0, 0, e
	}
	if canonical != filepath.Clean(path) {
		return 0, 0, errors.New("non-canonical or symlink data path")
	}
	if e = secureDir(path, false); e != nil {
		return 0, 0, e
	}
	st, e := os.Lstat(path)
	if e != nil {
		return 0, 0, e
	}
	x := st.Sys().(*syscall.Stat_t)
	return uint64(x.Dev), x.Ino, nil
}
func mountInside(raw, target string) bool {
	target = filepath.Clean(target)
	dec := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		p := dec.Replace(f[4])
		if p == target || strings.HasPrefix(p, target+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// Device numbers are runtime identities, not persistent filesystem IDs.
// A remount/reboot can change a legitimate device number, but a replacement
// can do so as well. Existing state has no prior durable identity proof;
// never rewrite it or treat a matching inode/token as authorization.
func verifyRecordedDataIdentity(s *State, dev, ino uint64) error {
	if s.DataInode == 0 || s.MappingDigest == "" {
		return errors.New("managed data ownership record incomplete; retain state for inspection")
	}
	if ino != s.DataInode {
		return errors.New("managed data inode changed; retain state for inspection")
	}
	if dev != s.DataDev {
		return errors.New("managed data device identity changed (remount/reboot or replacement unproven); retain state; no automatic rebind")
	}
	return nil
}

func verifyData(l *location, s *State, digest string) error {
	if s.DataInode == 0 || s.MappingDigest == "" || s.MappingDigest != digest {
		return errors.New("managed data identity or subordinate mapping not proven")
	}
	marker, e := secureRead(l.path(".nixnetes-data-owner"), 128)
	if e != nil || strings.TrimSpace(string(marker)) != s.Token {
		return errors.New("managed data ownership marker missing/mismatched")
	}
	dev, ino, e := dataIdentity(l)
	if e != nil {
		return e
	}
	if e = verifyRecordedDataIdentity(s, dev, ino); e != nil {
		return e
	}
	b, e := os.ReadFile("/proc/self/mountinfo")
	if e != nil {
		return e
	}
	if mountInside(string(b), l.path("data")) {
		return errors.New("mount within managed data; refusing deletion")
	}
	return nil
}

// Caller holds the root-wide lifecycle lock.
func recordData(l *location, s *State, digest string) error {
	if s.DataInode != 0 {
		return verifyData(l, s, digest)
	}
	if e := secureDir(l.path("data"), true); e != nil {
		return e
	}
	entries, e := os.ReadDir(l.path("data"))
	if e != nil {
		return e
	}
	if len(entries) != 0 {
		return errors.New("unowned nonempty data directory")
	}
	dev, ino, e := dataIdentity(l)
	if e != nil {
		return e
	}
	if e = writePrivate(l.path(".nixnetes-data-owner"), []byte(s.Token+"\n")); e != nil {
		return e
	}
	s.DataDev = dev
	s.DataInode = ino
	s.MappingDigest = digest
	return l.save(s)
}

// The persistent PostgreSQL root is reserved to schema 6. Reject
// inconsistent state and unrecorded volume paths before either the
// explicit purge preflight or the destructive namespace cleanup.
// No ordinary down or failed-start cleanup calls this guard.
func verifyPersistentPurge(l *location, s *State) error {
	if s.PersistentCreating {
		return errors.New("interrupted persistent volume creation; inspect before purge")
	}
	if s.Schema != persistentSchema && !s.Persistent && s.PersistentInode == 0 && s.PersistentDev == 0 {
		return nil
	}
	if s.Schema != persistentSchema || !s.Persistent {
		return errors.New("inconsistent persistent state; inspect before purge")
	}
	if s.PersistentInode != 0 {
		// A previously recorded root must still be provably identical,
		// including after a partial purge. Never infer deletion from
		// a missing/replaced root.
		return verifyPersistentVolume(l, s)
	}
	if s.PersistentDev != 0 {
		return errors.New("incomplete persistent identity; inspect before purge")
	}
	cluster, data, e := l.credentialDirectories(s, true)
	if e != nil {
		return e
	}
	defer cluster.Close()
	if data == nil {
		return nil
	}
	defer data.Close()
	// A fresh interrupted startup may have created data but not the
	// persistent parent. Only ENOENT under the validated data descriptor
	// proves it is absent. Do not follow or inspect unknown entries.
	fd, e := syscall.Openat(int(data.Fd()), "persistent", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e == nil {
		syscall.Close(fd)
	}
	if !errors.Is(e, os.ErrNotExist) {
		return errors.New("unrecorded persistent path present or uninspectable; inspect before purge")
	}
	return nil
}

var purgeLearnerStageName = regexp.MustCompile(`^\.learner-stage-[0-9a-f]{32}$`)

// Validate the entire cluster top-level inventory before any credential or
// recursive data removal. Repeat after credential cleanup and after managed
// data removal. Unknown or malformed entries are retained rather than
// discovered only after the data tree is gone. This is not crash recovery;
// the existing trust boundary excludes concurrent hostile same-UID changes.
func preflightPurgeMetadata(l *location, s *State, allowData, allowExports bool) error {
	cluster, data, e := l.credentialDirectories(s, true)
	if e != nil {
		return e
	}
	defer cluster.Close()
	if data != nil {
		defer data.Close()
		if !allowData {
			return errors.New("managed data still present; retain metadata")
		}
	}
	names, e := cluster.Readdirnames(129)
	// A generic private write stage is ambiguous (admin export or state).
	// Refuse it before inspecting or removing any metadata target.
	if e = checkInterruptedPrivateStages(names, e); e != nil {
		return e
	}
	for _, name := range names {
		switch {
		case name == "data":
			if !allowData || data == nil {
				return errors.New("unverified data entry; retain metadata")
			}
			continue
		case name == "state.json", name == "server.log", name == ".nixnetes-data-owner":
		case allowExports && name == "kubeconfig.json":
		case allowExports && s.Learner && (name == learnerCredentialName || purgeLearnerStageName.MatchString(name)):
		default:
			return errors.New("unknown state entry; refusing deletion")
		}
		f, err := privateOpenAt(cluster, name)
		if err != nil {
			return fmt.Errorf("malformed purge metadata entry; retain metadata: %w", err)
		}
		if e = f.Close(); e != nil {
			return e
		}
	}
	return nil
}

// Caller has verified both exact service identities stopped and cgroups empty,
// and retains the root-wide lifecycle lock. No shell evaluation is used.
func purgeManagedData(l *location, s *State) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return purgeManagedDataContext(ctx, l, s)
}
func purgeManagedDataContext(parent context.Context, l *location, s *State) error {
	if contextExpired(parent) {
		return context.DeadlineExceeded
	}
	// Recheck immediately before the destructive purge path, including the
	// missing-data shortcut. This also protects direct internal callers.
	if e := verifyPersistentPurge(l, s); e != nil {
		return e
	}
	if e := preflightPurgeMetadata(l, s, true, false); e != nil {
		return fmt.Errorf("purge metadata recheck refused: %w", e)
	}
	if s.Persistent {
		p := l.activePurgeIntent
		if p == nil || p.record.Token != s.Token || p.record.Name != s.Name {
			return errors.New("persistent purge has no live durable intent")
		}
		if e := p.verifyCluster(); e != nil {
			return e
		}
		if e := p.verifyMarker(); e != nil {
			return e
		}
	}
	if _, e := os.Lstat(l.path("data")); errors.Is(e, os.ErrNotExist) {
		return nil
	}
	digest, e := mappingDigest()
	if e != nil {
		return e
	}
	if e = verifyData(l, s, digest); e != nil {
		return e
	}
	unshare, rm := os.Getenv("NIXNETES_UNSHARE"), os.Getenv("NIXNETES_RM")
	for _, p := range []string{unshare, rm} {
		if !isStorePath(p) || syscall.Access(p, 1) != nil {
			return errors.New("pinned namespace cleanup helper missing")
		}
	}
	path, e := helperPath()
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(parent, 60*time.Second)
	defer cancel()
	if contextExpired(ctx) {
		return context.DeadlineExceeded
	}
	// util-linux 2.42.4 synchronously waits for UID/GID mapping
	// helpers, then execs the requested program when --fork is absent.
	// The pinned coreutils rm therefore occupies the original child PID;
	// CommandContext.Run waits/reaps that data-mutating process before
	// the caller can release its lifecycle lock. --kill-child implies
	// --fork and would allow the wrapper to die before rm is reaped.
	args := cleanupArgs(rm, l.path("data"))
	if s.Persistent {
		guard := os.Getenv("NIXNETES_VOLUME_GUARD")
		if !s.mappingRecorded() || !isStorePath(guard) || syscall.Access(guard, 1) != nil {
			return errors.New("persistent cleanup mapping or pinned guard unavailable; retain data")
		}
		mapping, err := expectedPersistentMapping()
		if err != nil {
			return err
		}
		args, err = persistentCleanupArgs(guard, rm, l.path("data"), s, mapping)
		if err != nil {
			return err
		}
	}
	if e = runDirectCleanup(ctx, unshare, args, []string{"PATH=" + path, "LANG=C.UTF-8"}); e != nil {
		return fmt.Errorf("managed namespace cleanup incomplete; retaining ownership metadata: %w", e)
	}
	if _, e = os.Lstat(l.path("data")); !errors.Is(e, os.ErrNotExist) {
		return errors.New("managed data still present; retaining metadata")
	}
	return nil
}

// No fork or kill-child: those flags would create a distinct data mutator.
// The existing map-auto helper subprocesses only write namespace ID maps and
// are synchronously awaited before direct exec on the successful path.
func cleanupArgs(rm, target string) []string {
	return []string{"--user", "--map-root-user", "--map-auto", "--", rm, "--one-file-system", "-rf", "--", target}
}
func runDirectCleanup(ctx context.Context, exe string, args, env []string) error {
	if contextExpired(ctx) {
		return context.DeadlineExceeded
	}
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Env = env
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	// Run includes Wait: on cancellation, do not relinquish the lock until
	// this directly exec'd mutation process has exited. Kernel D-state may
	// delay that exit. Do not guess PIDs or claim cleanup in such a case.
	e := cmd.Run()
	if e != nil {
		return e
	}
	if contextExpired(ctx) {
		return context.DeadlineExceeded
	}
	return nil
}
