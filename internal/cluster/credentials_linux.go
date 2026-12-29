//go:build linux

package cluster

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

// Open every component relative to its already-open parent; no symlink
// component can redirect the final directory descriptor.
func openPrivateDirectory(path string) (*os.File, error) {
	return openPrivateDirectoryMode(path, false)
}

// Missing components are created relative to the already opened parent,
// never via MkdirAll on an untrusted path. Existing ancestors need not
// be private, but every opened component must be a directory, not a link.
func openPrivateDirectoryMode(path string, create bool) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("invalid managed directory path")
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		flags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
		next, e := syscall.Openat(fd, part, flags, 0)
		created := false
		if create && errors.Is(e, os.ErrNotExist) {
			mkdirErr := syscall.Mkdirat(fd, part, 0700)
			if mkdirErr != nil && !errors.Is(mkdirErr, os.ErrExist) {
				syscall.Close(fd)
				return nil, mkdirErr
			}
			// A competing creator may have won, but its entry must still
			// pass no-follow and private ownership checks.
			created = true
			next, e = syscall.Openat(fd, part, flags, 0)
		}
		syscall.Close(fd)
		if e != nil {
			return nil, e
		}
		if created {
			var st syscall.Stat_t
			if e = syscall.Fstat(next, &st); e != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR || st.Mode&07777 != 0700 || st.Uid != uint32(os.Getuid()) {
				syscall.Close(next)
				return nil, errors.New("new managed directory must be owned, mode 0700")
			}
		}
		fd = next
	}
	f := os.NewFile(uintptr(fd), path)
	if _, err = privateDirIdentity(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func ensurePrivateChild(parent *os.File, name string) (*os.File, error) {
	return openPrivateChild(parent, name, true)
}

func openPrivateChild(parent *os.File, name string, create bool) (*os.File, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') {
		return nil, errors.New("invalid child directory")
	}
	if create {
		if e := syscall.Mkdirat(int(parent.Fd()), name, 0700); e != nil && !errors.Is(e, os.ErrExist) {
			return nil, e
		}
	}
	fd, e := syscall.Openat(int(parent.Fd()), name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), name)
	if _, e = privateDirIdentity(f); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}

func privateDirIdentity(f *os.File) (syscall.Stat_t, error) {
	var st syscall.Stat_t
	err := syscall.Fstat(int(f.Fd()), &st)
	if err != nil {
		return st, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR || st.Mode&07777 != 0700 || st.Uid != uint32(os.Getuid()) {
		return st, errors.New("managed directory must be owned, mode 0700")
	}
	return st, nil
}

func privateOpenAt(d *os.File, name string) (*os.File, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') {
		return nil, errors.New("invalid relative file")
	}
	fd, e := syscall.Openat(int(d.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), name)
	var st syscall.Stat_t
	if e = syscall.Fstat(fd, &st); e != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Mode&07777 != 0600 || st.Uid != uint32(os.Getuid()) || st.Nlink != 1 {
		f.Close()
		return nil, errors.New("managed credential/marker must be a single-link owned 0600 regular file")
	}
	return f, nil
}

func privateReadAt(d *os.File, name string, max int64) ([]byte, error) {
	f, e := privateOpenAt(d, name)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil {
		return nil, e
	}
	if int64(len(b)) > max {
		return nil, errors.New("managed file too large")
	}
	return b, nil
}

func privateUnlinkAt(d *os.File, name string) error {
	f, e := privateOpenAt(d, name)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	f.Close()
	// Even if the final entry changes after validation, unlinkat does not
	// follow a symlink or resolve a different parent path.
	if e = syscall.Unlinkat(int(d.Fd()), name); errors.Is(e, os.ErrNotExist) {
		return nil
	}
	return e
}

func privateWriteAt(d *os.File, name string, b []byte) error {
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return e
	}
	tmp := ".nixnetes-" + hex.EncodeToString(nonce[:])
	fd, e := syscall.Openat(int(d.Fd()), tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	defer syscall.Unlinkat(int(d.Fd()), tmp)
	f := os.NewFile(uintptr(fd), tmp)
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e == nil {
		e = closeErr
	}
	if e != nil {
		return e
	}
	// Never replace a malformed existing entry, even though rename itself
	// would not follow a destination symlink.
	old, e := privateOpenAt(d, name)
	if e == nil {
		old.Close()
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	return syscall.Renameat(int(d.Fd()), tmp, int(d.Fd()), name)
}

// Called with the lifecycle lock. Validate marker and recorded data inode
// before opening credentials. The returned descriptors anchor all sensitive
// nested file operations. No path-based access to data/kubeconfig.
func (l *location) credentialDirectories(s *State, allowMissing bool) (*os.File, *os.File, error) {
	cluster, e := openPrivateDirectory(l.dir)
	if e != nil {
		return nil, nil, e
	}
	fail := func(err error) (*os.File, *os.File, error) { cluster.Close(); return nil, nil, err }
	fd, e := syscall.Openat(int(cluster.Fd()), "data", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if errors.Is(e, os.ErrNotExist) && allowMissing {
		// Pre-prepare failure legitimately has no marker; after recorded
		// data was removed, only matching retained metadata permits cleanup.
		if s.DataInode == 0 {
			_, markerErr := privateReadAt(cluster, ".nixnetes-data-owner", 128)
			if !errors.Is(markerErr, os.ErrNotExist) {
				return fail(errors.New("unrecorded missing data with ownership marker"))
			}
		} else {
			marker, markerErr := privateReadAt(cluster, ".nixnetes-data-owner", 128)
			if markerErr != nil || strings.TrimSpace(string(marker)) != s.Token {
				return fail(errors.New("missing data with mismatched ownership marker"))
			}
		}
		return cluster, nil, nil
	}
	if e != nil {
		return fail(fmt.Errorf("managed data unavailable or linked: %w", e))
	}
	data := os.NewFile(uintptr(fd), "data")
	bad := func(err error) (*os.File, *os.File, error) { data.Close(); return fail(err) }
	st, e := privateDirIdentity(data)
	if e != nil {
		return bad(e)
	}
	if e = verifyRecordedDataIdentity(s, uint64(st.Dev), st.Ino); e != nil {
		return bad(e)
	}
	marker, e := privateReadAt(cluster, ".nixnetes-data-owner", 128)
	if e != nil || strings.TrimSpace(string(marker)) != s.Token {
		return bad(errors.New("managed data ownership marker missing/mismatched"))
	}
	mounts, e := os.ReadFile("/proc/self/mountinfo")
	if e != nil {
		return bad(e)
	}
	if mountInside(string(mounts), l.path("data")) {
		return bad(errors.New("mount within managed data; refusing credential access"))
	}
	return cluster, data, nil
}

// privateWriteAt uses a 32-hex nonce. The legacy writePrivate uses
// os.CreateTemp(".nixnetes-"), whose supported Go implementation appends
// a canonical decimal uint32. Both can contain private state or credentials.
// Name recognition proves neither provenance nor safe deletion: retain
// matching entries unopened, including unsafe links or special files.
var interruptedPrivateStageName = regexp.MustCompile(`^\.nixnetes-[0-9a-f]{32}$`)

func isInterruptedPrivateStage(name string) bool {
	if interruptedPrivateStageName.MatchString(name) {
		return true
	}
	numeric, ok := strings.CutPrefix(name, ".nixnetes-")
	if !ok || len(numeric) == 0 || len(numeric) > 10 {
		return false
	}
	n, err := strconv.ParseUint(numeric, 10, 32)
	return err == nil && strconv.FormatUint(n, 10) == numeric
}

var errInterruptedPrivateStage = errors.New("interrupted private write stage may contain credential or state data; retained unopened; manual inspection required (not revoked)")
var errPrivateStageInventory = errors.New("private stage inventory incomplete; credential or state stages may remain; retain for inspection (not revoked)")

// The inventory is already descriptor-relative and bounded. Match exact
// names only; neither stat nor open the entry (including a link, FIFO,
// or replacement). Do not echo the name or any unknown contents.
func checkInterruptedPrivateStages(names []string, readErr error) error {
	if readErr != nil && readErr != io.EOF {
		return errPrivateStageInventory
	}
	for _, name := range names {
		if isInterruptedPrivateStage(name) {
			return errInterruptedPrivateStage
		}
	}
	if len(names) > 128 {
		return errPrivateStageInventory
	}
	return nil
}

// A missing state.json is not evidence that an interrupted first state
// write (or other ownership metadata) does not exist. Called only under the
// retained lifecycle lock after l.read returned ENOENT. Never adopt an
// unrecorded generation or open any orphaned stage payload.
func reportAbsentDown(l *location, out io.Writer, message string) error {
	if l.rootDir == nil || l.lock == nil {
		return errors.New("missing state identity unverified; retain private metadata")
	}
	root, err := openPrivateDirectory(l.root)
	if err != nil {
		return errors.New("missing state root identity unverified; retain private metadata")
	}
	defer root.Close()
	if err = samePrivateDirectory(l.rootDir, root); err != nil {
		return errors.New("missing state root identity unverified; retain private metadata")
	}
	cluster, err := openPrivateChild(l.rootDir, l.name, false)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(out, message)
		return nil
	}
	if err != nil {
		return errors.New("missing state directory identity unverified; retain private metadata")
	}
	defer cluster.Close()
	names, err := cluster.Readdirnames(129)
	if err = checkInterruptedPrivateStages(names, err); err != nil {
		return fmt.Errorf("recorded state absent; ownership unverified; no stop or cleanup attempted: %w", err)
	}
	if len(names) != 0 {
		return errors.New("recorded state absent but directory is nonempty; ownership unverified; no stop or cleanup attempted; private metadata retained")
	}
	fmt.Fprintln(out, message)
	return nil
}

// preflightCredentialCleanup checks exactly the same paths as cleanup without
// unlinking any file. Down uses it before committing the stopped metadata.
func (l *location) preflightCredentialCleanup(s *State, allowMissing bool) error {
	return l.credentialCleanup(s, allowMissing, false)
}

func (l *location) removeCredentials(s *State, allowMissing bool) error {
	return l.credentialCleanup(s, allowMissing, true)
}

func (l *location) credentialCleanup(s *State, allowMissing, remove bool) error {
	operation := privateUnlinkAt
	if !remove {
		operation = func(dir *os.File, name string) error {
			f, err := privateOpenAt(dir, name)
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			return f.Close()
		}
	}
	cluster, data, e := l.credentialDirectories(s, allowMissing)
	if e != nil {
		return e
	}
	defer cluster.Close()
	if data != nil {
		defer data.Close()
	}
	// Enumerate before any credential mutation, including preflight and
	// post-commit cleanup. Reuse this bounded inventory for learner stages.
	entries, readErr := cluster.Readdirnames(129)
	if e = checkInterruptedPrivateStages(entries, readErr); e != nil {
		return e
	}
	if data != nil {
		if e = operation(data, "kubeconfig"); e != nil {
			return e
		}
	}
	if s.Learner {
		if e = operation(cluster, learnerCredentialName); e != nil {
			return e
		}
		pattern := regexp.MustCompile(`^\.learner-stage-[0-9a-f]{32}$`)
		for _, n := range entries {
			if pattern.MatchString(n) {
				if e = operation(cluster, n); e != nil {
					return e
				}
			}
		}
	}
	return operation(cluster, "kubeconfig.json")
}
