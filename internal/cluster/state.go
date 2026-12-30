//go:build linux

package cluster

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
)

const schema = 4
const learnerSchema = 5

var validName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)

type State struct {
	Schema              int        `json:"schema"`
	Learner             bool       `json:"learner,omitempty"`
	Persistent          bool       `json:"persistent,omitempty"`
	PersistentDev       uint64     `json:"persistent_dev,omitempty"`
	PersistentInode     uint64     `json:"persistent_inode,omitempty"`
	PersistentCreating  bool       `json:"persistent_creating,omitempty"`
	PersistentMapDigest string     `json:"persistent_map_digest,omitempty"`
	PersistentMappedUID uint32     `json:"persistent_mapped_uid,omitempty"`
	PersistentMappedGID uint32     `json:"persistent_mapped_gid,omitempty"`
	Name                string     `json:"name"`
	Runtime             string     `json:"runtime"`
	Client              string     `json:"client"`
	Launcher            string     `json:"launcher"`
	Backend             string     `json:"backend"`
	APIPort             int        `json:"api_port"`
	DemoPort            int        `json:"demo_port"`
	Memory              int        `json:"memory_mib"`
	SwapMiB             *int       `json:"swap_mib,omitempty"`
	Cores               int        `json:"cores"`
	PIDLimits           *pidLimits `json:"pid_limits,omitempty"`
	Token               string     `json:"token"`
	ServerInvocation    string     `json:"server_invocation"`
	ServerCGroup        string     `json:"server_cgroup"`
	DataDev             uint64     `json:"data_dev"`
	DataInode           uint64     `json:"data_inode"`
	MappingDigest       string     `json:"mapping_digest"`
}

var validToken = regexp.MustCompile(`^[0-9a-f]{32}$`)

func (s *State) serverUnit() string  { return "nixnetes-" + s.Token + "-server.service" }
func (s *State) description() string { return "Nixnetes managed server " + s.Token }

type location struct {
	root, dir, name   string
	lock              *os.File
	rootDir           *os.File
	activePurgeIntent *persistentPurgeIntent
}

func rootPath(explicit string) (string, error) {
	if explicit != "" {
		if !filepath.IsAbs(explicit) {
			return "", errors.New("--state-dir must be absolute")
		}
		return filepath.Clean(explicit), nil
	}
	root := os.Getenv("XDG_STATE_HOME")
	if root == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		root = filepath.Join(h, ".local", "state")
	}
	if !filepath.IsAbs(root) {
		return "", errors.New("XDG_STATE_HOME must be absolute")
	}
	return filepath.Join(root, "nixnetes"), nil
}

func secureDir(path string, create bool) error {
	f, err := openPrivateDirectoryMode(path, create)
	if err != nil {
		return err
	}
	return f.Close()
}

var errLifecycleBusy = errors.New("another lifecycle command is active")

func openLocation(root, name string, create bool) (*location, error) {
	return openLocationMaybeAbsent(root, name, create, false)
}
func openLocationMaybeAbsent(root, name string, create, allowAbsent bool) (*location, error) {
	if !validName.MatchString(name) {
		return nil, errors.New("name must match [a-z][a-z0-9-]{0,30}")
	}
	if root == "/" || root == "/tmp" || root == "/home" || root == "/var" {
		return nil, errors.New("unsafe state root")
	}
	// Root-wide lock serializes port allocation, create, and deletion. Never delete the lock.
	// Use the same anchored root descriptor for creation, flock, and child.
	rootDir, err := openPrivateDirectoryMode(root, create)
	if err != nil {
		return nil, err
	}
	keepRoot := false
	defer func() {
		if !keepRoot {
			rootDir.Close()
		}
	}()
	// An interrupted persistent purge can outlive its CLI. Checking merely
	// the lock cannot prove that an earlier destructive helper is gone.
	if err = refusePendingPurge(rootDir); err != nil {
		return nil, err
	}
	p := filepath.Join(root, ".lock")
	fd, err := syscall.Openat(int(rootDir.Fd()), ".lock", syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), p)
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		f.Close()
		return nil, errors.New("invalid state lock")
	}
	if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, errLifecycleBusy
		}
		return nil, err
	}
	l := &location{root: root, dir: filepath.Join(root, name), name: name, lock: f, rootDir: rootDir}
	keepRoot = true
	// Recheck after flock: another CLI may have created an intent between
	// our first check and acquiring the lifecycle lock.
	if err = refusePendingPurge(rootDir); err != nil {
		l.close()
		return nil, err
	}
	child, err := openPrivateChild(rootDir, name, create)
	if err != nil {
		if allowAbsent && errors.Is(err, os.ErrNotExist) {
			return l, nil
		}
		l.close()
		return nil, err
	}
	if err = child.Close(); err != nil {
		l.close()
		return nil, err
	}
	return l, nil
}

// Closing only this reference preserves the flock while an inherited
// pinned client descriptor is alive. Explicit LOCK_UN would unlock the
// shared open file description even if a writer still holds it.
func (l *location) close() {
	if l.lock != nil {
		l.lock.Close()
	}
	if l.rootDir != nil {
		l.rootDir.Close()
	}
}
func (l *location) path(s string) string { return filepath.Join(l.dir, s) }

func secureRead(path string, max int64) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) || st.Size() > max {
		return nil, errors.New("invalid private state file")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("state file too large")
	}
	return b, nil
}
func writePrivate(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".nixnetes-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err == nil {
		err = ce
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
func (l *location) read() (*State, error) {
	d, err := openPrivateDirectory(l.dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	b, err := privateReadAt(d, "state.json", 16384)
	if err != nil {
		return nil, err
	}
	var s State
	if err = json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	if !isStorePath(s.Client) || !isStorePath(s.Launcher) {
		return nil, errors.New("unsafe client or launcher outside Nix store; preserve state for inspection and do not run recorded binaries")
	}
	if !((s.Schema == schema && !s.Learner && !s.Persistent) || (s.Schema == learnerSchema && s.Learner && !s.Persistent) || (s.Schema == persistentSchema && s.Persistent && !s.Learner)) || s.Name != l.name || s.Backend != "outer-stock-experimental" || s.Runtime == "" || !validToken.MatchString(s.Token) || (s.ServerInvocation != "" && !validToken.MatchString(s.ServerInvocation)) || !validPort(s.APIPort) || !validPort(s.DemoPort) || s.APIPort == s.DemoPort || s.Memory < 1024 || s.Memory > 16384 || s.Cores < 2 || s.Cores > 16 || (s.SwapMiB != nil && (*s.SwapMiB < 0 || *s.SwapMiB > 4096)) {
		return nil, errors.New("invalid Nixnetes state")
	}
	// Legacy state with no explicit PID budget remains readable only so
	// down/purge can clean the exact owned unit. Up and live reads fail closed.
	if (s.PersistentCreating && (!s.Persistent || s.PersistentInode != 0 || s.PersistentDev != 0 || s.DataInode == 0 || !s.mappingRecorded())) || (!s.Persistent && (s.PersistentInode != 0 || s.PersistentDev != 0)) || (s.PersistentInode == 0 && s.PersistentDev != 0) || (s.PersistentInode != 0 && (s.DataInode == 0 || s.PersistentDev != s.DataDev)) {
		return nil, errors.New("invalid persistent volume identity")
	}
	if (!s.Persistent && !s.mappingEmpty()) || (!s.mappingEmpty() && !s.mappingRecorded()) {
		return nil, errors.New("invalid recorded persistent namespace mapping")
	}
	if s.PIDLimits != nil {
		if e := s.PIDLimits.validate(); e != nil {
			return nil, errors.New("invalid stored PID budget")
		}
	}
	return &s, nil
}
func (l *location) save(s *State) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writePrivate(l.path("state.json"), append(b, '\n'))
}
func validPort(p int) bool { return p >= 1024 && p <= 65535 }
