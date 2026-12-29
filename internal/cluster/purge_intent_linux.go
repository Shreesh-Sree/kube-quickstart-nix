//go:build linux

package cluster

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/AlgoQX/nixnetes/internal/volumeguard"
)

const purgeIntentName = ".nixnetes-purge-intent"

var errPendingPurge = errors.New("persistent purge pending or uninspectable; no lifecycle mutation permitted; inspect manually")

// The root-wide lock permits only one live lifecycle operation. A fixed
// refusal-only slot records the cluster, but blocks the entire root while
// any matching, malformed, foreign or incomplete entry exists. Never parse
// persisted intent to authorize mutation or infer successful cleanup.
func refusePendingPurge(root *os.File) error {
	fd, e := syscall.Openat(int(root.Fd()), purgeIntentName, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e == nil {
		syscall.Close(fd)
	}
	if errors.Is(e, syscall.ENOENT) {
		return nil
	}
	return errPendingPurge
}

// Optional early check so a pending root refuses before up runs even its
// namespace preflight. The authoritative check is repeated under flock
// using the retained root descriptor before any cluster creation.
func refusePendingPurgeAtPath(root string) error {
	d, e := openPrivateDirectory(root)
	if errors.Is(e, syscall.ENOENT) {
		return nil
	}
	if e != nil {
		return e
	}
	defer d.Close()
	return refusePendingPurge(d)
}

type purgeIntentRecord struct {
	Schema                                       int
	Nonce                                        string
	Name, Token, Invocation, CGroup, Mapping     string
	RootDev, RootInode, ClusterDev, ClusterInode uint64
	DataDev, DataInode, VolumeDev, VolumeInode   uint64
	APIPort, DemoPort                            int
}

type persistentPurgeIntent struct {
	l           *location
	cluster     *os.File
	record      purgeIntentRecord
	marker      syscall.Stat_t
	body        []byte
	dataRemoved bool
}

func (p *persistentPurgeIntent) close() {
	if p.l.activePurgeIntent == p {
		p.l.activePurgeIntent = nil
	}
	p.cluster.Close()
}

func samePrivateDirectory(a, b *os.File) error {
	x, e := privateDirIdentity(a)
	if e != nil {
		return e
	}
	y, e := privateDirIdentity(b)
	if e != nil {
		return e
	}
	if x.Dev != y.Dev || x.Ino != y.Ino {
		return errors.New("managed purge directory changed")
	}
	return volumeguard.SameMount(a, b)
}

func (p *persistentPurgeIntent) verifyRoot() error {
	now, e := openPrivateDirectory(p.l.root)
	if e != nil {
		return e
	}
	defer now.Close()
	return samePrivateDirectory(p.l.rootDir, now)
}
func (p *persistentPurgeIntent) verifyCluster() error {
	if e := p.verifyRoot(); e != nil {
		return e
	}
	now, e := openPrivateChild(p.l.rootDir, p.record.Name, false)
	if e != nil {
		return e
	}
	defer now.Close()
	return samePrivateDirectory(p.cluster, now)
}

// Caller holds root-wide flock and has stopped the recorded exact unit,
// checked selected listeners and the complete metadata/data preflight.
func beginPersistentPurgeIntent(l *location, s *State) (*persistentPurgeIntent, error) {
	if !s.Persistent || s.Schema != persistentSchema || !validName.MatchString(s.Name) || s.Name != l.name || !validToken.MatchString(s.Token) || l.rootDir == nil || l.lock == nil {
		return nil, errors.New("invalid persistent purge identity")
	}
	cluster, e := openPrivateChild(l.rootDir, l.name, false)
	if e != nil {
		return nil, e
	}
	p := &persistentPurgeIntent{l: l, cluster: cluster, record: purgeIntentRecord{Name: s.Name}}
	fail := func(e error) (*persistentPurgeIntent, error) { p.close(); return nil, e }
	if e = p.verifyCluster(); e != nil {
		return fail(e)
	}
	rootID, e := privateDirIdentity(l.rootDir)
	if e != nil {
		return fail(e)
	}
	clusterID, e := privateDirIdentity(cluster)
	if e != nil {
		return fail(e)
	}
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return fail(e)
	}
	p.record = purgeIntentRecord{Schema: 1, Nonce: hex.EncodeToString(nonce[:]), Name: s.Name, Token: s.Token, Invocation: s.ServerInvocation, CGroup: s.ServerCGroup, Mapping: s.MappingDigest, RootDev: uint64(rootID.Dev), RootInode: rootID.Ino, ClusterDev: uint64(clusterID.Dev), ClusterInode: clusterID.Ino, DataDev: s.DataDev, DataInode: s.DataInode, VolumeDev: s.PersistentDev, VolumeInode: s.PersistentInode, APIPort: s.APIPort, DemoPort: s.DemoPort}
	p.body, e = json.Marshal(p.record)
	if e != nil {
		return fail(e)
	}
	if len(p.body) > 4096 {
		return fail(errors.New("persistent purge intent too large"))
	}
	fd, e := syscall.Openat(int(l.rootDir.Fd()), purgeIntentName, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if e != nil {
		return fail(errPendingPurge)
	}
	// From the first successful creation onward, leave the entry even
	// when writing or fsync fails. A partial marker is also a refusal.
	f := os.NewFile(uintptr(fd), purgeIntentName)
	if e = syscall.Fstat(fd, &p.marker); e == nil {
		if p.marker.Mode&syscall.S_IFMT != syscall.S_IFREG || p.marker.Mode&07777 != 0600 || p.marker.Uid != uint32(os.Getuid()) || p.marker.Nlink != 1 {
			e = errors.New("invalid purge intent file")
		}
	}
	if e == nil {
		_, e = f.Write(p.body)
	}
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e == nil {
		e = closeErr
	}
	if e != nil {
		return fail(e)
	}
	if e = l.rootDir.Sync(); e != nil {
		return fail(e)
	}
	if e = p.verifyCluster(); e != nil {
		return fail(e)
	}
	l.activePurgeIntent = p
	return p, nil
}

func absentChild(parent *os.File, name string) error {
	fd, e := syscall.Openat(int(parent.Fd()), name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e == nil {
		syscall.Close(fd)
	}
	if !errors.Is(e, syscall.ENOENT) {
		return errors.New("purge target not positively absent")
	}
	return nil
}

// Only after successful synchronous direct cleanup reaping; this does not
// assert that unrelated copies, backups or credentials have disappeared.
func (p *persistentPurgeIntent) confirmDataRemoved() error {
	if e := p.verifyCluster(); e != nil {
		return e
	}
	if e := absentChild(p.cluster, "data"); e != nil {
		return e
	}
	if e := p.cluster.Sync(); e != nil {
		return e
	}
	p.dataRemoved = true
	return nil
}

func (p *persistentPurgeIntent) verifyMarker() error {
	f, e := privateOpenAt(p.l.rootDir, purgeIntentName)
	if e != nil {
		return e
	}
	defer f.Close()
	var current syscall.Stat_t
	if e = syscall.Fstat(int(f.Fd()), &current); e != nil {
		return e
	}
	if current.Dev != p.marker.Dev || current.Ino != p.marker.Ino {
		return errors.New("purge intent changed")
	}
	b, e := privateReadAt(p.l.rootDir, purgeIntentName, 4096)
	if e != nil {
		return e
	}
	if !bytes.Equal(b, p.body) {
		return errors.New("purge intent bytes changed")
	}
	return nil
}
func (p *persistentPurgeIntent) finalize() error {
	if !p.dataRemoved {
		return errors.New("data removal not confirmed")
	}
	if e := p.verifyCluster(); e != nil {
		return e
	}
	if e := p.verifyMarker(); e != nil {
		return e
	}
	if e := absentChild(p.cluster, "data"); e != nil {
		return e
	}
	// No recovered receipt can reach here; this is the same in-memory
	// invocation. All entries were preflighted under the flock.
	raw, e := privateReadAt(p.cluster, "state.json", 16384)
	if e != nil {
		return e
	}
	var s State
	if e = json.Unmarshal(raw, &s); e != nil || s.Token != p.record.Token || s.Name != p.record.Name || s.Schema != persistentSchema || !s.Persistent ||
		s.DataDev != p.record.DataDev || s.DataInode != p.record.DataInode || s.PersistentDev != p.record.VolumeDev || s.PersistentInode != p.record.VolumeInode ||
		s.MappingDigest != p.record.Mapping || s.APIPort != p.record.APIPort || s.DemoPort != p.record.DemoPort ||
		(s.ServerInvocation != "" || s.ServerCGroup != "") {
		return errors.New("persistent purge metadata identity changed")
	}
	if e = preflightPurgeMetadata(p.l, &s, false, false); e != nil {
		return e
	}
	for _, name := range []string{"server.log", ".nixnetes-data-owner", "state.json"} {
		if e = privateUnlinkAt(p.cluster, name); e != nil {
			return e
		}
	}
	if e = p.cluster.Sync(); e != nil {
		return e
	}
	if e = p.verifyCluster(); e != nil {
		return e
	}
	// Resolve only the final child name relative to our retained root
	// descriptor. procfd failure is a refusal; never fall back to l.dir.
	childPath := filepath.Join("/proc/self/fd", strconv.FormatUint(uint64(p.l.rootDir.Fd()), 10), p.record.Name)
	if e = os.Remove(childPath); e != nil {
		return e
	}
	if e = absentChild(p.l.rootDir, p.record.Name); e != nil {
		return e
	}
	if e = p.l.rootDir.Sync(); e != nil {
		return e
	}
	if e = p.verifyRoot(); e != nil {
		return e
	}
	if e = p.verifyMarker(); e != nil {
		return e
	}
	if e = syscall.Unlinkat(int(p.l.rootDir.Fd()), purgeIntentName); e != nil {
		return e
	}
	if e = p.l.rootDir.Sync(); e != nil {
		return fmt.Errorf("purge complete but intent clearance durability unconfirmed: %w", e)
	}
	return nil
}
