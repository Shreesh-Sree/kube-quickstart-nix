package durableidentity

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"syscall"
)

// Prototype-only interface. There is intentionally no native syscall backend,
// runtime caller, path opener, enrollment writer, or migration function.
// Implementations must obtain every fact from the supplied, already-open FD,
// not a path, label, device alias, or privileged service.
type LinuxReadBackend interface {
	Stat(fd int) (LinuxStat, error)            // fstat, exact descriptor
	StatFS(fd int) (LinuxFS, error)            // fstatfs + current mount rw proof
	MountID(fd int) (uint64, error)            // statx AT_EMPTY_PATH, STATX_MNT_ID (not UNIQUE)
	UUID(fd int) (UUIDResult, error)           // FS_IOC_GETFSUUID only
	Subvolume(fd int) (SubvolumeResult, error) // BTRFS_IOC_GET_SUBVOL_INFO, own containing subvol
	Handle(fd int) (HandleResult, error)       // name_to_handle_at(fd,"",...,AT_EMPTY_PATH)
	Marker(fd int) ([]byte, error)             // descriptor-bound enrolled marker, exact 32 bytes
}

type LinuxStat struct {
	Dev, Inode     uint64
	UID, GID, Mode uint32
}
type LinuxFS struct {
	Magic uint64
	// Both filesystem AND mounted view must be proven writable. An
	// ambiguous mount (including unavailable flag/mount info) is an error.
	ReadWrite bool
}
type UUIDResult struct {
	Length uint8
	UUID   [16]byte
}
type SubvolumeResult struct {
	ID   uint64
	UUID [16]byte
}
type HandleResult struct {
	// Legacy mount ID to compare with STATX_MNT_ID, not persisted.
	MountID uint64
	Type    int32
	Bytes   []byte
}

// Anchor is a transient proof from exclusive NEW-state provisioning, not
// trust granted to an arbitrary saved receipt. Caller keeps all descriptors
// open under the lifecycle lock and must independently prove owned paths,
// permissions, exclusive creation, no live writers and no nested mounts.
// This collector does not implement any of those lifecycle checks itself.
type Anchor struct {
	FD       int
	Expected LinuxStat
	MountID  uint64
}
type EnrollmentAnchors struct {
	State, Data Anchor
	Persistent  *Anchor
}

const (
	btrfsMagic = 0x9123683e
	ext4Magic  = 0xef53 // shared ext-family magic; backend must positively prove ext4
	xfsMagic   = 0x58465342
)

// Probe is a separate backend capability check. It MUST positively identify
// filesystem using anchored current mount evidence (ext2/3 share ext4 magic),
// and the exact ABI/kernel supports each required operation. No unknown/default
// filesystem names or kernel-version-only assumptions are accepted.
// Capability support is still demonstrated by each actual read below.
type LinuxProbe interface {
	Filesystem(fd int) (Filesystem, error)
}

type collected struct {
	stat  LinuxStat
	fs    LinuxFS
	mount uint64
	kind  Filesystem
	uuid  UUIDResult
	sub   SubvolumeResult
	obj   Object
}

func collectOnce(b LinuxReadBackend, p LinuxProbe, a Anchor) (collected, error) {
	var c collected
	if a.FD < 0 || a.MountID == 0 || a.Expected.Dev == 0 || a.Expected.Inode == 0 ||
		a.Expected.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return c, errors.New("invalid provisioning anchor")
	}
	var err error
	if c.stat, err = b.Stat(a.FD); err != nil {
		return c, fmt.Errorf("fstat: %w", err)
	}
	if c.stat != a.Expected {
		return c, errors.New("descriptor stat differs from anchor")
	}
	if c.fs, err = b.StatFS(a.FD); err != nil {
		return c, fmt.Errorf("fstatfs: %w", err)
	}
	if !c.fs.ReadWrite {
		return c, errors.New("filesystem writable view unproven")
	}
	if c.kind, err = p.Filesystem(a.FD); err != nil {
		return c, fmt.Errorf("filesystem probe: %w", err)
	}
	switch c.kind {
	case Btrfs:
		if c.fs.Magic != btrfsMagic {
			return c, errors.New("Btrfs magic mismatch")
		}
	case Ext4:
		if c.fs.Magic != ext4Magic {
			return c, errors.New("ext4 magic mismatch")
		}
	case XFS:
		if c.fs.Magic != xfsMagic {
			return c, errors.New("XFS magic mismatch")
		}
	default:
		return c, errors.New("unsupported filesystem")
	}
	if c.mount, err = b.MountID(a.FD); err != nil {
		return c, fmt.Errorf("mount ID: %w", err)
	}
	if c.mount != a.MountID {
		return c, errors.New("current mount differs from anchor")
	}
	if c.uuid, err = b.UUID(a.FD); err != nil {
		return c, fmt.Errorf("filesystem UUID: %w", err)
	}
	if c.uuid.Length != 16 || c.uuid.UUID == [16]byte{} {
		return c, errors.New("incomplete filesystem UUID")
	}
	if c.kind == Btrfs {
		if c.sub, err = b.Subvolume(a.FD); err != nil {
			return c, fmt.Errorf("containing subvolume: %w", err)
		}
		if c.sub.ID == 0 || c.sub.UUID == [16]byte{} {
			return c, errors.New("incomplete subvolume identity")
		}
	}
	h, err := b.Handle(a.FD)
	if err != nil {
		return c, fmt.Errorf("opaque file handle: %w", err)
	}
	if h.MountID != c.mount {
		return c, errors.New("handle mount differs from anchor")
	}
	if len(h.Bytes) == 0 || len(h.Bytes) > 128 || h.Type <= 0 {
		return c, errors.New("invalid opaque handle")
	}
	marker, err := b.Marker(a.FD)
	if err != nil {
		return c, fmt.Errorf("marker: %w", err)
	}
	if len(marker) != 32 {
		return c, errors.New("invalid marker length")
	}
	var raw [32]byte
	copy(raw[:], marker)
	if raw == [32]byte{} {
		return c, errors.New("empty marker")
	}
	c.obj = Object{Inode: c.stat.Inode, HandleType: h.Type, Handle: append([]byte(nil), h.Bytes...), MarkerDigest: sha256.Sum256(raw[:])}
	if !validObject(c.obj) {
		return c, errors.New("incomplete object metadata")
	}
	return c, nil
}

func sameCollected(a, b collected) bool {
	return a.stat == b.stat && a.fs == b.fs && a.mount == b.mount && a.kind == b.kind &&
		a.uuid == b.uuid && a.sub == b.sub && sameObject(a.obj, b.obj)
}
func sameBacking(a, b collected) bool {
	return a.stat.Dev == b.stat.Dev && a.mount == b.mount && a.fs == b.fs &&
		a.kind == b.kind && a.uuid == b.uuid && a.sub == b.sub
}

// CollectNewEnrollment creates a candidate *in-memory* observation only.
// It must never be used for re-enrollment, resume, rebinding or deletion.
// All facts are sampled twice over all descriptors to detect changed facts.
// This is not protection against malicious changes between syscalls or an
// exact clone. Native caller proof and independent review are still required.
func CollectNewEnrollment(b LinuxReadBackend, p LinuxProbe, anchors EnrollmentAnchors) (Receipt, error) {
	if b == nil || p == nil {
		return Receipt{}, errors.New("missing read-only backend")
	}
	list := []Anchor{anchors.State, anchors.Data}
	if anchors.Persistent != nil {
		list = append(list, *anchors.Persistent)
	}
	for i := range list {
		for j := 0; j < i; j++ {
			if list[i].FD == list[j].FD {
				return Receipt{}, errors.New("aliased descriptor")
			}
		}
	}
	first := make([]collected, len(list))
	for i, a := range list {
		c, err := collectOnce(b, p, a)
		if err != nil {
			return Receipt{}, fmt.Errorf("object %d: %w", i, err)
		}
		first[i] = c
		for j := 0; j < i; j++ {
			if c.obj.MarkerDigest == first[j].obj.MarkerDigest || (c.obj.HandleType == first[j].obj.HandleType && bytes.Equal(c.obj.Handle, first[j].obj.Handle)) {
				return Receipt{}, errors.New("duplicated object marker or handle")
			}
		}
		if i > 0 && !sameBacking(first[0], c) {
			return Receipt{}, errors.New("objects have different backing")
		}
	}
	for i, a := range list {
		c, err := collectOnce(b, p, a)
		if err != nil {
			return Receipt{}, fmt.Errorf("second sample object %d: %w", i, err)
		}
		if !sameCollected(first[i], c) {
			return Receipt{}, errors.New("descriptor metadata changed during collection")
		}
	}
	r := Receipt{Schema: Schema, Filesystem: first[0].kind, UUID: first[0].uuid.UUID,
		SubvolumeUUID: first[0].sub.UUID, SubvolumeID: first[0].sub.ID, State: first[0].obj, Data: first[1].obj}
	if len(first) == 3 {
		v := first[2].obj
		r.Persistent = &v
	}
	if err := validate(r); err != nil {
		return Receipt{}, err
	}
	return r, nil
}
