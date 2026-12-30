package durableidentity

import (
	"errors"
	"fmt"
	"reflect"
	"syscall"
	"testing"
)

type mockObject struct {
	stat   LinuxStat
	fs     LinuxFS
	mount  uint64
	kind   Filesystem
	uuid   UUIDResult
	sub    SubvolumeResult
	handle HandleResult
	marker []byte
}
type mockReader struct {
	objs       map[int]*mockObject
	failMethod string
	failFD     int
	failError  error
	calls      map[string]int
	change     func(*mockReader, string, int, int)
}

func setup(fs Filesystem) (*mockReader, EnrollmentAnchors) {
	m := map[int]*mockObject{}
	makeAnchor := func(fd int) Anchor {
		st := LinuxStat{Dev: 9, Inode: uint64(fd), UID: 1000, GID: 1000, Mode: syscall.S_IFDIR | 0700}
		magic := uint64(ext4Magic)
		if fs == Btrfs {
			magic = btrfsMagic
		}
		if fs == XFS {
			magic = xfsMagic
		}
		o := &mockObject{stat: st, fs: LinuxFS{Magic: magic, ReadWrite: true}, mount: 8, kind: fs,
			uuid: UUIDResult{Length: 16, UUID: [16]byte{4}}, handle: HandleResult{MountID: 8, Type: 1, Bytes: []byte{byte(fd), 2}},
			marker: make([]byte, 32)}
		o.marker[0] = byte(fd)
		if fs == Btrfs {
			o.sub = SubvolumeResult{ID: 257, UUID: [16]byte{5}}
		}
		m[fd] = o
		return Anchor{FD: fd, Expected: st, MountID: 8}
	}
	a, b, c := makeAnchor(10), makeAnchor(11), makeAnchor(12)
	return &mockReader{objs: m, calls: map[string]int{}}, EnrollmentAnchors{State: a, Data: b, Persistent: &c}
}
func (m *mockReader) get(method string, fd int) (*mockObject, error) {
	k := fmt.Sprintf("%s/%d", method, fd)
	m.calls[k]++
	if m.change != nil {
		m.change(m, method, fd, m.calls[k])
	}
	if method == m.failMethod && fd == m.failFD {
		return nil, m.failError
	}
	o, ok := m.objs[fd]
	if !ok {
		return nil, syscall.EBADF
	}
	return o, nil
}
func (m *mockReader) Stat(fd int) (LinuxStat, error) {
	o, e := m.get("stat", fd)
	if e != nil {
		return LinuxStat{}, e
	}
	return o.stat, nil
}
func (m *mockReader) StatFS(fd int) (LinuxFS, error) {
	o, e := m.get("statfs", fd)
	if e != nil {
		return LinuxFS{}, e
	}
	return o.fs, nil
}
func (m *mockReader) Filesystem(fd int) (Filesystem, error) {
	o, e := m.get("probe", fd)
	if e != nil {
		return "", e
	}
	return o.kind, nil
}
func (m *mockReader) MountID(fd int) (uint64, error) {
	o, e := m.get("mount", fd)
	if e != nil {
		return 0, e
	}
	return o.mount, nil
}
func (m *mockReader) UUID(fd int) (UUIDResult, error) {
	o, e := m.get("uuid", fd)
	if e != nil {
		return UUIDResult{}, e
	}
	return o.uuid, nil
}
func (m *mockReader) Subvolume(fd int) (SubvolumeResult, error) {
	o, e := m.get("subvol", fd)
	if e != nil {
		return SubvolumeResult{}, e
	}
	return o.sub, nil
}
func (m *mockReader) Handle(fd int) (HandleResult, error) {
	o, e := m.get("handle", fd)
	if e != nil {
		return HandleResult{}, e
	}
	return o.handle, nil
}
func (m *mockReader) Marker(fd int) ([]byte, error) {
	o, e := m.get("marker", fd)
	if e != nil {
		return nil, e
	}
	return o.marker, nil
}

func TestNewEnrollmentPositive(t *testing.T) {
	for _, fs := range []Filesystem{Btrfs, Ext4, XFS} {
		t.Run(string(fs), func(t *testing.T) {
			for _, volume := range []bool{true, false} {
				m, a := setup(fs)
				if !volume {
					a.Persistent = nil
				}
				r, e := CollectNewEnrollment(m, m, a)
				if e != nil {
					t.Fatal(e)
				}
				if r.Schema != 7 || r.Filesystem != fs || r.UUID != [16]byte{4} || (r.Persistent != nil) != volume {
					t.Fatalf("unexpected receipt %+v", r)
				}
				if fs == Btrfs && (r.SubvolumeID != 257 || r.SubvolumeUUID != [16]byte{5}) {
					t.Fatal("subvolume mismatch")
				}
				if CompareMetadata(r, r) != nil {
					t.Fatal("receipt invalid")
				}
				for k, v := range m.calls {
					if v != 2 {
						t.Fatalf("expected two samples: %s=%d", k, v)
					}
				}
				if fs != Btrfs && (m.calls["subvol/10"] != 0) {
					t.Fatal("unexpected Btrfs query")
				}
				if !volume && (m.calls["stat/12"] != 0) {
					t.Fatal("unexpected volume query")
				}
				old := r.State.Handle[0]
				m.objs[10].handle.Bytes[0]++
				if old != r.State.Handle[0] {
					t.Fatal("backend buffer not copied")
				}
			}
		})
	}
}
func TestNewEnrollmentEveryReadFailure(t *testing.T) {
	for _, method := range []string{"stat", "statfs", "probe", "mount", "uuid", "subvol", "handle", "marker"} {
		for _, errno := range []error{syscall.EOPNOTSUPP, syscall.ENOSYS, syscall.EPERM, syscall.EACCES, syscall.ESTALE, syscall.EOVERFLOW, syscall.ENOTTY, syscall.ENODATA, syscall.EIO} {
			t.Run(method+"/"+errno.Error(), func(t *testing.T) {
				m, a := setup(Btrfs)
				m.failMethod = method
				m.failFD = 11
				m.failError = errno
				r, e := CollectNewEnrollment(m, m, a)
				if !errors.Is(e, errno) || !reflect.DeepEqual(r, Receipt{}) {
					t.Fatalf("not fail-closed: %+v %v", r, e)
				}
			})
		}
	}
}
func TestNewEnrollmentMalformedOrDrift(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*mockReader, *EnrollmentAnchors)
	}{
		{"alias", func(m *mockReader, a *EnrollmentAnchors) { a.Data = a.State }},
		{"invalid-anchor", func(m *mockReader, a *EnrollmentAnchors) { a.State.MountID = 0 }},
		{"non-dir", func(m *mockReader, a *EnrollmentAnchors) { a.State.Expected.Mode = syscall.S_IFREG | 0600 }},
		{"wrong-owner", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].stat.UID++ }},
		{"wrong-mode", func(m *mockReader, a *EnrollmentAnchors) { m.objs[10].stat.Mode = syscall.S_IFDIR | 0777 }},
		{"read-only", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].fs.ReadWrite = false }},
		{"ext-family-ambiguous", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].kind = "ext3"; m.objs[11].fs.Magic = ext4Magic }},
		{"bad-magic", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].fs.Magic = xfsMagic }},
		{"wrong-mount", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].mount++ }},
		{"cross-mount", func(m *mockReader, a *EnrollmentAnchors) {
			m.objs[11].mount++
			m.objs[11].handle.MountID++
			a.Data.MountID++
		}},
		{"cross-dev", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].stat.Dev++; a.Data.Expected.Dev++ }},
		{"short-uuid", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].uuid.Length = 8 }},
		{"zero-uuid", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].uuid.UUID = [16]byte{} }},
		{"mixed-uuid", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].uuid.UUID[0]++ }},
		{"zero-subvol", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].sub.ID = 0 }},
		{"zero-subvol-uuid", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].sub.UUID = [16]byte{} }},
		{"mixed-subvol-id", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].sub.ID++ }},
		{"mixed-subvol-uuid", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].sub.UUID[0]++ }},
		{"handle-mount", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].handle.MountID++ }},
		{"oversized-handle", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].handle.Bytes = make([]byte, 129) }},
		{"empty-handle", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].handle.Bytes = nil }},
		{"zero-handle", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].handle.Bytes = []byte{0} }},
		{"bad-handle-type", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].handle.Type = 0 }},
		{"reused-handle", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].handle.Bytes = m.objs[10].handle.Bytes }},
		{"short-marker", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].marker = []byte{1} }},
		{"zero-marker", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].marker = make([]byte, 32) }},
		{"reused-marker", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].marker = m.objs[10].marker }},
		{"same-inode", func(m *mockReader, a *EnrollmentAnchors) { m.objs[11].stat.Inode = 10; a.Data.Expected.Inode = 10 }},
		{"second-sample-handle", func(m *mockReader, a *EnrollmentAnchors) {
			m.change = func(m *mockReader, k string, fd, n int) {
				if k == "handle" && fd == 11 && n == 2 {
					m.objs[11].handle.Bytes[0]++
				}
			}
		}},
		{"second-sample-marker", func(m *mockReader, a *EnrollmentAnchors) {
			m.change = func(m *mockReader, k string, fd, n int) {
				if k == "marker" && fd == 12 && n == 2 {
					m.objs[12].marker[0]++
				}
			}
		}},
		{"second-sample-read-error", func(m *mockReader, a *EnrollmentAnchors) {
			m.change = func(m *mockReader, k string, fd, n int) {
				if k == "uuid" && fd == 10 && n == 2 {
					m.failFD = 10
					m.failMethod = "uuid"
					m.failError = syscall.EIO
				}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, a := setup(Btrfs)
			tc.change(m, &a)
			r, e := CollectNewEnrollment(m, m, a)
			if e == nil || !reflect.DeepEqual(r, Receipt{}) {
				t.Fatalf("not fail-closed: %+v %v", r, e)
			}
		})
	}
}
