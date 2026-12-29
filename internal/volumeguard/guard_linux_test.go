//go:build linux

package volumeguard

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestDirectoryNoFollowAndMountIdentity(t *testing.T) {
	base := t.TempDir()
	if e := os.Mkdir(filepath.Join(base, "child"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(filepath.Join(base, "child"), filepath.Join(base, "link")); e != nil {
		t.Fatal(e)
	}
	d, e := openDirPath(base)
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	c, e := OpenChild(d, "child")
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if e = SameMount(d, c); e != nil {
		t.Fatal(e)
	}
	if f, e := OpenChild(d, "link"); e == nil {
		f.Close()
		t.Fatal("followed directory symlink")
	}
	if f, e := OpenChild(d, ".."); e == nil {
		f.Close()
		t.Fatal("allowed escape")
	}
}
func TestPersistentEntryConstraints(t *testing.T) {
	// Fixture runs ordinary UID, not namespace root. O_PATH refuses to
	// follow symlinks or open a FIFO; validate the pure entry policy too.
	b := scanBudget{}
	base := syscall.Stat_t{Mode: syscall.S_IFREG | 0600, Uid: 999, Gid: 999, Nlink: 1, Size: 42}
	if e := b.validateEntry(base); e != nil {
		t.Fatal("valid regular fixture refused", e)
	}
	for _, mutate := range []func(*syscall.Stat_t){
		func(s *syscall.Stat_t) { s.Nlink = 2 },
		func(s *syscall.Stat_t) { s.Mode = syscall.S_IFLNK | 0777 },
		func(s *syscall.Stat_t) { s.Mode = syscall.S_IFIFO | 0600 },
		func(s *syscall.Stat_t) { s.Mode = syscall.S_IFREG | 0666 },
		func(s *syscall.Stat_t) { s.Uid = 1000 },
		func(s *syscall.Stat_t) { s.Size = -1 },
		func(s *syscall.Stat_t) { s.Mode = syscall.S_IFREG | 02600 },
		func(s *syscall.Stat_t) { s.Mode = syscall.S_IFREG | 04600 },
		func(s *syscall.Stat_t) { s.Mode = syscall.S_IFREG | 01600 },
	} {
		x := base
		mutate(&x)
		if b.validateEntry(x) == nil {
			t.Fatalf("unsafe entry accepted: %#v", x)
		}
	}
}

func TestPersistentInheritedSetgidPolicy(t *testing.T) {
	b := scanBudget{}
	for _, tc := range []struct {
		name     string
		mode     uint32
		uid, gid uint32
		ok       bool
	}{
		{"pgdata", syscall.S_IFDIR | 02700, 999, 999, true},
		{"pg_wal", syscall.S_IFDIR | 02750, 999, 999, true},
		{"pg_tblspc", syscall.S_IFDIR | 0700, 999, 999, true},
		{"wrong-group", syscall.S_IFDIR | 02700, 999, 0, false},
		{"unlisted-group", syscall.S_IFDIR | 02700, 999, 1234, false},
		{"group-writable", syscall.S_IFDIR | 02770, 999, 999, false},
		{"other-writable", syscall.S_IFDIR | 02702, 999, 999, false},
		{"setuid", syscall.S_IFDIR | 04700, 999, 999, false},
		{"sticky", syscall.S_IFDIR | 01700, 999, 999, false},
		{"regular-setgid", syscall.S_IFREG | 02600, 999, 999, false},
		{"fifo-setgid", syscall.S_IFIFO | 02600, 999, 999, false},
		{"symlink-setgid", syscall.S_IFLNK | 02700, 999, 999, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := syscall.Stat_t{Mode: tc.mode, Uid: tc.uid, Gid: tc.gid, Nlink: 1}
			if err := b.validateEntry(st); (err == nil) != tc.ok {
				t.Fatalf("unexpected inherited-mode decision: %v", err)
			}
		})
	}
}

func TestPersistentLogicalGrowthRetainsData(t *testing.T) {
	// Sparse file: fixture tests metadata of the exact PG-style path
	// without physically allocating gigabytes or running a DB. Map the
	// stat's owner to the known namespace identity for the pure policy.
	base := t.TempDir()
	path := filepath.Join(base, "pg_wal")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(path, "000000010000000000000001"), os.O_CREATE|os.O_RDWR|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = f.Truncate(2 << 30); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err = syscall.Fstat(int(f.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	st.Uid, st.Gid = 999, 999
	b := scanBudget{}
	if err = b.validateEntry(st); err != nil {
		t.Fatal("valid database/WAL growth refused solely by size", err)
	}
	// Unsafe entry type, mode or hardlink remains rejected at large size.
	for _, mutate := range []func(*syscall.Stat_t){
		func(s *syscall.Stat_t) { s.Nlink = 2 },
		func(s *syscall.Stat_t) { s.Mode = syscall.S_IFREG | 0660 },
		func(s *syscall.Stat_t) { s.Mode = syscall.S_IFREG | 02600 },
		func(s *syscall.Stat_t) { s.Mode = syscall.S_IFLNK | 0600 },
	} {
		x := st
		mutate(&x)
		if b.validateEntry(x) == nil {
			t.Fatal("unsafe large-file metadata accepted")
		}
	}
	if err = syscall.Fstat(int(f.Fd()), &st); err != nil || st.Size != 2<<30 {
		t.Fatal("fixture modified by guard", err)
	}
}

func TestPersistentTraversalBoundsRetained(t *testing.T) {
	base := t.TempDir()
	if err := os.WriteFile(filepath.Join(base, "child"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	d, err := openDirPath(base)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	b := scanBudget{}
	if err = b.walk(d, maxDepth+1); err == nil {
		t.Fatal("depth bound lost")
	}
	b.entries = maxEntries
	if err = b.walk(d, 0); err == nil {
		t.Fatal("entry bound lost")
	}
}

func TestPersistentStartupHeadroom(t *testing.T) {
	for _, tc := range []struct {
		name     string
		fragment int64
		avail    uint64
		ok       bool
	}{
		{"below", 4096, 65535, false},
		{"exact", 4096, 65536, true},
		{"above", 4096, 65537, true},
		{"zero-free", 4096, 0, false},
		{"unknown-fragment", 0, 1 << 63, false},
		{"negative-fragment", -1, 1 << 63, false},
		{"nondivisible-below", 3, minFreeBytes / 3, false},
		{"nondivisible-ceil", 3, minFreeBytes/3 + 1, true},
		{"huge-block-count", 4096, ^uint64(0), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := verifyFreeSpace(tc.fragment, tc.avail); (err == nil) != tc.ok {
				t.Fatalf("unexpected headroom decision: %v", err)
			}
		})
	}
}
