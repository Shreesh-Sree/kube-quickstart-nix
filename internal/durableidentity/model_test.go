package durableidentity

import "testing"

func fixture(fs Filesystem) Receipt {
	obj := func(n byte) Object {
		return Object{Inode: uint64(n), HandleType: 1, Handle: []byte{n, 2, 3}, MarkerDigest: [32]byte{n}}
	}
	p := obj(3)
	r := Receipt{Schema: 7, Filesystem: fs, UUID: [16]byte{1}, State: obj(1), Data: obj(2), Persistent: &p}
	if fs == Btrfs {
		r.SubvolumeUUID = [16]byte{2}
		r.SubvolumeID = 257
	}
	return r
}
func TestMetadataModel(t *testing.T) {
	for _, fs := range []Filesystem{Btrfs, Ext4, XFS} {
		t.Run(string(fs), func(t *testing.T) {
			if err := CompareMetadata(fixture(fs), fixture(fs)); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name   string
				mutate func(*Receipt)
			}{
				{"legacy", func(r *Receipt) { r.Schema = 6 }},
				{"unknown-fs", func(r *Receipt) { r.Filesystem = "overlay" }},
				{"empty-uuid", func(r *Receipt) { r.UUID = [16]byte{} }},
				{"new-uuid", func(r *Receipt) { r.UUID[0]++ }},
				{"snapshot-or-subvolume-change", func(r *Receipt) { r.SubvolumeUUID[0]++ }},
				{"subvolume-id-change", func(r *Receipt) { r.SubvolumeID++ }},
				{"inode-replaced", func(r *Receipt) { r.Data.Inode = 42 }},
				{"handle-generation-change", func(r *Receipt) { r.Data.Handle[0]++ }},
				{"handle-type-change", func(r *Receipt) { r.Data.HandleType++ }},
				{"marker-replaced", func(r *Receipt) { r.State.MarkerDigest[0]++ }},
				{"missing-handle", func(r *Receipt) { r.Data.Handle = nil }},
				{"oversize-handle", func(r *Receipt) { r.Data.Handle = make([]byte, 129) }},
				{"zero-handle", func(r *Receipt) { r.Data.Handle = []byte{0, 0} }},
				{"missing-marker", func(r *Receipt) { r.Data.MarkerDigest = [32]byte{} }},
				{"missing-volume", func(r *Receipt) { r.Persistent = nil }},
				{"volume-drift", func(r *Receipt) { r.Persistent.Handle[0]++ }},
				{"alias", func(r *Receipt) { r.Persistent.Inode = r.Data.Inode }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					a, b := fixture(fs), fixture(fs)
					tc.mutate(&b)
					if CompareMetadata(a, b) == nil {
						t.Fatal("drift accepted")
					}
					if CompareMetadata(b, a) == nil {
						t.Fatal("bad enrollment accepted")
					}
				})
			}
		})
	}
}

func TestExactBlockCloneIsNotDistinguishableByMetadata(t *testing.T) {
	// A perfect clone can match EVERY local field. This test is an explicit
	// limitation, not an acceptance test for clone resume.
	if err := CompareMetadata(fixture(Btrfs), fixture(Btrfs)); err != nil {
		t.Fatal(err)
	}
}
