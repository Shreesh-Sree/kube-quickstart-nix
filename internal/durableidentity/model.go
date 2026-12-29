// Package durableidentity is an experimental, pure metadata comparison model.
// It does not authorize access, mutation, resume, rebinding, or deletion.
// No callers in the runtime may use it until native acceptance is complete.
package durableidentity

import (
	"bytes"
	"errors"
	"fmt"
)

const Schema = 7

type Filesystem string

const (
	Btrfs Filesystem = "btrfs"
	Ext4  Filesystem = "ext4"
	XFS   Filesystem = "xfs"
)

type Object struct {
	Inode        uint64
	HandleType   int32
	Handle       []byte // opaque, from the same anchored descriptor as Inode
	MarkerDigest [32]byte
}

// Receipt is a proposed enrollment-only record; all objects must have been
// collected on anchored descriptors in one verified filesystem/subvolume.
// Device and mount IDs are deliberately absent: they remain runtime checks,
// not durable identity.
type Receipt struct {
	Schema        int
	Filesystem    Filesystem
	UUID          [16]byte
	SubvolumeUUID [16]byte
	SubvolumeID   uint64
	State, Data   Object
	Persistent    *Object
}

func validObject(o Object) bool {
	return o.Inode != 0 && o.HandleType > 0 && len(o.Handle) > 0 &&
		len(o.Handle) <= 128 && !bytes.Equal(o.Handle, make([]byte, len(o.Handle))) &&
		o.MarkerDigest != [32]byte{}
}
func sameObject(a, b Object) bool {
	return a.Inode == b.Inode && a.HandleType == b.HandleType &&
		bytes.Equal(a.Handle, b.Handle) && a.MarkerDigest == b.MarkerDigest
}
func validate(r Receipt) error {
	if r.Schema != Schema || r.UUID == [16]byte{} {
		return errors.New("missing or unsupported enrollment identity")
	}
	switch r.Filesystem {
	case Btrfs:
		if r.SubvolumeUUID == [16]byte{} || r.SubvolumeID == 0 {
			return errors.New("missing Btrfs containing subvolume identity")
		}
	case Ext4, XFS:
		if r.SubvolumeUUID != [16]byte{} || r.SubvolumeID != 0 {
			return errors.New("incompatible subvolume identity")
		}
	default:
		return errors.New("unsupported filesystem")
	}
	if !validObject(r.State) || !validObject(r.Data) || (r.Persistent != nil && !validObject(*r.Persistent)) {
		return errors.New("incomplete opaque object identity")
	}
	if r.State.Inode == r.Data.Inode || (r.Persistent != nil &&
		(r.Persistent.Inode == r.State.Inode || r.Persistent.Inode == r.Data.Inode)) {
		return errors.New("duplicate object identity")
	}
	return nil
}

// CompareMetadata rejects drift. A nil result means metadata matches ONLY,
// not that a filesystem is original, current, uncloned, or safe to modify.
// A byte-identical block clone/rollback can produce an identical receipt.
// Caller must independently prove provenance and current runtime safety;
// this package intentionally offers no authorization or rebind function.
func CompareMetadata(enrolled, observed Receipt) error {
	if err := validate(enrolled); err != nil {
		return fmt.Errorf("enrollment: %w", err)
	}
	if err := validate(observed); err != nil {
		return fmt.Errorf("observation: %w", err)
	}
	if enrolled.Filesystem != observed.Filesystem || enrolled.UUID != observed.UUID ||
		enrolled.SubvolumeUUID != observed.SubvolumeUUID || enrolled.SubvolumeID != observed.SubvolumeID {
		return errors.New("filesystem or subvolume changed")
	}
	if !sameObject(enrolled.State, observed.State) || !sameObject(enrolled.Data, observed.Data) {
		return errors.New("state or data object metadata changed")
	}
	if (enrolled.Persistent == nil) != (observed.Persistent == nil) {
		return errors.New("persistent object presence changed")
	}
	if enrolled.Persistent != nil && !sameObject(*enrolled.Persistent, *observed.Persistent) {
		return errors.New("persistent object metadata changed")
	}
	return nil
}
