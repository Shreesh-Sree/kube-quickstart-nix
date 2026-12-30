//go:build linux

package cluster

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"

	"github.com/AlgoQX/nixnetes/internal/volumeguard"
)

func expectedPersistentMapping() (volumeguard.Mapping, error) {
	u, err := user.Current()
	if err != nil || u.Uid != strconv.Itoa(os.Getuid()) || u.Gid != strconv.Itoa(os.Getgid()) ||
		os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		return volumeguard.Mapping{}, errors.New("current host user identity unavailable")
	}
	uid, err := os.ReadFile("/etc/subuid")
	if err != nil {
		return volumeguard.Mapping{}, errors.New("subordinate UID allocation unavailable")
	}
	gid, err := os.ReadFile("/etc/subgid")
	if err != nil {
		return volumeguard.Mapping{}, errors.New("subordinate GID allocation unavailable")
	}
	a, err := volumeguard.ExpectedSubID(uid, u.Username, u.Uid, uint64(os.Getuid()))
	if err != nil {
		return volumeguard.Mapping{}, err
	}
	b, err := volumeguard.ExpectedSubID(gid, u.Username, u.Uid, uint64(os.Getgid()))
	if err != nil {
		return volumeguard.Mapping{}, err
	}
	return volumeguard.Mapping{UID: a, GID: b}, nil
}

func digestSyntax(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}
func (s *State) mappingEmpty() bool {
	return s.PersistentMapDigest == "" && s.PersistentMappedUID == 0 && s.PersistentMappedGID == 0
}
func (s *State) mappingRecorded() bool {
	return digestSyntax(s.PersistentMapDigest) && s.PersistentMappedUID != 0 && s.PersistentMappedGID != 0
}

// Record expected canonical map before creating any persistent backing. An
// older allocated volume without a verified map is never silently adopted.
func recordPersistentMapping(l *location, s *State, m volumeguard.Mapping) error {
	if !s.Persistent {
		return nil
	}
	digest, err := m.Digest()
	if err != nil {
		return err
	}
	uid, gid, err := m.WorkloadIDs()
	if err != nil {
		return err
	}
	if s.mappingEmpty() {
		if s.PersistentInode != 0 {
			return errors.New("persistent mapping unrecorded; retain existing data for inspection")
		}
		s.PersistentMapDigest, s.PersistentMappedUID, s.PersistentMappedGID = digest, uid, gid
		return l.save(s)
	}
	if !s.mappingRecorded() || s.PersistentMapDigest != digest || s.PersistentMappedUID != uid || s.PersistentMappedGID != gid {
		return errors.New("persistent namespace mapping changed; retain data")
	}
	return nil
}

func checkPersistentBacking(l *location) error {
	d, err := openPrivateDirectory(l.dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return volumeguard.CheckBacking(d)
}

// Deliberately separate from regular stock/learner paths and their existing
// cleanup command. Only a mapping-proving helper may exec rm for schema 6.
func persistentCleanupArgs(guard, rm, target string, s *State, m volumeguard.Mapping) ([]string, error) {
	digest, err := m.Digest()
	if err != nil {
		return nil, err
	}
	uid, gid, err := m.WorkloadIDs()
	if err != nil || !s.mappingRecorded() || digest != s.PersistentMapDigest ||
		uid != s.PersistentMappedUID || gid != s.PersistentMappedGID {
		return nil, errors.New("cleanup namespace mapping changed; retain data")
	}
	// util-linux 2.42.4 numeric syntax is inner:outer:count. Avoid
	// --map-auto's overlapping inner-0 allocation: root maps to the
	// invoking user, the entire subordinate range explicitly starts at 1.
	// The helper still verifies both actual kernel maps before mutation.
	return []string{
		"--user", "--map-root-user",
		fmt.Sprintf("--map-users=1:%d:%d", m.UID.Start, m.UID.Count),
		fmt.Sprintf("--map-groups=1:%d:%d", m.GID.Start, m.GID.Count),
		"--", guard, "cleanup", target, rm, s.PersistentMapDigest,
		strconv.FormatUint(s.DataDev, 10), strconv.FormatUint(s.DataInode, 10),
		strconv.FormatUint(s.PersistentDev, 10), strconv.FormatUint(s.PersistentInode, 10),
	}, nil
}
