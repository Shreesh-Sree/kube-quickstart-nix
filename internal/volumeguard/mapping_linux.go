//go:build linux

package volumeguard

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// Persistent data is compatible only with one unambiguous nonoverlapping
// subordinate range per ID type. ID 999 maps to subordinate start+998.
const workloadID = uint64(999)
const maxMappedID = uint64(4294967294)

type IDMap struct {
	Owner, Start, Count uint64
}
type Mapping struct {
	UID, GID IDMap
}

func decimal(s string) (uint64, error) {
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n > maxMappedID || strconv.FormatUint(n, 10) != s {
		return 0, errors.New("invalid numeric ID map")
	}
	return n, nil
}

func (m IDMap) valid() bool {
	return m.Owner > 0 && m.Owner <= maxMappedID && m.Start > 0 &&
		m.Start <= maxMappedID && m.Count >= workloadID &&
		m.Count-1 <= maxMappedID-m.Start &&
		(m.Owner < m.Start || m.Owner > m.Start+m.Count-1)
}

// ExpectedSubID derives the canonical effective mapping from the exact
// current user's one matching numeric subordinate allocation. Ambiguous or
// unsupported records are refused rather than choosing a range arbitrarily.
func ExpectedSubID(raw []byte, username, numericOwner string, hostID uint64) (IDMap, error) {
	var result IDMap
	found := false
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Split(line, ":")
		if fields[0] != username && fields[0] != numericOwner {
			continue
		}
		if len(fields) != 3 || found {
			return IDMap{}, errors.New("ambiguous subordinate ID allocation")
		}
		start, err1 := decimal(fields[1])
		count, err2 := decimal(fields[2])
		result = IDMap{Owner: hostID, Start: start, Count: count}
		if err1 != nil || err2 != nil || !result.valid() {
			return IDMap{}, errors.New("unsupported subordinate ID allocation")
		}
		found = true
	}
	if !found {
		return IDMap{}, errors.New("subordinate ID allocation unavailable")
	}
	return result, nil
}

// KernelIDMap validates the complete actual /proc map, not merely the
// namespace-root row. Unknown ranges, multiple mappings or unsupported
// layouts fail closed, including when the cleanup mapping tool differs.
func KernelIDMap(raw []byte) (IDMap, error) {
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		return IDMap{}, errors.New("unsupported actual namespace ID map")
	}
	a, b := strings.Fields(lines[0]), strings.Fields(lines[1])
	if len(a) != 3 || len(b) != 3 || a[0] != "0" || a[2] != "1" || b[0] != "1" {
		return IDMap{}, errors.New("unexpected actual namespace ID map")
	}
	owner, err1 := decimal(a[1])
	start, err2 := decimal(b[1])
	count, err3 := decimal(b[2])
	result := IDMap{Owner: owner, Start: start, Count: count}
	if err1 != nil || err2 != nil || err3 != nil || !result.valid() {
		return IDMap{}, errors.New("invalid actual namespace ID map")
	}
	return result, nil
}

func (m Mapping) Digest() (string, error) {
	if !m.UID.valid() || !m.GID.valid() {
		return "", errors.New("invalid persistent namespace map")
	}
	// Canonical numeric order, independent of kernel column whitespace.
	// Only the digest and the UID/GID translated for workload ID 999 are
	// persisted by the CLI; raw subordinate range lines stay private.
	raw := fmt.Sprintf("uid\n0 %d 1\n1 %d %d\ngid\n0 %d 1\n1 %d %d\n", m.UID.Owner, m.UID.Start, m.UID.Count, m.GID.Owner, m.GID.Start, m.GID.Count)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:]), nil
}

func (m Mapping) WorkloadIDs() (uint32, uint32, error) {
	if _, err := m.Digest(); err != nil {
		return 0, 0, err
	}
	return uint32(m.UID.Start + workloadID - 1), uint32(m.GID.Start + workloadID - 1), nil
}

func ActualMapping(uid, gid []byte) (Mapping, error) {
	u, err := KernelIDMap(uid)
	if err != nil {
		return Mapping{}, err
	}
	g, err := KernelIDMap(gid)
	if err != nil {
		return Mapping{}, err
	}
	return Mapping{UID: u, GID: g}, nil
}

func VerifyCurrentMapping(expected string) error {
	uid, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		return errors.New("actual UID map unavailable")
	}
	gid, err := os.ReadFile("/proc/self/gid_map")
	if err != nil {
		return errors.New("actual GID map unavailable")
	}
	m, err := ActualMapping(uid, gid)
	if err != nil {
		return err
	}
	digest, err := m.Digest()
	if err != nil || digest != expected {
		return errors.New("actual namespace map differs from recorded persistent mapping")
	}
	return nil
}

// Reject explicitly volatile Linux backing; other filesystem types are not
// thereby proven persistent, quota-enforced or suitable for production data.
func CheckBacking(f *os.File) error {
	var st syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.Fd()), &st); err != nil {
		return errors.New("persistent backing filesystem unavailable")
	}
	if volatileFS(uint64(st.Type)) {
		return errors.New("volatile persistent backing filesystem refused")
	}
	return nil
}
func volatileFS(magic uint64) bool {
	return magic == 0x01021994 || magic == 0x858458f6 // TMPFS_MAGIC, RAMFS_MAGIC
}

// Before the destructive helper execs the pinned rm, independently verify the
// exact namespace-root-owned data directory (and any recorded volume) with
// no-follow descriptors in the actual cleanup namespace.
func CheckCleanupIdentity(data string, dataDev, dataIno, volDev, volIno uint64) error {
	d, err := openDirPath(data)
	if err != nil {
		return err
	}
	defer d.Close()
	st, err := Identity(d)
	if err != nil || st.Uid != 0 || st.Mode&07777 != 0700 || st.Ino != dataIno || uint64(st.Dev) != dataDev || dataIno == 0 {
		return errors.New("cleanup data root identity mismatch")
	}
	if volIno == 0 {
		if volDev != 0 {
			return errors.New("cleanup volume identity incomplete")
		}
		// No previously recorded volume: only an absent persistent parent is
		// authorized, matching the host guard. Do not follow unknown entries.
		p, err := OpenChild(d, "persistent")
		if err == nil {
			p.Close()
		}
		if !errors.Is(err, os.ErrNotExist) {
			return errors.New("unrecorded persistent path; cleanup refused")
		}
		return nil
	}
	p, err := OpenChild(d, "persistent")
	if err != nil {
		return err
	}
	defer p.Close()
	ps, err := Identity(p)
	if err != nil || ps.Uid != 0 || ps.Mode&07777 != 0700 || SameMount(d, p) != nil {
		return errors.New("cleanup persistent parent mismatch")
	}
	v, err := OpenChild(p, "postgres")
	if err != nil {
		return err
	}
	defer v.Close()
	vs, err := Identity(v)
	if err != nil || vs.Uid != 0 || vs.Ino != volIno || uint64(vs.Dev) != volDev || SameMount(p, v) != nil ||
		!((vs.Mode&07777 == 0700 && vs.Gid == 0) || (vs.Mode&07777 == 02770 && vs.Gid == 999)) {
		return errors.New("cleanup persistent volume identity mismatch")
	}
	return nil
}
