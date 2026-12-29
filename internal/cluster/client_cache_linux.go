//go:build linux

package cluster

import (
	"errors"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

var httpCacheKey = regexp.MustCompile("^[0-9a-f]{64}$")
var discoveryComponent = regexp.MustCompile("^[a-z0-9][a-z0-9.-]{0,252}$")

// Go 1.26.10 os.CreateTemp (used by the pinned kubectl) formats a random
// uint32 in base ten without leading zeroes.
func validCacheTempSuffix(s string) bool {
	if len(s) == 0 || len(s) > 10 {
		return false
	}
	n, e := strconv.ParseUint(s, 10, 32)
	return e == nil && strconv.FormatUint(n, 10) == s
}

func discoveryCacheLeaf(leaf, expected string) bool {
	if leaf == expected {
		return true
	}
	suffix, ok := strings.CutPrefix(leaf, expected+".")
	return ok && validCacheTempSuffix(suffix)
}

// Pinned client-go v0.36.3 writes discovery files with an explicit chmod
// 0660 and its disk HTTP cache with FilePerm=0660. The CLI's umask cannot
// prevent it. Match only those generated cache paths for this loopback API.
func expectedKubectlCacheFile(parts []string, port int) bool {
	if len(parts) < 3 || parts[0] != "cache" || !validPort(port) {
		return false
	}
	if len(parts) == 3 && parts[1] == "http" && httpCacheKey.MatchString(parts[2]) {
		return true
	}
	// diskv v2.0.1 uses TempDir=cache/http/.diskv-temp and
	// ioutil.TempFile with an empty prefix, then chmod and rename. A
	// killed pinned client can leave exactly this otherwise unused file.
	if len(parts) == 4 && parts[1] == "http" && parts[2] == ".diskv-temp" && validCacheTempSuffix(parts[3]) {
		return true
	}
	if len(parts) < 4 || parts[1] != "discovery" || parts[2] != "127.0.0.1_"+strconv.Itoa(port) {
		return false
	}
	if len(parts) == 4 {
		return discoveryCacheLeaf(parts[3], "servergroups.json")
	}
	if len(parts) != 5 && len(parts) != 6 {
		return false
	}
	if !discoveryCacheLeaf(parts[len(parts)-1], "serverresources.json") {
		return false
	}
	for _, component := range parts[3 : len(parts)-1] {
		if !discoveryComponent.MatchString(component) {
			return false
		}
	}
	return true
}

func sameCacheFile(a, b syscall.Stat_t, mode uint32) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && b.Mode&syscall.S_IFMT == syscall.S_IFREG && b.Mode&07777 == mode &&
		b.Nlink == 1 && b.Uid == uint32(os.Getuid()) && b.Gid == uint32(os.Getegid())
}

// Normalize exactly an observed generated 0660 cache file. All components
// are opened relative to the already verified private client-home dirfd.
// Fstat compares the original walk identity before fchmod. No path chmod,
// symlink traversal, hardlink or unrelated credential/config permission change.
func normalizeKubectlCacheFile(home *os.File, relative string, port int, observed syscall.Stat_t) error {
	parts := strings.Split(relative, "/")
	if !expectedKubectlCacheFile(parts, port) || !sameCacheFile(observed, observed, 0660) {
		return errors.New("unexpected writable private client file")
	}
	parent := home
	var dirs []*os.File
	defer func() {
		for i := len(dirs) - 1; i >= 0; i-- {
			dirs[i].Close()
		}
	}()
	var cacheDev uint64
	for i, name := range parts[:len(parts)-1] {
		if name == "" || name == "." || name == ".." {
			return errors.New("invalid private cache path")
		}
		fd, e := syscall.Openat(int(parent.Fd()), name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if e != nil {
			return errors.New("private cache parent unavailable or linked")
		}
		dir := os.NewFile(uintptr(fd), name)
		dirs = append(dirs, dir)
		var st syscall.Stat_t
		if e = syscall.Fstat(fd, &st); e != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR ||
			st.Uid != uint32(os.Getuid()) || st.Gid != uint32(os.Getegid()) || st.Mode&07022 != 0 {
			return errors.New("unsafe private cache directory")
		}
		if i == 0 {
			if st.Mode&07777 != 0700 {
				return errors.New("cache root must remain private mode 0700")
			}
			cacheDev = uint64(st.Dev)
		} else if uint64(st.Dev) != cacheDev {
			return errors.New("cache directory device changed")
		}
		parent = dir
	}
	name := parts[len(parts)-1]
	fd, e := syscall.Openat(int(parent.Fd()), name, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return errors.New("cache file unavailable or linked")
	}
	defer syscall.Close(fd)
	var before, after syscall.Stat_t
	if e = syscall.Fstat(fd, &before); e != nil || uint64(before.Dev) != cacheDev || !sameCacheFile(observed, before, 0660) {
		return errors.New("generated cache file identity changed; refuse normalization")
	}
	if e = syscall.Fchmod(fd, 0600); e != nil {
		return errors.New("failed to normalize generated kubectl cache file")
	}
	if e = syscall.Fstat(fd, &after); e != nil || !sameCacheFile(before, after, 0600) {
		return errors.New("normalized cache file could not be verified")
	}
	return nil
}
