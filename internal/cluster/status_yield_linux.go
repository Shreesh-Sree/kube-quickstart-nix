//go:build linux

package cluster

import (
	"context"
	"errors"
	"os"
	"reflect"
	"syscall"
	"time"
)

// Verify all lock attributes, not just a same-inode comparison against an
// earlier stat. An unexpected object is never accepted as lifecycle flock.
func validStatusLockIdentity(st os.FileInfo) bool {
	if st == nil || !st.Mode().IsRegular() {
		return false
	}
	raw, ok := st.Sys().(*syscall.Stat_t)
	return ok && raw.Mode&07777 == 0600 && raw.Uid == uint32(os.Getuid()) && raw.Nlink == 1
}

// Close can fail even after releasing its descriptor. Clear the tracked
// reference before attempting it: no later status path can assume ownership.
func releaseStatusLock(l *location) error {
	old := l.lock
	l.lock = nil
	if old == nil || old.Close() != nil {
		return errors.New("status lock release failed")
	}
	return nil
}

// Only between complete FAILED observations. All credential exports, client
// subprocesses and endpoint observations have returned before closure of the
// flock. Never explicitly unlock the shared OFD or accumulate successful
// readiness stages across a gap in lifecycle ownership.
func statusRetryYield(ctx context.Context, l *location, original *State, pause func(context.Context) error) error {
	if l.lock == nil || l.rootDir == nil || l.activePurgeIntent != nil || contextExpired(ctx) {
		return context.DeadlineExceeded
	}
	oldLock, err := l.lock.Stat()
	if err != nil || !validStatusLockIdentity(oldLock) {
		return errors.New("status lock identity unavailable")
	}
	// Keep an independently opened descriptor to the lock inode (not a
	// duplicate of the flock OFD), so deletion cannot cause inode reuse.
	guardFD, err := syscall.Openat(int(l.rootDir.Fd()), ".lock", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return errors.New("status lock identity unavailable")
	}
	lockIdentity := os.NewFile(uintptr(guardFD), l.root+"/.lock")
	defer lockIdentity.Close()
	guardStat, err := lockIdentity.Stat()
	if err != nil || !validStatusLockIdentity(guardStat) || !os.SameFile(oldLock, guardStat) {
		return errors.New("status lock identity changed")
	}
	// Retain an anchored cluster descriptor through the gap to avoid inode reuse.
	oldCluster, err := openPrivateChild(l.rootDir, l.name, false)
	if err != nil {
		return errors.New("status cluster identity unavailable")
	}
	defer oldCluster.Close()
	if err := releaseStatusLock(l); err != nil {
		return err
	}
	if err := pause(ctx); err != nil {
		return err
	}
	if contextExpired(ctx) {
		return context.DeadlineExceeded
	}
	if err := refusePendingPurge(l.rootDir); err != nil {
		return err
	}
	// Reopen the original lock, NEVER create a replacement during a retry.
	fd, err := syscall.Openat(int(l.rootDir.Fd()), ".lock", syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return errors.New("status lock unavailable after yielding")
	}
	next := os.NewFile(uintptr(fd), l.root+"/.lock")
	keep := false
	defer func() {
		if !keep {
			next.Close()
		}
	}()
	st, err := next.Stat()
	if err != nil || !validStatusLockIdentity(st) || !os.SameFile(oldLock, st) {
		return errors.New("status lock changed while yielded")
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return errLifecycleBusy
		}
		return errors.New("status lock reacquisition refused")
	}
	if err := refusePendingPurge(l.rootDir); err != nil {
		return err
	}
	newRoot, err := openPrivateDirectory(l.root)
	if err != nil {
		return errors.New("status root changed while yielded")
	}
	defer newRoot.Close()
	if samePrivateDirectory(l.rootDir, newRoot) != nil {
		return errors.New("status root changed while yielded")
	}
	newCluster, err := openPrivateChild(l.rootDir, l.name, false)
	if err != nil {
		return errors.New("status cluster changed while yielded")
	}
	defer newCluster.Close()
	if samePrivateDirectory(oldCluster, newCluster) != nil {
		return errors.New("status cluster changed while yielded")
	}
	state, err := l.read()
	if err != nil || !reflect.DeepEqual(original, state) {
		return errors.New("status state changed while yielded; retry explicitly")
	}
	if contextExpired(ctx) {
		return context.DeadlineExceeded
	}
	l.lock = next
	keep = true
	// inspectRunningStatus re-verifies generation, resource/mapping and
	// listeners before restarting the entire observation; no readiness reuse.
	return nil
}

func statusPause(ctx context.Context, interval time.Duration) error {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
