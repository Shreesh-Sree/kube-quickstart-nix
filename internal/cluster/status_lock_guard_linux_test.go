//go:build linux

package cluster

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Run the FIFO fixture in an exact test subprocess. A regression omitting
// O_NONBLOCK cannot hang the parent or leave a reader on a real host object.
func TestStatusRetryLockGuardFIFOHelper(t *testing.T) {
	for _, arg := range os.Args {
		if arg == "--status-lock-fifo-fixture" {
			l, s := statusYieldFixture(t)
			lockPath := filepath.Join(l.root, ".lock")
			if err := os.Rename(lockPath, lockPath+".old"); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(lockPath, 0600); err != nil {
				t.Fatal(err)
			}
			paused := false
			err := statusRetryYield(context.Background(), l, s, func(context.Context) error { paused = true; return nil })
			if err == nil || paused || l.lock == nil {
				t.Fatal("unexpected FIFO accepted or prior lock released")
			}
			return
		}
	}
}
func TestStatusRetryLockGuardNonblockingFIFO(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, fixtureBinary(t), "-test.run=^TestStatusRetryLockGuardFIFOHelper$", "--", "--status-lock-fifo-fixture")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("FIFO guard did not promptly refuse: %v %s", err, output)
	}
}

func TestStatusRetryLockGuardRejectsUnsafeIdentity(t *testing.T) {
	for _, mode := range []string{"mode", "hardlink", "symlink"} {
		t.Run(mode, func(t *testing.T) {
			l, s := statusYieldFixture(t)
			lockPath := filepath.Join(l.root, ".lock")
			switch mode {
			case "mode":
				if err := os.Chmod(lockPath, 0644); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(lockPath, lockPath+".link"); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(lockPath, lockPath+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(lockPath+".old", lockPath); err != nil {
					t.Fatal(err)
				}
			}
			original := l.lock
			paused := false
			err := statusRetryYield(context.Background(), l, s, func(context.Context) error { paused = true; return nil })
			if err == nil || paused || l.lock != original {
				t.Fatal("unsafe lock accepted, paused or dropped")
			}
		})
	}
}

func TestStatusRetryLockCloseErrorClearsOwnership(t *testing.T) {
	l, _ := statusYieldFixture(t)
	if err := l.lock.Close(); err != nil {
		t.Fatal(err)
	}
	// Actual second Close fails; tracked ownership must be cleared even
	// when the descriptor's release result is ambiguous.
	if err := releaseStatusLock(l); err == nil || l.lock != nil {
		t.Fatal("close error retained a claimed lifecycle lock")
	}
}
