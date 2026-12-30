//go:build linux

// nixnetes-pg-lock acquires a nonblocking exclusive flock on the
// non-replaceable writer.lock inode and holds that open file description
// across execve into PostgreSQL.
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

const ext4Magic = 0xef53

func openCheckedLock(lockPath string) (*os.File, error) {
	if !filepath.IsAbs(lockPath) || filepath.Clean(lockPath) != lockPath {
		return nil, errors.New("lock path must be canonical absolute path")
	}
	dirPath := filepath.Dir(lockPath)
	base := filepath.Base(lockPath)
	dirFD, err := syscall.Open(dirPath, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open lock dir: %w", err)
	}
	defer syscall.Close(dirFD)

	var dirSt syscall.Stat_t
	if err := syscall.Fstat(dirFD, &dirSt); err != nil {
		return nil, err
	}
	if dirSt.Uid != 0 || dirSt.Gid != 999 || dirSt.Mode&07777 != 0550 {
		return nil, errors.New("lock dir must be 0:999 mode 0550")
	}

	fd, err := syscall.Openat(dirFD, base, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	f := os.NewFile(uintptr(fd), lockPath)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		f.Close()
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Uid != 0 || st.Gid != 999 || st.Mode&07777 != 0440 || st.Nlink != 1 || st.Size != 0 {
		f.Close()
		return nil, errors.New("lock file must be single-link empty regular file 0:999 mode 0440")
	}
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(fd, &fs); err != nil {
		f.Close()
		return nil, err
	}
	if uint64(fs.Type) != ext4Magic {
		f.Close()
		return nil, fmt.Errorf("unsupported lock backing filesystem type 0x%x", fs.Type)
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("exclusive writer lock busy: %w", err)
	}
	// Clear FD_CLOEXEC so the held file description survives execve into postgres.
	if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_SETFD, 0); errno != 0 {
		f.Close()
		return nil, fmt.Errorf("clear cloexec on writer lock: %w", errno)
	}
	return f, nil
}

func main() {
	if len(os.Args) < 4 || os.Args[2] != "--" {
		fmt.Fprintln(os.Stderr, "usage: nixnetes-pg-lock <lock-file> -- <command> [args...]")
		os.Exit(2)
	}
	lockPath := os.Args[1]
	target := os.Args[3]
	if !strings.HasPrefix(target, "/") {
		resolved, err := exec.LookPath(target)
		if err != nil {
			fmt.Fprintf(os.Stderr, "nixnetes-pg-lock: cannot resolve %q: %v\n", target, err)
			os.Exit(1)
		}
		target = resolved
	}
	f, err := openCheckedLock(lockPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "nixnetes-pg-lock: %v\n", err)
		os.Exit(1)
	}
	if err := syscall.Exec(target, os.Args[3:], os.Environ()); err != nil {
		f.Close()
		fmt.Fprintf(os.Stderr, "nixnetes-pg-lock: exec %s: %v\n", target, err)
		os.Exit(1)
	}
}
