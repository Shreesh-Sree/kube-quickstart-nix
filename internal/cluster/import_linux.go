//go:build linux

package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func importToolsFromEnv() (nsenterPath, k3sPath string, err error) {
	nsenterPath = os.Getenv("NIXNETES_NSENTER")
	k3sPath = os.Getenv("NIXNETES_K3S")
	if !isStorePath(nsenterPath) || syscall.Access(nsenterPath, 1) != nil {
		return "", "", errors.New("pinned nsenter missing; use the Nix flake package")
	}
	if !isStorePath(k3sPath) || syscall.Access(k3sPath, 1) != nil {
		return "", "", errors.New("pinned k3s missing; use the Nix flake package")
	}
	return nsenterPath, k3sPath, nil
}

func sameNamespace(pid int, ns string) (bool, error) {
	selfNS, err := os.Readlink("/proc/self/ns/" + ns)
	if err != nil {
		return false, err
	}
	pidNS, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/%s", pid, ns))
	if err != nil {
		return false, err
	}
	return selfNS == pidNS, nil
}

func findContainerdTargetPID(cgroupRoot, serverCGroup string) (int, error) {
	if serverCGroup == "" || !strings.HasPrefix(serverCGroup, "/") {
		return 0, errors.New("missing owned server cgroup")
	}
	base := filepath.Join(cgroupRoot, filepath.Clean(serverCGroup))
	uid := uint32(os.Getuid())
	candidates := []string{
		filepath.Join(base, "evac", "cgroup.procs"),
		filepath.Join(base, "cgroup.procs"),
	}
	for _, procsFile := range candidates {
		raw, err := os.ReadFile(procsFile)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			pid, err := strconv.Atoi(strings.TrimSpace(line))
			if err != nil || pid <= 0 {
				continue
			}
			st, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
			if err != nil {
				continue
			}
			if sys, ok := st.Sys().(*syscall.Stat_t); !ok || sys.Uid != uid {
				continue
			}
			sameUser, err := sameNamespace(pid, "user")
			if err != nil || sameUser {
				continue
			}
			sameMnt, err := sameNamespace(pid, "mnt")
			if err != nil || sameMnt {
				continue
			}
			commBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
			if err != nil {
				continue
			}
			comm := strings.TrimSpace(string(commBytes))
			if comm == "containerd" || comm == "k3s-server" || comm == "k3s" {
				return pid, nil
			}
		}
	}
	return 0, errors.New("no isolated containerd process found in owned cgroup")
}

func importImageArchive(ctx context.Context, m manager, s *State, archivePath string, out, errout io.Writer) error {
	nsenterPath, k3sPath, err := importToolsFromEnv()
	if err != nil {
		return err
	}
	if archivePath == "" {
		return errors.New("import requires an image archive path")
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("cannot open image archive: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return errors.New("image archive must be a regular file")
	}
	pid, err := findContainerdTargetPID(m.cgroupRoot, s.ServerCGroup)
	if err != nil {
		return err
	}
	importCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	args := []string{
		"-U", "-m", "-p", "-S", "0", "-G", "0",
		"-t", strconv.Itoa(pid),
		"--",
		k3sPath, "ctr", "-n", "k8s.io", "images", "import", "-",
	}
	cmd := exec.CommandContext(importCtx, nsenterPath, args...)
	cmd.Env = []string{
		"PATH=/bin:/usr/bin",
		"HOME=/run/nixnetes-home",
		"LANG=C.UTF-8",
	}
	cmd.Stdin = f
	cmd.Stdout = out
	cmd.Stderr = errout
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return cmd.Run()
}
