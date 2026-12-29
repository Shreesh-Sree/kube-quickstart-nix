//go:build linux

package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// These are conservative lab-target budgets, not measured runtime capacity.
// Tasks are kernel PIDs including threads, not just visible processes.
const pidReserve = 768

type pidLimits struct {
	TasksMax   int `json:"tasks_max"`
	PodMaxPIDs int `json:"pod_max_pids"`
	MaxPods    int `json:"max_pods"`
}

var defaultPIDLimits = pidLimits{2048, 128, 10}

func (p pidLimits) validate() error {
	// Check bounded ranges before multiplication to eliminate overflow.
	if p.TasksMax < 1024 || p.TasksMax > 8192 || p.PodMaxPIDs < 64 || p.PodMaxPIDs > 512 || p.MaxPods < 4 || p.MaxPods > 30 {
		return errors.New("invalid PID budget: tasks-max 1024–8192, pod-max-pids 64–512, max-pods 4–30 required")
	}
	if p.PodMaxPIDs*p.MaxPods+pidReserve > p.TasksMax {
		return fmt.Errorf("PID budget must reserve %d non-pod tasks in addition to max-pods × pod-max-pids", pidReserve)
	}
	return nil
}

func (m manager) verifyPIDLimit(s *State) error {
	if s.PIDLimits == nil {
		return errors.New("legacy state has no verified PID cap; stop and recreate")
	}
	if err := s.PIDLimits.validate(); err != nil {
		return err
	}
	cg := s.ServerCGroup
	if !strings.HasPrefix(cg, "/user.slice/") || filepath.Clean(cg) != cg || !strings.HasSuffix(cg, "/"+s.serverUnit()) {
		return errors.New("invalid managed cgroup for PID verification")
	}
	root := m.cgroupRoot
	if root == "" {
		root = "/sys/fs/cgroup"
	}
	path := filepath.Join(root, cg, "pids.max")
	// Read only the actual cgroup control file; a symlink or oversized/malformed
	// fake response cannot manufacture a verified cap. Kernel cgroup files have
	// zero stat size, so bound the read rather than requiring nonzero size.
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("delegated pids.max unavailable; PID limit unverified: %w", err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return errors.New("delegated pids.max is not a regular control file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 65))
	if err != nil || len(raw) > 64 {
		return errors.New("delegated pids.max read invalid")
	}
	if strings.TrimSpace(string(raw)) != strconv.Itoa(s.PIDLimits.TasksMax) {
		return errors.New("managed service PID cap differs from requested finite limit; stop and inspect")
	}
	return nil
}

func (m manager) verifyResourceLimits(s *State) error {
	if err := m.verifySwapLimit(s); err != nil {
		return err
	}
	return m.verifyPIDLimit(s)
}

// confirmReadyGeneration rechecks the exact unit and both recorded caps at
// the terminal readiness boundary. allowStop permits only a scoped cleanup
// attempt of an already-recorded invocation; that path must verify it again.
// A positive identity mismatch never triggers cleanup.
func (m manager) confirmReadyGeneration(ctx context.Context, s *State) (allowStop bool, err error) {
	if !validToken.MatchString(s.ServerInvocation) {
		return false, errors.New("active unit invocation not recorded")
	}
	u, err := m.showContext(ctx, s.serverUnit())
	if err != nil {
		return true, err
	}
	if err := verifyOwned(u, s.description(), s.ServerInvocation); err != nil {
		return false, err
	}
	if (u.CGroup != "" && u.CGroup != s.ServerCGroup) || (u.running() && u.CGroup == "") {
		return false, errors.New("owned unit cgroup identity changed")
	}
	// Lifecycle cleanup deliberately treats transitional active states as
	// running, but they must not satisfy terminal service readiness.
	if u.Load != "loaded" || u.Active != "active" {
		return true, errors.New("owned unit not loaded and active at readiness")
	}
	if err := m.verifyResourceLimits(s); err != nil {
		return true, err
	}
	if contextExpired(ctx) {
		if err := ctx.Err(); err != nil {
			return true, err
		}
		return true, context.DeadlineExceeded
	}
	return true, nil
}
