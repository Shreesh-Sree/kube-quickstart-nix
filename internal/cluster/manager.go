//go:build linux

package cluster

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type unitInfo struct {
	Load, Active, Description, Invocation, CGroup string
}

func parseUnitInfo(raw string) unitInfo {
	m := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			m[k] = v
		}
	}
	return unitInfo{m["LoadState"], m["ActiveState"], m["Description"], strings.ReplaceAll(m["InvocationID"], "-", ""), m["ControlGroup"]}
}
func (u unitInfo) running() bool {
	return u.Active == "active" || u.Active == "activating" || u.Active == "deactivating" || u.Active == "reloading"
}
func verifyOwned(u unitInfo, description, expected string) error {
	if u.Load == "not-found" || u.Load == "" {
		if u.running() {
			return errors.New("active unit has no load identity")
		}
		return nil
	}
	if u.Description != description {
		return errors.New("refusing mismatched user unit identity")
	}
	if u.running() && (!validToken.MatchString(u.Invocation) || (expected != "" && u.Invocation != expected)) {
		return errors.New("refusing mismatched invocation identity")
	}
	return nil
}

type manager struct {
	ctl, run, probe, cgroupRoot string
	separateTerminalGroup       bool
}

func managerFromEnv() (manager, error) {
	m := manager{ctl: os.Getenv("NIXNETES_SYSTEMCTL"), run: os.Getenv("NIXNETES_SYSTEMD_RUN"), probe: os.Getenv("NIXNETES_DELEGATION_PROBE"), cgroupRoot: "/sys/fs/cgroup"}
	for _, p := range []string{m.ctl, m.run, m.probe} {
		if !isStorePath(p) || syscall.Access(p, 1) != nil {
			return m, errors.New("systemd tools missing; use the Nix flake package")
		}
	}
	return m, nil
}
func systemdEnv() []string {
	// The local user bus is intentionally the only managed system scope.
	env := []string{"HOME=" + os.Getenv("HOME"), "PATH=" + os.Getenv("PATH"), "LANG=C.UTF-8"}
	for _, k := range []string{"XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "USER", "LOGNAME"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}
func (m manager) call(timeout time.Duration, p string, args ...string) (string, error) {
	return m.callContext(context.Background(), timeout, p, args...)
}
func (m manager) callContext(parent context.Context, timeout time.Duration, p string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	if contextExpired(ctx) {
		return "", context.DeadlineExceeded
	}
	cmd := exec.CommandContext(ctx, p, args...)
	if m.separateTerminalGroup {
		// Noninteractive helpers during up must survive the terminal
		// signal to the CLI long enough to observe launch identity;
		// the existing CommandContext bounds each direct child.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	cmd.Env = systemdEnv()
	b, e := cmd.CombinedOutput()
	if contextExpired(ctx) {
		if ctx.Err() != nil {
			return string(b), ctx.Err()
		}
		return string(b), context.DeadlineExceeded
	}
	return string(b), e
}
func (m manager) show(name string) (unitInfo, error) {
	return m.showContext(context.Background(), name)
}
func (m manager) showContext(parent context.Context, name string) (unitInfo, error) {
	out, e := m.callContext(parent, 5*time.Second, m.ctl, "--user", "show", "--property=LoadState,ActiveState,Description,InvocationID,ControlGroup", "--", name)
	u := parseUnitInfo(out)
	if contextExpired(parent) {
		return u, context.DeadlineExceeded
	}
	if u.Load == "not-found" {
		return u, nil
	}
	if e != nil {
		return u, fmt.Errorf("cannot inspect user unit: %w", e)
	}
	if u.Load == "" || u.Active == "" {
		return u, errors.New("could not determine user unit state")
	}
	return u, nil
}
func (m manager) launch(l *location, s *State, argv []string, hostPath string) (string, error) {
	name, expected := s.serverUnit(), s.ServerInvocation
	u, e := m.show(name)
	if e != nil {
		return "", e
	}
	if e = verifyOwned(u, s.description(), expected); e != nil {
		return "", e
	}
	if u.running() {
		return "", errors.New("unit became active before launch; refuse adoption")
	}
	if s.PIDLimits == nil {
		return "", errors.New("missing finite PID budget; choose a new cluster")
	}
	if e = s.PIDLimits.validate(); e != nil {
		return "", e
	}
	// Random, persisted unit name; never attach a workload to an existing unrelated unit.
	log := l.path("server.log")
	// Create private regular log before passing to the user-systemd manager.
	if e = writePrivate(log, nil); e != nil {
		return "", e
	}
	memory, quota := s.Memory, s.Cores*100
	if s.SwapMiB == nil {
		return "", errors.New("missing swap policy; choose a new cluster")
	}
	swap := strconv.Itoa(*s.SwapMiB) + "M"
	if *s.SwapMiB == 0 {
		swap = "0"
	}
	args := []string{"--user", "--quiet", "--collect", "--unit=" + name, "--description=" + s.description(),
		"--property=Type=exec", "--property=KillMode=control-group", "--property=TimeoutStopSec=45s", "--property=Restart=no",
		"--property=UMask=0077", "--property=StandardOutput=append:" + log, "--property=StandardError=append:" + log,
		"--property=MemoryMax=" + strconv.Itoa(memory) + "M", "--property=MemorySwapMax=" + swap, "--property=CPUQuota=" + strconv.Itoa(quota) + "%", "--property=TasksMax=" + strconv.Itoa(s.PIDLimits.TasksMax),
		"--setenv=PATH=" + hostPath, "--setenv=KUBECONFIG=/dev/null", "--property=Delegate=yes"}
	args = append(args, "--")
	args = append(args, argv...)
	if _, e = m.call(15*time.Second, m.run, args...); e != nil {
		return "", fmt.Errorf("failed to start owned user unit: %w; see %s", e, log)
	}
	u, e = m.show(name)
	if e != nil {
		return "", e
	}
	if e = verifyOwned(u, s.description(), ""); e != nil {
		return "", e
	}
	if !u.running() || !validToken.MatchString(u.Invocation) {
		return "", fmt.Errorf("owned unit exited during launch; see %s", log)
	}
	return u.Invocation, nil
}

// Read the actual owned cgroup cap, not only the configured property.
// The parent service limit applies to its descendants through cgroup v2.
func (m manager) verifySwapLimit(s *State) error {
	if s.SwapMiB == nil {
		return errors.New("legacy state has no verified swap cap; stop and recreate")
	}
	cg := s.ServerCGroup
	if !strings.HasPrefix(cg, "/user.slice/") || filepath.Clean(cg) != cg || !strings.HasSuffix(cg, "/"+s.serverUnit()) {
		return errors.New("invalid managed cgroup for swap verification")
	}
	root := m.cgroupRoot
	if root == "" {
		root = "/sys/fs/cgroup"
	}
	raw, e := os.ReadFile(filepath.Join(root, cg, "memory.swap.max"))
	if e != nil {
		return fmt.Errorf("delegated memory.swap.max unavailable; swap limit unverified: %w", e)
	}
	want := strconv.FormatInt(int64(*s.SwapMiB)*1024*1024, 10)
	if strings.TrimSpace(string(raw)) != want {
		return errors.New("managed service swap cap differs from requested limit; stop and inspect")
	}
	return nil
}
func (m manager) stopped(s *State, force bool, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return m.stoppedContext(ctx, s, force)
}
func (m manager) stoppedContext(ctx context.Context, s *State, force bool) error {
	if contextExpired(ctx) {
		return context.DeadlineExceeded
	}
	name, expected := s.serverUnit(), s.ServerInvocation
	recorded := s.ServerCGroup
	u, e := m.showContext(ctx, name)
	if e != nil {
		return e
	}
	if e = verifyOwned(u, s.description(), expected); e != nil {
		return e
	}
	canonicalGroup := func(group string) bool {
		return strings.HasPrefix(group, "/user.slice/") && filepath.Clean(group) == group && strings.HasSuffix(group, "/"+name)
	}
	if recorded != "" && !canonicalGroup(recorded) {
		return errors.New("invalid recorded user cgroup; stop refused, private state retained")
	}
	if u.CGroup != "" && (!canonicalGroup(u.CGroup) || (recorded != "" && u.CGroup != recorded)) {
		return errors.New("observed user cgroup differs from recorded identity; stop refused, private state retained")
	}
	if !u.running() {
		// A collected/inactive unit may no longer expose ControlGroup;
		// only here fall back to the recorded path to check emptiness.
		group := u.CGroup
		if group == "" {
			group = recorded
		}
		return cgroupEmpty(group)
	}
	if !validToken.MatchString(expected) {
		return errors.New("active unit invocation not recorded; stop refused, private state retained for inspection")
	}
	if !canonicalGroup(u.CGroup) || (recorded != "" && u.CGroup != recorded) {
		return errors.New("active unit cgroup missing or mismatched; stop refused, private state retained")
	}
	// An empty recorded group is permitted solely for recovery immediately
	// after launch: exact known invocation + description were verified
	// above and the observed cgroup is canonical. Preserve the observed
	// path for the post-stop emptiness check.
	group := u.CGroup

	if force {
		if _, e = m.callContext(ctx, 5*time.Second, m.ctl, "--user", "kill", "--kill-whom=all", "--signal=SIGKILL", "--", name); e != nil {
			return e
		}
	}
	if _, e = m.callContext(ctx, 60*time.Second, m.ctl, "--user", "stop", "--", name); e != nil {
		after, err := m.showContext(ctx, name)
		if err != nil || after.running() {
			return fmt.Errorf("user unit stop unconfirmed: %w", e)
		}
	}
	u, e = m.showContext(ctx, name)
	if e != nil {
		return e
	}
	if u.running() {
		return errors.New("unit still running; state retained")
	}
	if e = verifyOwned(u, s.description(), expected); e != nil {
		return e
	}
	if u.CGroup != "" && u.CGroup != group {
		return errors.New("user cgroup identity changed after stop; cleanup unconfirmed, private state retained")
	}
	return cgroupEmpty(group)
}
func cgroupEmpty(path string) error {
	if path == "" {
		return nil
	}
	if !strings.HasPrefix(path, "/user.slice/") || filepath.Clean(path) != path {
		return errors.New("unexpected user cgroup path; state retained")
	}
	b, e := os.ReadFile(filepath.Join("/sys/fs/cgroup", path, "cgroup.events"))
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	for _, line := range strings.Split(string(b), "\n") {
		if line == "populated 0" {
			return nil
		}
	}
	return errors.New("owned cgroup not empty; state retained")
}
