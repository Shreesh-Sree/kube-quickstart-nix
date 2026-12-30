//go:build linux

package cluster

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var errProbeNotObserved = errors.New("transient probe not observed")

const (
	delegationPreflightTimeout = 30 * time.Second
	namespacePreflightTimeout  = 10 * time.Second
)

// Capture only a bounded diagnostic prefix; never echo raw helper output.
type probeOutput struct{ buf bytes.Buffer }

func (p *probeOutput) String() string { return p.buf.String() }

func (p *probeOutput) Write(b []byte) (int, error) {
	if left := 4096 - p.buf.Len(); left > 0 {
		_, _ = p.buf.Write(b[:min(left, len(b))])
	}
	return len(b), nil
}
func runPreflight(parent context.Context, timeout time.Duration, env []string, program string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	if contextExpired(ctx) {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", context.DeadlineExceeded
	}
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	cmd.WaitDelay = time.Second
	var out probeOutput
	cmd.Stdout = &out
	cmd.Stderr = &out
	e := cmd.Run()
	if ctx.Err() != nil {
		return out.String(), ctx.Err()
	}
	if contextExpired(ctx) {
		return out.String(), context.DeadlineExceeded
	}
	return out.String(), e
}
func probeFailure(kind string, e error) error {
	if errors.Is(e, context.Canceled) {
		return fmt.Errorf("%s preflight canceled; no cluster created: %w", kind, context.Canceled)
	}
	if errors.Is(e, context.DeadlineExceeded) {
		return fmt.Errorf("%s preflight timed out; host support undetermined; no cluster created: %w", kind, context.DeadlineExceeded)
	}
	return fmt.Errorf("%s preflight failed; host support undetermined; no cluster created", kind)
}
func delegationFailure(out string, e error) error {
	if errors.Is(e, context.Canceled) || errors.Is(e, context.DeadlineExceeded) {
		return probeFailure("delegated user service", e)
	}
	// Only fixed controlled probe messages establish a specific failed check.
	for _, line := range strings.Split(out, "\n") {
		switch strings.TrimSpace(line) {
		case "missing delegated controller: cpu", "missing delegated controller: memory", "missing delegated controller: pids", "missing delegated controller: cpuset",
			"delegated memory.swap.max=0 not verified", "delegated pids.max=64 not verified":
			return fmt.Errorf("unsupported host: %s; no cluster created", strings.TrimSpace(line))
		}
	}
	return probeFailure("delegated user service", e)
}
func (m manager) ensureBus(parent context.Context) error {
	if _, e := runPreflight(parent, 5*time.Second, systemdEnv(), m.ctl, "--user", "show", "--property=Version"); e != nil {
		return probeFailure("systemd user manager", e)
	}
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return errors.New("cannot establish unique preflight identity; no cluster created")
	}
	token := hex.EncodeToString(nonce[:])
	unit := "nixnetes-preflight-" + token + ".service"
	description := "Nixnetes delegated preflight " + token
	// Service is itself bounded even if the systemd-run connection is lost.
	// No arbitrary unit is stopped; failure cleanup checks exact identity.
	args := []string{"--user", "--unit=" + unit, "--description=" + description, "--collect", "--wait", "--pipe", "--quiet",
		"--property=Type=exec", "--property=Delegate=yes", "--property=MemoryMax=64M", "--property=MemorySwapMax=0", "--property=CPUQuota=25%", "--property=TasksMax=64",
		"--property=TimeoutStartSec=30s", "--property=RuntimeMaxSec=30s", "--property=TimeoutStopSec=2s", "--property=KillMode=control-group", "--", m.probe}
	out, e := runPreflight(parent, delegationPreflightTimeout, systemdEnv(), m.run, args...)
	if e == nil {
		return nil
	}
	failure := delegationFailure(out, e)
	if ce := m.cleanupPreflight(unit, description); ce != nil {
		if errors.Is(ce, errProbeNotObserved) {
			if errors.Is(e, context.Canceled) || errors.Is(e, context.DeadlineExceeded) {
				return fmt.Errorf("%w; transient probe not observed (late start not excluded); service deadlines remain bounded", failure)
			}
		} else {
			return fmt.Errorf("%w; bounded transient probe cleanup could not be confirmed", failure)
		}
	}
	return failure
}

// On failed/aborted start, inspect exact random unit and description. It is
// never safe to stop an unowned unit or assume an inaccessible manager cleaned
// it. Unit start/runtime/stop caps are independent of client cancellation.
func (m manager) cleanupPreflight(unit, description string) error {
	return m.cleanupPreflightChecked(unit, description, cgroupEmpty)
}
func (m manager) cleanupPreflightChecked(unit, description string, empty func(string) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	show := func() (unitInfo, error) {
		raw, e := runPreflight(ctx, 3*time.Second, systemdEnv(), m.ctl, "--user", "show", "--property=LoadState,ActiveState,Description,InvocationID,ControlGroup", "--", unit)
		u := parseUnitInfo(raw)
		if e != nil && (u.Load != "not-found" || contextExpired(ctx)) {
			return unitInfo{}, e
		}
		if e := verifyOwned(u, description, ""); e != nil {
			return unitInfo{}, e
		}
		if u.Load != "not-found" && u.Load == "" {
			return unitInfo{}, errors.New("unknown probe unit")
		}
		return u, nil
	}
	u, e := show()
	if e != nil {
		return e
	}
	if !u.running() {
		if u.Load == "not-found" {
			return errProbeNotObserved
		}
		if u.Active == "inactive" || u.Active == "failed" {
			if u.CGroup != "" && (!strings.HasPrefix(u.CGroup, "/user.slice/") || filepath.Clean(u.CGroup) != u.CGroup || !strings.HasSuffix(u.CGroup, "/"+unit)) {
				return errors.New("unknown probe cgroup")
			}
			return empty(u.CGroup)
		}
		return errors.New("unknown probe state")
	}
	if !strings.HasPrefix(u.CGroup, "/user.slice/") || filepath.Clean(u.CGroup) != u.CGroup || !strings.HasSuffix(u.CGroup, "/"+unit) {
		return errors.New("unknown probe cgroup")
	}
	if _, e = runPreflight(ctx, 3*time.Second, systemdEnv(), m.ctl, "--user", "stop", "--", unit); e != nil {
		return e
	}
	after, e := show()
	if e != nil || after.running() || (after.Load != "not-found" && after.Active != "inactive" && after.Active != "failed") {
		return errors.New("probe stop unconfirmed")
	}
	if after.CGroup != "" && after.CGroup != u.CGroup {
		return errors.New("probe cgroup changed")
	}
	if after.Invocation != "" && after.Invocation != u.Invocation {
		return errors.New("probe invocation changed")
	}
	return empty(u.CGroup)
}
func namespacePreflight(parent context.Context, unshare, truth, path string) error {
	_, e := runPreflight(parent, namespacePreflightTimeout, []string{"PATH=" + path, "LANG=C.UTF-8"}, unshare, "--user", "--map-root-user", "--map-auto", "--net", "--mount", "--pid", "--cgroup", "--uts", "--ipc", "--fork", "--kill-child=SIGKILL", "--", truth)
	if e != nil {
		return probeFailure("isolated namespace", e)
	}
	return nil
}
