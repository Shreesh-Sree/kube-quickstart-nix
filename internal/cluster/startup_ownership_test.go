//go:build linux

package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestExistingUpLocalFailureDoesNotStop(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	l, e := openLocation(root, "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	s := fixtureState(t, "trial")
	// Actual ephemeral localhost listening sockets, no service or API
	// protocol. Client validation fails before any connection is made.
	api, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer api.Close()
	demo, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer demo.Close()
	s.APIPort = api.Addr().(*net.TCPAddr).Port
	s.DemoPort = demo.Addr().(*net.TCPAddr).Port
	if e = recordData(l, s, "fixture-mapping"); e != nil {
		t.Fatal(e)
	}
	if e = writePrivate(l.path("data/kubeconfig"), fixture(t, 6443)); e != nil {
		t.Fatal(e)
	}
	if _, e = clientEnvironment(l, s); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink("missing", l.path("data/client-home/cache/unsafe")); e != nil {
		t.Fatal(e)
	}
	if e = l.save(s); e != nil {
		t.Fatal(e)
	}
	m, stop := fakeBusyManager(t, s)
	m.cgroupRoot = t.TempDir()
	cg := filepath.Join(m.cgroupRoot, s.ServerCGroup)
	if e = os.MkdirAll(cg, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(cg, "memory.swap.max"), []byte("0\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(cg, "pids.max"), []byte("2048\n"), 0600); e != nil {
		t.Fatal(e)
	}
	o := options{name: s.Name, api: s.APIPort, demo: s.DemoPort, memory: s.Memory, cores: s.Cores, swapMiB: *s.SwapMiB, pidLimits: *s.PIDLimits, timeout: 2 * time.Second}
	r := runtimeConfig{version: s.Runtime, client: s.Client, launcher: s.Launcher}
	before, e := os.ReadFile(l.path("state.json"))
	if e != nil {
		t.Fatal(e)
	}
	start := time.Now()
	e = up(context.Background(), m, l, o, r, "", io.Discard)
	var local *localReadinessFailure
	if !errors.As(e, &local) || !strings.Contains(e.Error(), "existing cluster not stopped") || time.Since(start) > time.Second {
		t.Fatalf("existing health check did not promptly refuse safely: %v", e)
	}
	if _, e = os.Stat(stop); !os.IsNotExist(e) {
		t.Fatal("existing unit was stopped")
	}
	after, e := os.ReadFile(l.path("state.json"))
	if e != nil || string(before) != string(after) {
		t.Fatal("existing identity changed")
	}
}

func TestReadinessCleanupOnlyNewInvocation(t *testing.T) {
	for _, newlyLaunched := range []bool{false, true} {
		for _, cancelFirst := range []bool{false, true} {
			name := "existing"
			if newlyLaunched {
				name = "new"
			}
			if cancelFirst {
				name += "-canceled"
			}
			t.Run(name, func(t *testing.T) {
				l, e := openLocation(filepath.Join(t.TempDir(), "state"), "trial", true)
				if e != nil {
					t.Fatal(e)
				}
				defer l.close()
				s := fixtureState(t, "trial")
				m, stop := fakeBusyManager(t, s)
				gate, _ := newReadinessGate(context.Background(), time.Second)
				defer gate.cancel()
				if cancelFirst {
					gate.requestCancel()
				}
				closed := false
				e = finishCheckFailure(m, l, s, gate, func() { closed = true }, &localReadinessFailure{"synthetic local failure"}, true, newlyLaunched)
				if e == nil || !closed {
					t.Fatal("missing terminal failure")
				}
				if cancelFirst && !strings.Contains(e.Error(), "canceled") {
					t.Fatal("cancellation lost", e)
				}
				_, err := os.Stat(stop)
				if newlyLaunched && err != nil || !newlyLaunched && !os.IsNotExist(err) {
					t.Fatal("incorrect stop scope", err)
				}
			})
		}
	}
}

func TestLaunchRefusesNewlyObservedActiveUnit(t *testing.T) {
	l, e := openLocation(filepath.Join(t.TempDir(), "state"), "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	s := fixtureState(t, "trial")
	m, stop := fakeBusyManager(t, s)
	s.ServerInvocation = ""
	s.ServerCGroup = ""
	if inv, e := m.launch(l, s, nil, ""); e == nil || inv != "" {
		t.Fatal("adopted previously unrecorded active unit")
	}
	if _, e = os.Stat(stop); !os.IsNotExist(e) {
		t.Fatal("unexpected stop")
	}
}

// Subprocess helper receives real signals from the parent test only. It
// uses the same signal context and readiness controller as up, with a
// private fake manager and no live Kubernetes service.
func TestStartupInterruptProcessHelper(t *testing.T) {
	if os.Getenv("NIXNETES_TEST_INTERRUPT_HELPER") != "1" {
		return
	}
	ctx, stop := startupInterruptContext()
	defer stop()
	l, e := openLocation(os.Getenv("NIXNETES_TEST_ROOT"), "trial", false)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	s, e := l.read()
	if e != nil {
		t.Fatal(e)
	}
	m := manager{ctl: os.Getenv("NIXNETES_TEST_FAKE_CTL"), separateTerminalGroup: true}
	if e = os.WriteFile(os.Getenv("NIXNETES_TEST_INTERRUPT_READY"), []byte("ready"), 0600); e != nil {
		t.Fatal(e)
	}
	if os.Getenv("NIXNETES_TEST_CANCEL_BEFORE_ENDPOINT") == "1" {
		// Deterministic early-cancellation case: do not depend on a
		// host/sandbox permitting abstract Unix cancel endpoints.
		select {
		case <-ctx.Done():
		case <-time.After(3 * time.Second):
			t.Fatal("signal did not cancel startup before endpoint")
		}
	}
	e = waitReadiness(ctx, m, l, s, options{timeout: 10 * time.Second}, io.Discard, os.Getenv("NIXNETES_TEST_NEW") == "1")
	if e == nil || !strings.Contains(e.Error(), "canceled") {
		t.Fatalf("expected signal cancellation: %v", e)
	}
	if os.Getenv("NIXNETES_TEST_NEW") == "1" {
		if !strings.Contains(e.Error(), "exact owned unit stopped") {
			t.Fatal("new startup cleanup not verified", e)
		}
		if s.Learner && !strings.Contains(e.Error(), "no managed learner or admin credential exports remain") {
			t.Fatal("fresh learner cleanup unconfirmed", e)
		}
	} else if !strings.Contains(e.Error(), "existing cluster not stopped") {
		t.Fatal("existing cluster protection lost", e)
	}
}

func TestActualStartupSignals(t *testing.T) {
	testActualStartupSignals(t, false, false)
}

func TestActualStartupSignalsBeforeEndpoint(t *testing.T) {
	testActualStartupSignals(t, true, false)
}

func TestActualLearnerHangupBeforeEndpoint(t *testing.T) {
	testActualStartupSignals(t, true, true)
}

// A foreground-hangup fixture must not accidentally inherit SIG_IGN from
// the test runner (for example, nohup). GNU env can restore the disposition
// before exec without changing this test process or production behavior.
func foregroundSignalFixture(t *testing.T, ctx context.Context, sig os.Signal, exe string, args ...string) *exec.Cmd {
	t.Helper()
	if sig == syscall.SIGHUP && signal.Ignored(syscall.SIGHUP) {
		env, err := exec.LookPath("env")
		if err != nil {
			t.Skip("foreground HUP fixture requires a signal-resetting env when HUP is inherited ignored")
		}
		t.Log("resetting inherited ignored HUP for foreground child fixture")
		return exec.CommandContext(ctx, env, append([]string{"--default-signal=HUP", exe}, args...)...)
	}
	return exec.CommandContext(ctx, exe, args...)
}

func testActualStartupSignals(t *testing.T, beforeEndpoint, learner bool) {
	t.Helper()
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	signals := []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}
	launches := []bool{false, true}
	if learner {
		signals = []os.Signal{syscall.SIGHUP}
		launches = []bool{true}
	}
	for _, sig := range signals {
		for _, newlyLaunched := range launches {
			name := sig.String() + "-existing"
			if newlyLaunched {
				name = sig.String() + "-new"
			}
			t.Run(name, func(t *testing.T) {
				root := filepath.Join(t.TempDir(), "state")
				l, e := openLocation(root, "trial", true)
				if e != nil {
					t.Fatal(e)
				}
				s := fixtureState(t, "trial")
				if learner {
					s.Learner, s.Schema = true, learnerSchema
					if e = recordData(l, s, "fixture-mapping"); e != nil {
						l.close()
						t.Fatal(e)
					}
					for _, p := range []string{"data/kubeconfig", learnerCredentialName, "kubeconfig.json", "server.log", "data/pki"} {
						if e = writePrivate(l.path(p), []byte("synthetic")); e != nil {
							l.close()
							t.Fatal(e)
						}
					}
				}
				if e = l.save(s); e != nil {
					l.close()
					t.Fatal(e)
				}
				l.close()
				m, stop := fakeBusyManager(t, s)
				ready := filepath.Join(t.TempDir(), "ready")
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				cmd := foregroundSignalFixture(t, ctx, sig, exe, "-test.run=^TestStartupInterruptProcessHelper$", "-test.v")
				cmd.Env = append(os.Environ(), "NIXNETES_TEST_INTERRUPT_HELPER=1", "NIXNETES_TEST_ROOT="+root, "NIXNETES_TEST_FAKE_CTL="+m.ctl, "NIXNETES_TEST_INTERRUPT_READY="+ready)
				if beforeEndpoint {
					cmd.Env = append(cmd.Env, "NIXNETES_TEST_CANCEL_BEFORE_ENDPOINT=1")
				}
				if newlyLaunched {
					cmd.Env = append(cmd.Env, "NIXNETES_TEST_NEW=1")
				} else {
					cmd.Env = append(cmd.Env, "NIXNETES_TEST_NEW=0")
				}
				var output strings.Builder
				cmd.Stdout = &output
				cmd.Stderr = &output
				if e = cmd.Start(); e != nil {
					t.Fatal(e)
				}
				done := make(chan error, 1)
				go func() { done <- cmd.Wait() }()
				deadline := time.Now().Add(3 * time.Second)
				for {
					if _, e = os.Stat(ready); e == nil {
						break
					}
					if time.Now().After(deadline) {
						cancel()
						<-done
						t.Fatal("signal helper was not ready")
					}
					select {
					case err := <-done:
						t.Fatal("signal helper exited early", err, output.String())
					case <-time.After(10 * time.Millisecond):
					}
				}
				// Only signal our owned child process, never the test/host
				// process group. The marker precedes readiness entry so
				// delivery may occur before or during gate setup.
				if e = cmd.Process.Signal(sig); e != nil {
					cancel()
					<-done
					t.Fatal(e)
				}
				select {
				case e = <-done:
					if e != nil {
						t.Fatal("signal helper failed", e, output.String())
					}
				case <-ctx.Done():
					<-done
					t.Fatal("signal cleanup timeout")
				}
				_, err := os.Stat(stop)
				if newlyLaunched && err != nil || !newlyLaunched && !os.IsNotExist(err) {
					t.Fatal("incorrect signal stop scope", err)
				}
				reopened, err := openLocation(root, "trial", false)
				if err != nil {
					t.Fatal("lock not released after terminal cleanup", err)
				}
				defer reopened.close()
				if learner {
					for _, p := range []string{"data/kubeconfig", learnerCredentialName, "kubeconfig.json"} {
						if _, err := os.Lstat(reopened.path(p)); !os.IsNotExist(err) {
							t.Fatal("synthetic learner export retained", p, err)
						}
					}
					for _, p := range []string{"server.log", "data/pki"} {
						if got, err := os.ReadFile(reopened.path(p)); err != nil || string(got) != "synthetic" {
							t.Fatal("private diagnostic/PKI fixture changed", p, err)
						}
					}
					got, err := reopened.read()
					if err != nil || got.ServerInvocation != s.ServerInvocation || got.ServerCGroup != s.ServerCGroup {
						t.Fatal("recorded identity not retained", err)
					}
				}
			})
		}
	}
}

// In-flight launch fixture: the runner and unit observer are harmless shell
// scripts. No systemd command is executed and no actual cgroup is created.
func TestSignalLaunchProcessHelper(t *testing.T) {
	if os.Getenv("NIXNETES_TEST_LAUNCH_HELPER") != "1" {
		return
	}
	ctx, stop := startupInterruptContext()
	defer stop()
	l, e := openLocation(os.Getenv("NIXNETES_TEST_ROOT"), "trial", false)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	s, e := l.read()
	if e != nil {
		t.Fatal(e)
	}
	m := manager{ctl: os.Getenv("NIXNETES_TEST_FAKE_CTL"), run: os.Getenv("NIXNETES_TEST_FAKE_RUN"), cgroupRoot: os.Getenv("NIXNETES_TEST_FAKE_CGROUP"), separateTerminalGroup: true}
	s.ServerInvocation, e = m.launch(l, s, nil, "")
	if e != nil {
		t.Fatal(e)
	}
	if ctx.Err() == nil {
		t.Fatal("interrupt did not reach parent during launch")
	}
	if e = recordLaunched(m, l, s); e != nil {
		t.Fatal(e)
	}
	e = waitReadiness(ctx, m, l, s, options{timeout: time.Second}, io.Discard, true)
	if e == nil || !strings.Contains(e.Error(), "startup canceled") || !strings.Contains(e.Error(), "exact owned unit stopped") {
		t.Fatal("known launch cleanup failed", e)
	}
}
func TestSignalDuringLaunchObservesExactInvocation(t *testing.T) {
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			signalDuringLaunchObservesExactInvocation(t, sig)
		})
	}
}

func signalDuringLaunchObservesExactInvocation(t *testing.T, sig os.Signal) {
	t.Helper()
	bash, e := exec.LookPath("bash")
	if e != nil {
		t.Skip("bash unavailable")
	}
	sleep, e := exec.LookPath("sleep")
	if e != nil {
		t.Skip("sleep unavailable")
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	root := filepath.Join(dir, "state")
	l, e := openLocation(root, "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	s := fixtureState(t, "trial")
	knownInvocation, knownGroup := s.ServerInvocation, s.ServerCGroup
	s.ServerInvocation = ""
	s.ServerCGroup = ""
	if e = l.save(s); e != nil {
		l.close()
		t.Fatal(e)
	}
	l.close()
	ctl, runner := filepath.Join(dir, "systemctl"), filepath.Join(dir, "systemd-run")
	active, stop, ready, release := filepath.Join(dir, "active"), filepath.Join(dir, "stop"), filepath.Join(dir, "ready"), filepath.Join(dir, "release")
	body := "#!" + bash + "\n" + fmt.Sprintf("ACTIVE=%q\nSTOP=%q\nDESC=%q\nINV=%q\nCG=%q\n", active, stop, s.description(), knownInvocation, knownGroup) + `set -eu
if [[ "$2" == stop ]];then printf 'yes' > "$STOP";exit;fi
[[ "$2" == show ]] || exit 90
if [[ ! -e "$ACTIVE" || -e "$STOP" ]];then printf 'LoadState=not-found\nActiveState=inactive\n';exit;fi
printf 'LoadState=loaded\nActiveState=active\nDescription=%s\nInvocationID=%s\nControlGroup=%s\n' "$DESC" "$INV" "$CG"
`
	if e = os.WriteFile(ctl, []byte(body), 0700); e != nil {
		t.Fatal(e)
	}
	body = "#!" + bash + "\n" + fmt.Sprintf("ACTIVE=%q\nREADY=%q\nRELEASE=%q\nSLEEP=%q\n", active, ready, release, sleep) + `set -eu
printf '%s' "$$" > "$READY"
while [[ ! -e "$RELEASE" ]]; do "$SLEEP" 0.05; done
printf yes > "$ACTIVE"
`
	if e = os.WriteFile(runner, []byte(body), 0700); e != nil {
		t.Fatal(e)
	}
	cgroot := filepath.Join(dir, "cgroups")
	cg := filepath.Join(cgroot, knownGroup)
	if e = os.MkdirAll(cg, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(cg, "memory.swap.max"), []byte("0\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(cg, "pids.max"), []byte("2048\n"), 0600); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := foregroundSignalFixture(t, ctx, sig, exe, "-test.run=^TestSignalLaunchProcessHelper$", "-test.v")
	cmd.Env = append(os.Environ(), "NIXNETES_TEST_LAUNCH_HELPER=1", "NIXNETES_TEST_ROOT="+root, "NIXNETES_TEST_FAKE_CTL="+ctl, "NIXNETES_TEST_FAKE_RUN="+runner, "NIXNETES_TEST_FAKE_CGROUP="+cgroot)
	var output strings.Builder
	cmd.Stdout = &output
	cmd.Stderr = &output
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	// Always release the harmless runner if this test fails early.
	defer os.WriteFile(release, []byte("release"), 0600)
	deadline := time.Now().Add(3 * time.Second)
	var runnerPID int
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(ready)
		if err == nil {
			runnerPID, _ = strconv.Atoi(string(raw))
			if runnerPID != 0 {
				break
			}
		}
		select {
		case err := <-done:
			t.Fatal("launch helper exited early", err, output.String())
		case <-time.After(10 * time.Millisecond):
		}
	}
	if runnerPID == 0 {
		t.Fatal("fake launch helper did not start")
	}
	grp, e := syscall.Getpgid(runnerPID)
	pgrp, err := syscall.Getpgid(cmd.Process.Pid)
	if e != nil || err != nil || grp != runnerPID || grp == pgrp {
		t.Fatal("launch helper not isolated from terminal process group", e, err)
	}
	if e = cmd.Process.Signal(sig); e != nil {
		t.Fatal(e)
	}
	// Give the Go signal context a chance to receive the interrupt
	// before the fake systemd-run reports a successful launch.
	time.Sleep(50 * time.Millisecond)
	if e = os.WriteFile(release, []byte("release"), 0600); e != nil {
		t.Fatal(e)
	}
	select {
	case e = <-done:
		if e != nil {
			t.Fatal("launch helper failed", e, output.String())
		}
	case <-ctx.Done():
		<-done
		t.Fatal("launch helper timed out")
	}
	if _, e = os.Stat(stop); e != nil {
		t.Fatal("exact known fake unit was not stopped", e)
	}
	l, e = openLocation(root, "trial", false)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	got, e := l.read()
	if e != nil || got.ServerInvocation != knownInvocation || got.ServerCGroup != knownGroup {
		t.Fatal("recorded launch identity not retained", e)
	}
}

// The child inherits SIG_IGN from an explicit shell trap; startup must not
// turn a deliberate detached invocation back into a foreground hangup.
func TestInheritedIgnoredHangupHelper(t *testing.T) {
	if os.Getenv("NIXNETES_TEST_IGNORED_HUP") != "1" {
		return
	}
	if !signal.Ignored(syscall.SIGHUP) {
		t.Fatal("fixture did not inherit ignored hangup")
	}
	ctx, stop := startupInterruptContext()
	defer stop()
	if !signal.Ignored(syscall.SIGHUP) {
		t.Fatal("startup overrode inherited ignored hangup")
	}
	if e := os.WriteFile(os.Getenv("NIXNETES_TEST_HUP_READY"), []byte("ready"), 0600); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if ctx.Err() != nil {
			t.Fatal("ignored hangup canceled detached startup")
		}
		if _, e := os.Stat(os.Getenv("NIXNETES_TEST_HUP_RELEASE")); e == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("parent did not release fixture")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestStartupPreservesInheritedIgnoredHangup(t *testing.T) {
	bash, e := exec.LookPath("bash")
	if e != nil {
		t.Skip("bash unavailable")
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	ready, release := filepath.Join(dir, "ready"), filepath.Join(dir, "release")
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bash, "--noprofile", "--norc", "-c", `trap '' HUP; exec "$@"`, "fixture", exe, "-test.run=^TestInheritedIgnoredHangupHelper$", "-test.v")
	cmd.Env = append(os.Environ(), "NIXNETES_TEST_IGNORED_HUP=1", "NIXNETES_TEST_HUP_READY="+ready, "NIXNETES_TEST_HUP_RELEASE="+release)
	var output strings.Builder
	cmd.Stdout = &output
	cmd.Stderr = &output
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, e = os.Stat(ready); e == nil {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatal("ignored HUP fixture not ready")
		}
		select {
		case e := <-done:
			t.Fatal("fixture exited early", e, output.String())
		case <-time.After(10 * time.Millisecond):
		}
	}
	// Only the owned child is signaled. SIG_IGN is independently checked
	// inside the actual Go subprocess before readiness.
	if e = cmd.Process.Signal(syscall.SIGHUP); e != nil {
		cancel()
		<-done
		t.Fatal(e)
	}
	if e = os.WriteFile(release, []byte("release"), 0600); e != nil {
		cancel()
		<-done
		t.Fatal(e)
	}
	select {
	case e = <-done:
		if e != nil {
			t.Fatal("ignored HUP fixture failed", e, output.String())
		}
	case <-ctx.Done():
		<-done
		t.Fatal("ignored HUP fixture timed out")
	}
}
