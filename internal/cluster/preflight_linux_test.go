//go:build linux

package cluster

import (
	"context"
	"errors"
	"os"
	"os/exec"

	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Use the running test binary as a self-contained subprocess. No assumption
// about /bin/sh, coreutils sleep, PATH, or a particular Nix store location.
// Mark only after the helper has actually started and captured its arguments.
func TestPreflightFixtureHelper(t *testing.T) {
	var payload []string
	for i, arg := range os.Args {
		if arg == "--" {
			payload = os.Args[i+1:]
			break
		}
	}
	if len(payload) == 0 {
		return
	}
	if len(payload) < 2 {
		os.Exit(90)
	}
	mode, marker := payload[0], payload[1]
	switch mode {
	case "delegation-delayed":
		// Deliberately longer than the old fixed cancellation timer.
		time.Sleep(300 * time.Millisecond)
		if err := os.WriteFile(marker, []byte(strings.Join(payload[2:], "\n")+"\n"), 0600); err != nil {
			os.Exit(91)
		}
	case "delegation":
		if err := os.WriteFile(marker, []byte(strings.Join(payload[2:], "\n")+"\n"), 0600); err != nil {
			os.Exit(91)
		}
	default:
		if err := os.WriteFile(marker, []byte("started"), 0600); err != nil {
			os.Exit(91)
		}
	}
	switch mode {
	case "fast", "delegation":
		os.Exit(0)
	case "delayed-success":
		time.Sleep(50 * time.Millisecond)
		os.Exit(0)
	case "deadline", "cancel", "delegation-delayed":
		time.Sleep(30 * time.Second)
		os.Exit(92)
	case "failed":
		os.Stderr.WriteString("secret-token")
		os.Exit(1)
	default:
		os.Exit(93)
	}
}

func fixtureBinary(t *testing.T) string {
	t.Helper()
	p, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	p, err = filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Cancellation occurs only after a complete marker, never merely elapsed time.
// It is bounded; an absent/crashed helper fails the test instead of passing.
func awaitPreflightMarker(ctx context.Context, path, expected string) error {
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		raw, err := os.ReadFile(path)
		if err == nil && strings.Contains(string(raw), expected) {
			return nil
		}
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}
func TestPreflightProcessClassification(t *testing.T) {
	binary := fixtureBinary(t)
	for _, tc := range []struct {
		name    string
		timeout time.Duration
		want    error
	}{
		{"fast", 5 * time.Second, nil},
		{"delayed-success", 5 * time.Second, nil},
		{"deadline", 2 * time.Second, context.DeadlineExceeded},
		{"cancel", 10 * time.Second, context.Canceled},
		{"failed", 5 * time.Second, errors.New("failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			marker := filepath.Join(t.TempDir(), "started")
			var handshake <-chan error
			if tc.name == "cancel" {
				done := make(chan error, 1)
				handshake = done
				go func() {
					wait, stop := context.WithTimeout(ctx, 5*time.Second)
					defer stop()
					err := awaitPreflightMarker(wait, marker, "started")
					cancel()
					done <- err
				}()
			}
			start := time.Now()
			raw, e := runPreflight(ctx, tc.timeout, []string{"PATH="}, binary, "-test.run=^TestPreflightFixtureHelper$", "--", tc.name, marker)
			if handshake != nil {
				if err := <-handshake; err != nil {
					t.Fatal("helper never reached cancellation handshake", err)
				}
			}
			if b, err := os.ReadFile(marker); err != nil || string(b) != "started" {
				t.Fatal("fixture did not execute", err)
			}
			if tc.want == nil {
				if e != nil {
					t.Fatal(e)
				}
				return
			}
			if e == nil {
				t.Fatal("false success")
			}
			if tc.want == context.Canceled || tc.want == context.DeadlineExceeded {
				if !errors.Is(e, tc.want) {
					t.Fatal(e)
				}
			} else if !strings.Contains(raw, "secret-token") {
				t.Fatal("fixture failed before intended diagnostic")
			}
			if time.Since(start) > tc.timeout+2*time.Second {
				t.Fatal("probe unbounded")
			}
			d := delegationFailure(raw, e)
			if strings.Contains(d.Error(), "secret-token") || strings.Contains(d.Error(), "unsupported host") {
				t.Fatal("raw or false unsupported diagnostic", d)
			}
		})
	}
}
func TestPreflightFixedDiagnostics(t *testing.T) {
	e := errors.New("failure")
	for _, d := range []string{"missing delegated controller: cpu", "missing delegated controller: memory", "missing delegated controller: pids", "missing delegated controller: cpuset", "delegated memory.swap.max=0 not verified", "delegated pids.max=64 not verified"} {
		msg := delegationFailure("private-stderr\n"+d+"\nprivate-token", e).Error()
		if !strings.Contains(msg, "unsupported host: "+d) || strings.Contains(msg, "private-") {
			t.Fatal(msg)
		}
		for _, c := range []error{context.Canceled, context.DeadlineExceeded} {
			if x := delegationFailure(d, c); !errors.Is(x, c) || strings.Contains(x.Error(), "unsupported host") {
				t.Fatal(x)
			}
		}
	}
	var b probeOutput
	n, e := b.Write(make([]byte, 10000))
	if e != nil || n != 10000 || len(b.String()) != 4096 {
		t.Fatal("unbounded output")
	}
}
func TestPreflightCleanupOwnedOnly(t *testing.T) {
	unit := "nixnetes-preflight-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.service"
	desc := "Nixnetes delegated preflight aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, mode := range []string{"owned", "wrong-owner", "wrong-group", "not-found", "stop-fail", "still-active", "empty-fail"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			script := filepath.Join(dir, "ctl")
			log := filepath.Join(dir, "stopped")
			group := "/user.slice/user-1000.slice/user@1000.service/app.slice/" + unit
			observed := desc
			if mode == "wrong-owner" {
				observed = "foreign"
			}
			observedGroup := group
			if mode == "wrong-group" {
				observedGroup = "/user.slice/wrong.service"
			}
			active := "printf '%s\\n' 'LoadState=loaded' 'ActiveState=active' 'Description=" + observed + "' 'InvocationID=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'ControlGroup=" + observedGroup + "'"
			inactive := "printf '%s\\n' 'LoadState=not-found' 'ActiveState=inactive'"
			if mode == "not-found" {
				active = inactive
			}
			if mode == "still-active" {
				inactive = active
			}
			stop := "touch '" + log + "'; exit 0"
			if mode == "stop-fail" {
				stop = "exit 1"
			}
			src := "#!/bin/sh\ncase \"$2\" in\nshow) if test -e '" + log + "'; then " + inactive + "; else " + active + "; fi;;\nstop) " + stop + ";;\nesac\n"
			if e := os.WriteFile(script, []byte(src), 0700); e != nil {
				t.Fatal(e)
			}
			checked := false
			e := (manager{ctl: script}).cleanupPreflightChecked(unit, desc, func(s string) error {
				checked = true
				if mode == "empty-fail" {
					return errors.New("not empty")
				}
				return nil
			})
			if mode == "owned" {
				if e != nil || !checked {
					t.Fatal(e)
				}
			} else if e == nil {
				t.Fatal("unsafe cleanup confirmed")
			}
			_, err := os.Stat(log)
			if mode == "wrong-owner" || mode == "wrong-group" || mode == "not-found" {
				if !os.IsNotExist(err) {
					t.Fatal("foreign/absent unit stopped")
				}
			}
		})
	}
}
func TestPreflightDelegationArgumentsAndInterruptedCleanup(t *testing.T) {
	binary := fixtureBinary(t)
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	sh, err = filepath.Abs(sh)
	if err != nil {
		t.Fatal(err)
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }
	for _, mode := range []string{"success", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			ctl := filepath.Join(dir, "ctl")
			run := filepath.Join(dir, "run")
			log := filepath.Join(dir, "args")
			script := "#!" + sh + "\nif test \"$3\" = --property=Version; then exit 0; fi\nprintf '%s\\n' 'LoadState=not-found' 'ActiveState=inactive'\n"
			if e := os.WriteFile(ctl, []byte(script), 0700); e != nil {
				t.Fatal(e)
			}
			helperMode := "delegation"
			if mode == "cancel" {
				helperMode = "delegation-delayed"
			}
			script = "#!" + sh + "\nexec " + quote(binary) + " -test.run=^TestPreflightFixtureHelper$ -- " + helperMode + " " + quote(log) + " \"$@\"\n"
			if e := os.WriteFile(run, []byte(script), 0700); e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var handshake <-chan error
			if mode == "cancel" {
				done := make(chan error, 1)
				handshake = done
				go func() {
					wait, stop := context.WithTimeout(ctx, 10*time.Second)
					defer stop()
					err := awaitPreflightMarker(wait, log, "synthetic-test-probe\n")
					cancel()
					done <- err
				}()
			}
			e := (manager{ctl: ctl, run: run, probe: "synthetic-test-probe"}).ensureBus(ctx)
			if handshake != nil {
				if err := <-handshake; err != nil {
					t.Fatal("delegation fixture never reached argument handshake", err)
				}
			}
			if mode == "success" && e != nil {
				t.Fatal(e)
			}
			if mode == "cancel" && (!errors.Is(e, context.Canceled) || strings.Contains(e.Error(), "unsupported") ||
				!strings.Contains(e.Error(), "transient probe not observed (late start not excluded)")) {
				t.Fatal("expected cancellation and exact absent-unit cleanup diagnostic", e)
			}
			b, e := os.ReadFile(log)
			if e != nil {
				t.Fatal(e)
			}
			for _, want := range []string{"--unit=nixnetes-preflight-", "--description=Nixnetes delegated preflight ", "--collect", "--wait", "--pipe", "--property=Delegate=yes", "--property=MemoryMax=64M", "--property=MemorySwapMax=0", "--property=CPUQuota=25%", "--property=TasksMax=64", "--property=TimeoutStartSec=30s", "--property=RuntimeMaxSec=30s", "--property=TimeoutStopSec=2s", "--property=KillMode=control-group", "synthetic-test-probe"} {
				if !strings.Contains(string(b), want) {
					t.Fatal("missing argument", want)
				}
			}
		})
	}
}
