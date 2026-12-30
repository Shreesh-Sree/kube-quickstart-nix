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
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// All fixtures allocate their own disposable PTY. The test never operates
// on the real user's terminal, launches an external command or signals its
// own process group.
func fixturePTY(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("isolated PTY unavailable: %v", err)
	}
	t.Cleanup(func() { master.Close() })
	var unlock int32
	if err = terminalIoctl(master, syscall.TIOCSPTLCK, unsafe.Pointer(&unlock)); err != nil {
		t.Fatal(err)
	}
	var number uint32
	if err = terminalIoctl(master, syscall.TIOCGPTN, unsafe.Pointer(&number)); err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { slave.Close() })
	return master, slave
}

func TestClientTerminalRawChildFixture(t *testing.T) {
	if os.Getenv("NIXNETES_TEST_RAW_CHILD") != "1" {
		return
	}
	mode, err := terminalMode(os.Stdin)
	if err != nil {
		t.Fatal(err)
	}
	mode.Lflag &^= syscall.ICANON | syscall.ECHO | syscall.ISIG
	if err = terminalIoctl(os.Stdin, syscall.TCSETS, unsafe.Pointer(&mode)); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(os.Getenv("NIXNETES_TEST_RAW_MARKER"), []byte("raw"), 0600); err != nil {
		t.Fatal(err)
	}
	switch os.Getenv("NIXNETES_TEST_RAW_MODE") {
	case "success":
		os.Exit(0)
	case "failure":
		os.Exit(7)
	default:
		time.Sleep(20 * time.Second)
	}
}

func TestClientTerminalWrapperFixture(t *testing.T) {
	if os.Getenv("NIXNETES_TEST_TTY_WRAPPER") != "1" {
		return
	}
	mode := os.Getenv("NIXNETES_TEST_RAW_MODE")
	redirected := strings.HasPrefix(mode, "pipe-") || strings.HasPrefix(mode, "file-")
	var out io.Writer = os.Stdin
	if strings.HasPrefix(mode, "pipe-") {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		defer w.Close()
		out = w
		mode = strings.TrimPrefix(mode, "pipe-")
	} else if strings.HasPrefix(mode, "file-") {
		f, err := os.Create(filepath.Join(t.TempDir(), "transcript"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		out = f
		mode = strings.TrimPrefix(mode, "file-")
	}
	before, err := terminalMode(os.Stdin)
	if err != nil || before.Lflag&(syscall.ICANON|syscall.ECHO|syscall.ISIG) == 0 {
		t.Fatal("initial canonical terminal required", err)
	}
	ttyRequested := redirected && explicitClientTTY([]string{"exec", "-i", "-t", "fixture", "--", "sh"})
	guard := snapshotClientTerminal(os.Stdin, out, ttyRequested)
	if guard == nil || guard.group != syscall.Getpgrp() || guard.cancelOnly != redirected {
		t.Fatal("owned foreground terminal not observed")
	}
	var ctx context.Context
	var cancel context.CancelFunc
	if mode == "sigint" {
		ctx, cancel = startupInterruptContext()
	} else {
		ctx, cancel = context.WithCancel(context.Background())
	}
	defer cancel()
	lock, err := os.OpenFile(filepath.Join(t.TempDir(), "lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	marker := filepath.Join(t.TempDir(), "raw")
	if mode == "cancel" || mode == "sigint" {
		go func() {
			for !contextExpired(ctx) {
				if _, e := os.Stat(marker); e == nil {
					if mode == "sigint" {
						// Signal only this isolated wrapper, never a terminal group.
						_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
					} else {
						cancel()
					}
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cutoff := time.Time{}
	wall := 3 * time.Second
	if mode == "cutoff" {
		cutoff = time.Now().Add(2 * time.Second)
	}
	e := runUserClient(ctx, &location{lock: lock}, exe, []string{"-test.run=^TestClientTerminalRawChildFixture$"}, []string{
		"NIXNETES_TEST_RAW_CHILD=1", "NIXNETES_TEST_RAW_MARKER=" + marker, "NIXNETES_TEST_RAW_MODE=" + mode,
	}, os.Stdin, out, io.Discard, wall, cutoff, ttyRequested)
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("child did not actually set raw mode", err)
	}
	if mode == "success" && e != nil {
		t.Fatal(e)
	}
	if mode == "failure" {
		var ex *exec.ExitError
		if !errors.As(e, &ex) || ex.ExitCode() != 7 {
			t.Fatal(e)
		}
	}
	if mode == "timeout" || mode == "cutoff" {
		if !errors.Is(e, context.DeadlineExceeded) {
			t.Fatal(e)
		}
	}
	if (mode == "cancel" || mode == "sigint") && !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if errors.Is(e, errClientTerminalRestore) {
		t.Fatal(e)
	}
	after, err := terminalMode(os.Stdin)
	if err != nil || after != before {
		t.Fatalf("terminal not restored after %s: %v", mode, err)
	}
}

func TestUserClientRestoresOwnedPTY(t *testing.T) {
	for _, mode := range []string{"success", "failure", "timeout", "cancel", "cutoff", "pipe-timeout", "file-timeout", "pipe-sigint", "file-sigint"} {
		t.Run(mode, func(t *testing.T) {
			_, slave := fixturePTY(t)
			before, err := terminalMode(slave)
			if err != nil {
				t.Fatal(err)
			}
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestClientTerminalWrapperFixture$", "-test.v")
			cmd.Env = append(os.Environ(), "NIXNETES_TEST_TTY_WRAPPER=1", "NIXNETES_TEST_RAW_MODE="+mode)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
			cmd.Stdin = slave
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatal(err, string(out))
			}
			after, err := terminalMode(slave)
			if err != nil || after != before {
				t.Fatal("outer PTY mode not restored", err)
			}
		})
	}
}

func TestClientTerminalNonForegroundRefusesWrite(t *testing.T) {
	_, slave := fixturePTY(t)
	before, err := terminalMode(slave)
	if err != nil {
		t.Fatal(err)
	}
	guard := snapshotClientTerminal(slave, slave, false)
	if guard != nil || snapshotClientTerminal(slave, io.Discard, true) != nil {
		t.Fatal("fixture unexpectedly controls PTY, including explicit TTY hint")
	}
	changed := before
	changed.Lflag &^= syscall.ECHO
	if err = terminalIoctl(slave, syscall.TCSETS, unsafe.Pointer(&changed)); err != nil {
		t.Fatal(err)
	}
	if err = guard.restore(); err != nil {
		t.Fatal("unowned foreground changed", err)
	}
	after, err := terminalMode(slave)
	if err != nil || after != changed {
		t.Fatal("unowned terminal was modified", err)
	}
	if snapshotClientTerminal(strings.NewReader("hello"), io.Discard, false) != nil {
		t.Fatal("nonterminal stored")
	}
}

// The mock client never changes termios; it only signals that its wrapper
// has started, and waits until the other (simulated pager/foreground) job
// has made its own terminal mode transition.
func TestClientTerminalWaitChildFixture(t *testing.T) {
	dir := os.Getenv("NIXNETES_TEST_TTY_WAIT")
	if dir == "" {
		return
	}
	if err := os.WriteFile(filepath.Join(dir, "ready"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
		if _, err := os.Stat(filepath.Join(dir, "release")); err == nil {
			os.Exit(0)
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("mock client release timeout")
}

func waitTTYMarker(dir string) error {
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
		if _, err := os.Stat(filepath.Join(dir, "ready")); err == nil {
			return nil
		}
		time.Sleep(5 * time.Millisecond)
	}
	return errors.New("mock client did not start")
}

func runTTYWaitChild(t *testing.T, dir string, out io.Writer, explicitTTY bool) error {
	t.Helper()
	lock, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return runUserClient(context.Background(), &location{lock: lock}, exe, []string{"-test.run=^TestClientTerminalWaitChildFixture$"},
		[]string{"NIXNETES_TEST_TTY_WAIT=" + dir}, os.Stdin, out, io.Discard, 5*time.Second, time.Time{}, explicitTTY)
}

func TestClientTerminalBackgroundFixture(t *testing.T) {
	dir := os.Getenv("NIXNETES_TEST_TTY_BACKGROUND")
	if dir == "" {
		return
	}
	g, err := terminalForegroundGroup(os.Stdin)
	if err != nil || g == syscall.Getpgrp() {
		t.Fatal("background fixture not a different process group", err)
	}
	// An ordinary background kubectl can have both direct terminal FDs.
	if err = runTTYWaitChild(t, dir, os.Stdin, os.Getenv("NIXNETES_TEST_TTY_BACKGROUND_EXPLICIT") == "1"); err != nil {
		t.Fatal(err)
	}
}

func TestClientTerminalPagerWrapperFixture(t *testing.T) {
	mode := os.Getenv("NIXNETES_TEST_TTY_PAGER")
	if mode == "" {
		return
	}
	before, err := terminalMode(os.Stdin)
	if err != nil {
		t.Fatal(err)
	}
	raw := before
	raw.Lflag &^= syscall.ECHO | syscall.ICANON
	dir := t.TempDir()
	switch mode {
	case "pipeline", "pipeline-explicit":
		// Pager already switched the shared local terminal to raw. The
		// kubectl wrapper's stdout is a real pipe, not that terminal.
		if err = terminalIoctl(os.Stdin, syscall.TCSETS, unsafe.Pointer(&raw)); err != nil {
			t.Fatal(err)
		}
		pipeR, pipeW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer pipeR.Close()
		defer pipeW.Close()
		done := make(chan error, 1)
		go func() {
			e := waitTTYMarker(dir)
			if e == nil {
				e = terminalIoctl(os.Stdin, syscall.TCSETS, unsafe.Pointer(&before))
			}
			if e == nil {
				e = os.WriteFile(filepath.Join(dir, "release"), nil, 0600)
			}
			done <- e
		}()
		// Fake pager exits and restores canonical mode before client exit.
		if err = runTTYWaitChild(t, dir, pipeW, mode == "pipeline-explicit"); err != nil {
			t.Fatal(err)
		}
		if err = <-done; err != nil {
			t.Fatal(err)
		}
		after, err := terminalMode(os.Stdin)
		if err != nil || after != before {
			t.Fatal("pipeline client re-applied pager raw mode", err)
		}
	case "background", "background-explicit":
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		child := exec.CommandContext(ctx, exe, "-test.run=^TestClientTerminalBackgroundFixture$", "-test.v")
		child.Env = append(os.Environ(), "NIXNETES_TEST_TTY_BACKGROUND="+dir)
		if mode == "background-explicit" {
			child.Env = append(child.Env, "NIXNETES_TEST_TTY_BACKGROUND_EXPLICIT=1")
		}
		child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		child.Stdin = os.Stdin
		var output strings.Builder
		child.Stdout = &output
		child.Stderr = &output
		if err = child.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- child.Wait() }()
		if err = waitTTYMarker(dir); err != nil {
			cancel()
			<-done
			t.Fatal(err)
		}
		// The unrelated foreground job changes modes while the background
		// kubectl fixture exits; no restoration and no false error.
		if err = terminalIoctl(os.Stdin, syscall.TCSETS, unsafe.Pointer(&raw)); err != nil {
			cancel()
			<-done
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "release"), nil, 0600); err != nil {
			cancel()
			<-done
			t.Fatal(err)
		}
		if err = <-done; err != nil {
			t.Fatal(err, output.String())
		}
		after, err := terminalMode(os.Stdin)
		if err != nil || after != raw {
			t.Fatal("background changed foreground mode", err)
		}
		if err = terminalIoctl(os.Stdin, syscall.TCSETS, unsafe.Pointer(&before)); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("unknown fixture mode")
	}
}

func TestClientTerminalPagerAndBackgroundOwnership(t *testing.T) {
	for _, mode := range []string{"pipeline", "pipeline-explicit", "background", "background-explicit"} {
		t.Run(mode, func(t *testing.T) {
			_, slave := fixturePTY(t)
			before, err := terminalMode(slave)
			if err != nil {
				t.Fatal(err)
			}
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestClientTerminalPagerWrapperFixture$", "-test.v")
			cmd.Env = append(os.Environ(), "NIXNETES_TEST_TTY_PAGER="+mode)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
			cmd.Stdin = slave
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatal(err, string(out))
			}
			after, err := terminalMode(slave)
			if err != nil || after != before {
				t.Fatal("outer fixture mode not restored", err)
			}
		})
	}
}

func TestExplicitClientTTYRecoveryHint(t *testing.T) {
	for _, args := range [][]string{
		{"exec", "-i", "-t", "fixture", "--", "sh"},
		{"exec", "fixture", "--stdin=true", "--tty=true", "--container=one", "--", "sh"},
		{"exec", "-n", "ns", "-c", "one", "--tty", "--stdin", "fixture", "--", "sh"},
		{"attach", "-i", "-t", "fixture"},
		{"attach", "--namespace=ns", "--stdin", "--tty", "--quiet", "fixture"},
		{"exec", "-i", "--tty=false", "-t", "fixture", "--", "sh"},
	} {
		if !explicitClientTTY(args) || validateKubectlArgs(args) != nil {
			t.Fatalf("common explicit hint not recognized: %v", args)
		}
	}
	for _, args := range [][]string{
		{"get", "pods", "-i", "-t"},
		{"exec", "fixture", "--", "sh", "-i", "-t"},
		{"exec", "-i", "fixture", "--", "sh", "-t"},
		{"exec", "-t", "fixture", "--", "sh"},
		{"exec", "-i", "-t", "fixture", "--tty=false", "--", "sh"},
		{"exec", "-i", "-t", "fixture", "--stdin=false", "--", "sh"},
		{"exec", "-i", "-t", "fixture", "sh"},
		{"exec", "-it", "fixture", "--", "sh"},
		{"exec", "-i", "-t=true", "fixture", "--", "sh"},
		{"exec", "-i", "--container", "-t", "fixture", "--", "sh"},
		{"exec", "-i", "-t", "--unknown", "fixture", "--", "sh"},
		{"exec", "-i", "--tty=1", "fixture", "--", "sh"},
		{"debug", "-i", "-t", "fixture", "--", "sh"},
	} {
		if explicitClientTTY(args) {
			t.Fatalf("unsupported/ambiguous local hint accepted: %v", args)
		}
	}
	if validateKubectlArgs([]string{"exec", "-it", "fixture", "--", "sh"}) == nil ||
		validateLearnerClientArgs([]string{"exec", "-i", "-t", "fixture", "--", "sh"}) == nil {
		t.Fatal("existing stock/learner argument policy changed")
	}
}
