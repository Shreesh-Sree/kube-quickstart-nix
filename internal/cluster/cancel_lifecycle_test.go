//go:build linux

package cluster

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixtureState(t *testing.T, name string) *State {
	t.Helper()
	ports := []int{}
	bound := []net.Listener{}
	for i := 0; i < 2; i++ {
		ln, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		bound = append(bound, ln)
		ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
	}
	for _, ln := range bound {
		ln.Close()
	}
	z := 0
	pidBudget := defaultPIDLimits
	s := &State{Schema: schema, Name: name, Runtime: "1.36.6+k3s1", Client: "/nix/store/example/bin/kubectl", Launcher: "/nix/store/example/bin/launcher", Backend: "outer-stock-experimental", Token: "0123456789abcdef0123456789abcdef", ServerInvocation: "abcdef0123456789abcdef0123456789", APIPort: ports[0], DemoPort: ports[1], Memory: 2048, SwapMiB: &z, Cores: 2, PIDLimits: &pidBudget}
	s.ServerCGroup = "/user.slice/nixnetes-fixture/" + s.serverUnit()
	return s
}
func fakeBusyManager(t *testing.T, s *State) (manager, string) {
	t.Helper()
	bash, e := exec.LookPath("bash")
	if e != nil {
		t.Skip("bash unavailable")
	}
	dir := t.TempDir()
	stop := filepath.Join(dir, "stopped")
	binary := filepath.Join(dir, "systemctl")
	body := "#!" + bash + "\n" + fmt.Sprintf("STOP=%q\nDESC=%q\nINV=%q\nCG=%q\n", stop, s.description(), s.ServerInvocation, s.ServerCGroup) + `set -eu
if [[ "$2" == stop ]];then printf 'yes' > "$STOP";exit;fi
[[ "$2" == show ]] || exit 90
if [[ -e "$STOP" ]];then printf 'LoadState=not-found\nActiveState=inactive\n';exit;fi
printf 'LoadState=loaded\nActiveState=active\nDescription=%s\nInvocationID=%s\nControlGroup=%s\n' "$DESC" "$INV" "$CG"
`
	if e = os.WriteFile(binary, []byte(body), 0700); e != nil {
		t.Fatal(e)
	}
	return manager{ctl: binary}, stop
}
func TestBusyStatusAndSerializedCancelDown(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	l, e := openLocation(root, "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	s := fixtureState(t, "trial")
	if e = l.save(s); e != nil {
		l.close()
		t.Fatal(e)
	}
	m, stop := fakeBusyManager(t, s)
	o := options{root: root, name: "trial", timeout: 3 * time.Second}
	before, e := os.ReadFile(l.path("state.json"))
	if e != nil {
		l.close()
		t.Fatal(e)
	}
	var status bytes.Buffer
	if e = busyStatus(context.Background(), m, o, &status); !errors.Is(e, errLifecycleBusy) || !strings.Contains(status.String(), "readiness not verified") {
		l.close()
		t.Fatal("busy status misreported", e)
	}
	after, e := os.ReadFile(l.path("state.json"))
	if e != nil || !bytes.Equal(before, after) {
		l.close()
		t.Fatal("status mutated state")
	}
	if _, e = os.Stat(l.path("kubeconfig.json")); !os.IsNotExist(e) {
		l.close()
		t.Fatal("status exported credentials")
	}
	gate, gctx := newReadinessGate(context.Background(), 3*time.Second)
	defer gate.cancel()
	ep, e := startCancelEndpoint(generationOf(root, "trial", s), gate, peerUID)
	if e != nil {
		l.close()
		t.Fatal(e)
	}
	defer ep.close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- waitBusyDown(ctx, m, o, io.Discard) }()
	select {
	case <-gctx.Done():
		if gate.result() != canceled {
			l.close()
			t.Fatal("startup not canceled")
		}
	case <-time.After(time.Second):
		l.close()
		t.Fatal("cancel not delivered")
	}
	if _, e = os.Stat(stop); !os.IsNotExist(e) {
		l.close()
		t.Fatal("stop ran before lock acquired")
	}
	// Simulate the up owner closing endpoint before releasing the lock.
	ep.close()
	l.close()
	select {
	case e = <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serialized cleanup did not finish")
	}
	if _, e = os.Stat(stop); e != nil {
		t.Fatal("exact stop missing", e)
	}
	l, e = openLocation(root, "trial", false)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	state, e := l.read()
	if e != nil || state.ServerInvocation != "" {
		t.Fatal("state not stopped", e)
	}
}
func TestBusyDownRefusesReplacementAndTimesOut(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	l, e := openLocation(root, "other", true)
	if e != nil {
		t.Fatal(e)
	}
	o := options{root: root, name: "trial", timeout: time.Second}
	abs := generationOf(root, "trial", nil)
	// Hold an unrelated lock; no manager operation should be necessary.
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	start := time.Now()
	e = waitLatchedDown(ctx, manager{}, o, io.Discard, abs, false)
	cancel()
	if e == nil || time.Since(start) > time.Second {
		l.close()
		t.Fatal("lock wait unbounded or success", e)
	}
	// The same request latches initial absence, then a replacement
	// appears before it acquires the root lock.
	done := make(chan error, 1)
	ctx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() { done <- waitLatchedDown(ctx, manager{}, o, io.Discard, abs, false) }()
	path := filepath.Join(root, "trial")
	if e = os.Mkdir(path, 0700); e != nil {
		l.close()
		t.Fatal(e)
	}
	replacement := fixtureState(t, "trial")
	fixed := &location{root: root, dir: path, name: "trial"}
	if e = fixed.save(replacement); e != nil {
		l.close()
		t.Fatal(e)
	}
	l.close()
	select {
	case e = <-done:
		if e == nil || !strings.Contains(e.Error(), "generation changed") {
			t.Fatal("replacement accepted", e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("replacement test hung")
	}
	state, e := fixed.read()
	if e != nil || state.ServerInvocation != replacement.ServerInvocation {
		t.Fatal("replacement changed", e)
	}
}

func TestLatchedDownRejectsChangedRecordedAndBlankGeneration(t *testing.T) {
	for _, mode := range []string{"changed-invocation", "cleared-invocation", "blank-became-active", "new-token", "changed-cgroup"} {
		t.Run(mode, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "state")
			l, e := openLocation(root, "trial", true)
			if e != nil {
				t.Fatal(e)
			}
			s := fixtureState(t, "trial")
			initial := generationOf(root, "trial", s)
			switch mode {
			case "changed-invocation":
				s.ServerInvocation = "00112233445566778899aabbccddeeff"
			case "cleared-invocation":
				s.ServerInvocation = ""
				s.ServerCGroup = ""
			case "blank-became-active":
				initial.invocation = ""
				initial.cgroup = ""
			case "new-token":
				s.Token = "00112233445566778899aabbccddeeff"
				s.ServerCGroup = "/user.slice/lab/" + s.serverUnit()
			case "changed-cgroup":
				s.ServerCGroup = "/user.slice/other/" + s.serverUnit()
			}
			if e = l.save(s); e != nil {
				l.close()
				t.Fatal(e)
			}
			l.close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			o := options{root: root, name: "trial", timeout: time.Second}
			if e = waitLatchedDown(ctx, manager{}, o, io.Discard, initial, false); e == nil || !strings.Contains(e.Error(), "generation changed") {
				t.Fatal("changed identity accepted", e)
			}
		})
	}
}
func TestBusyUnknownInvocationNeverAdopted(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	l, e := openLocation(root, "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	actual := fixtureState(t, "trial")
	m, stop := fakeBusyManager(t, actual)
	state := *actual
	state.ServerInvocation = ""
	state.ServerCGroup = ""
	if e = l.save(&state); e != nil {
		t.Fatal(e)
	}
	o := options{root: root, name: "trial", timeout: time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, _, e = snapshotTarget(ctx, m, o); e == nil {
		t.Fatal("unrecorded active unit adopted")
	}
	if _, e = os.Stat(stop); !os.IsNotExist(e) {
		t.Fatal("unexpected stop")
	}
}
func TestDownDeadlineRetainsMetadata(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	l, e := openLocation(root, "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	s := fixtureState(t, "trial")
	if e = l.save(s); e != nil {
		t.Fatal(e)
	}
	bash, e := exec.LookPath("bash")
	if e != nil {
		t.Skip("bash unavailable")
	}
	sleep, e := exec.LookPath("sleep")
	if e != nil {
		t.Skip("sleep unavailable")
	}
	binary := filepath.Join(t.TempDir(), "systemctl")
	script := "#!" + bash + "\n" + fmt.Sprintf("DESC=%q\nINV=%q\nCG=%q\n", s.description(), s.ServerInvocation, s.ServerCGroup) +
		"if [[ \"$2\" == stop ]];then exec " + sleep + " 5;fi\n" +
		`printf 'LoadState=loaded\nActiveState=active\nDescription=%s\nInvocationID=%s\nControlGroup=%s\n' "$DESC" "$INV" "$CG"`
	if e = os.WriteFile(binary, []byte(script), 0700); e != nil {
		t.Fatal(e)
	}
	before, e := os.ReadFile(l.path("state.json"))
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	e = downContext(ctx, manager{ctl: binary}, l, s, options{}, io.Discard)
	if e == nil || time.Since(start) > 2*time.Second {
		t.Fatal("expired stop accepted or unbounded", e)
	}
	after, e := os.ReadFile(l.path("state.json"))
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("metadata erased after expired stop", e)
	}
}

func TestCanceledFailureRetainsTerminalOutcome(t *testing.T) {
	for _, mode := range []string{"owned-probe-error", "identity-mismatch", "cleanup-unconfirmed", "uncanceled-error"} {
		t.Run(mode, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "state")
			l, e := openLocation(root, "trial", true)
			if e != nil {
				t.Fatal(e)
			}
			defer l.close()
			s := fixtureState(t, "trial")
			if e = l.save(s); e != nil {
				t.Fatal(e)
			}
			m, stop := fakeBusyManager(t, s)
			if mode == "cleanup-unconfirmed" {
				m.ctl = "/not-a-real-fake-manager"
			}
			gate, _ := newReadinessGate(context.Background(), time.Second)
			defer gate.cancel()
			if mode != "uncanceled-error" && gate.requestCancel() != ackCanceled {
				t.Fatal("cancel fixture failed")
			}
			before, e := os.ReadFile(l.path("state.json"))
			if e != nil {
				t.Fatal(e)
			}
			closed := false
			cause := errors.New("synthetic concurrent probe failure")
			e = finishReadinessFailure(m, l, s, gate, func() { closed = true }, cause, mode != "identity-mismatch")
			if !closed || e == nil || !errors.Is(e, cause) {
				t.Fatal("gate not closed or cause lost", e)
			}
			if mode != "uncanceled-error" && !strings.Contains(e.Error(), "startup canceled") {
				t.Fatal("terminal cancellation lost", e)
			}
			if mode == "identity-mismatch" || mode == "cleanup-unconfirmed" {
				if !strings.Contains(e.Error(), "cleanup unconfirmed") {
					t.Fatal("cleanup uncertainty lost", e)
				}
				if _, err := os.Stat(stop); !os.IsNotExist(err) {
					t.Fatal("unverified stop attempted")
				}
			} else {
				if _, err := os.Stat(stop); err != nil || !strings.Contains(e.Error(), "exact owned unit stopped") {
					t.Fatal("verified scoped stop missing", e, err)
				}
			}
			after, err := os.ReadFile(l.path("state.json"))
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("failure discarded state")
			}
			if gate.requestCancel() == ackCanceled {
				t.Fatal("late cancellation acknowledged")
			}
		})
	}
}

func TestStopRequiresExactRecordedCgroup(t *testing.T) {
	for _, mode := range []string{"different", "missing", "missing-pre-save", "noncanonical", "pre-save-valid", "recorded-valid"} {
		t.Run(mode, func(t *testing.T) {
			s := fixtureState(t, "trial")
			observed := s.ServerCGroup
			switch mode {
			case "different":
				observed = "/user.slice/elsewhere/" + s.serverUnit()
			case "missing":
				observed = ""
			case "missing-pre-save":
				observed = ""
				s.ServerCGroup = ""
			case "noncanonical":
				observed = "/user.slice/lab/../" + s.serverUnit()
				s.ServerCGroup = ""
			case "pre-save-valid":
				s.ServerCGroup = ""
			}
			bash, e := exec.LookPath("bash")
			if e != nil {
				t.Skip("bash unavailable")
			}
			dir := t.TempDir()
			calls := filepath.Join(dir, "mutations")
			fake := filepath.Join(dir, "systemctl")
			body := "#!" + bash + "\n" + fmt.Sprintf("CALLS=%q\nDESC=%q\nINV=%q\nCG=%q\n", calls, s.description(), s.ServerInvocation, observed) + `set -eu
case "$2" in
kill) printf 'kill
' >> "$CALLS";exit;;
stop) printf 'stop
' >> "$CALLS";exit;;
show) :;;
*) exit 90;;
esac
if [[ -e "$CALLS" ]];then
  # Force kill is followed by scoped stop; show collected only afterwards.
  while IFS= read -r cmd;do
    if [[ "$cmd" == stop ]];then printf 'LoadState=not-found
ActiveState=inactive
';exit;fi
  done < "$CALLS"
fi
printf 'LoadState=loaded
ActiveState=active
Description=%s
InvocationID=%s
ControlGroup=%s
' "$DESC" "$INV" "$CG"
`
			if e = os.WriteFile(fake, []byte(body), 0700); e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			e = (manager{ctl: fake}).stoppedContext(ctx, s, true)
			b, readErr := os.ReadFile(calls)
			if mode == "pre-save-valid" || mode == "recorded-valid" {
				if e != nil || readErr != nil || string(b) != "kill\nstop\n" {
					t.Fatal("valid exact group recovery failed", e, readErr, string(b))
				}
			} else {
				if e == nil || !os.IsNotExist(readErr) {
					t.Fatal("unverified cgroup signaled or accepted", e, readErr, string(b))
				}
			}
		})
	}
}

func TestBusyDownWithoutStartupEndpointRetainsLockAndUnit(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	l, e := openLocation(root, "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	s := fixtureState(t, "trial")
	if e = l.save(s); e != nil {
		t.Fatal(e)
	}
	m, stop := fakeBusyManager(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	o := options{name: s.Name, root: root}
	e = waitBusyDown(ctx, m, o, io.Discard)
	if e == nil || !strings.Contains(e.Error(), "command lock busy") || !strings.Contains(e.Error(), "no concurrent stop attempted") {
		t.Fatal("incorrect busy timeout", e)
	}
	if _, e = os.Stat(stop); !os.IsNotExist(e) {
		t.Fatal("stop bypassed active lock")
	}
	if other, e := openLocation(root, "trial", false); !errors.Is(e, errLifecycleBusy) {
		if other != nil {
			other.close()
		}
		t.Fatal("lock released while command active", e)
	}
}
