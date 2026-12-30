//go:build linux

package cluster

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestUserClientTimeoutParsingAndIsolation(t *testing.T) {
	o, rest, e := parse("kubectl", []string{"--", "apply", "-f", "fixture.yaml"}, io.Discard)
	if e != nil || o.clientRequestTimeout != 30*time.Second || o.clientOperationTimeout != 180*time.Second || strings.Join(rest, " ") != "apply -f fixture.yaml" {
		t.Fatal(o, e)
	}
	o, rest, e = parse("kubectl", []string{"--request-timeout", "60s", "--operation-timeout=5m", "--", "apply", "-f", "fixture.yaml"}, io.Discard)
	if e != nil || o.clientRequestTimeout != 60*time.Second || o.clientOperationTimeout != 5*time.Minute || validateKubectlArgs(rest) != nil {
		t.Fatal(o, e)
	}
	for _, flags := range [][]string{{"--request-timeout=0s"}, {"--request-timeout=-1s"}, {"--request-timeout=121s"}, {"--operation-timeout=0s"}, {"--operation-timeout=11m"}, {"--request-timeout=60s", "--operation-timeout=30s"}, {"--request-timeout=secret-fixture"}, {"--operation-timeout=secret-fixture"}, {"--request_timeout=10s"}} {
		var errout bytes.Buffer
		_, _, e := parse("kubectl", append(flags, "--", "get", "pods"), &errout)
		if e == nil || strings.Contains(e.Error()+errout.String(), "secret-fixture") {
			t.Fatalf("invalid flags accepted or echoed: %v", e)
		}
	}
	for _, args := range [][]string{{"get", "pods", "--request-timeout=30s"}, {"get", "pods", "--request-timeout", "30s"}, {"get", "pods", "--request_timeout=30s"}, {"get", "pods", "--operation-timeout=5m"}, {"get", "pods", "--operation_timeout=5m"}, {"get", "pods", "--server=example.invalid"}, {"get", "pods", "--context=other"}, {"get", "pods", "--token=secret-fixture"}, {"get", "pods", "--cache-dir=/tmp/unsafe"}, {"get", "pods", "-Asx"}} {
		_, rest, e := parse("kubectl", append([]string{"--"}, args...), io.Discard)
		if e != nil || validateKubectlArgs(rest) == nil {
			t.Fatalf("downstream override not refused: %v", args)
		}
	}
	for _, cmd := range []string{"up", "down", "doctor", "status", "kubeconfig"} {
		if _, _, e := parse(cmd, []string{"--request-timeout=60s"}, io.Discard); e == nil {
			t.Fatalf("request flag leaked to %s", cmd)
		}
	}
}
func TestUserClientTimeoutArgumentsStockLearnerInternal(t *testing.T) {
	l := &location{dir: "/private/fixture"}
	for _, learner := range []bool{false, true} {
		args := l.operationClientArgs(learner, 45*time.Second, "apply", "-f", "fixture")
		if args[4] != "--request-timeout=45s" || strings.Join(args[5:], " ") != "apply -f fixture" {
			t.Fatal(args)
		}
		expected := []string{"--kubeconfig", l.path("kubeconfig.json"), "--cache-dir", l.path("data/client-home/cache")}
		if learner {
			expected = []string{"--kubeconfig", l.path(learnerCredentialName), "--cache-dir", l.path("data/learner-client-home/cache")}
		}
		if strings.Join(args[:4], " ") != strings.Join(expected, " ") {
			t.Fatal("credential path changed")
		}
	}
	if l.clientArgs(&State{}, "get", "pods")[4] != "--request-timeout=5s" || l.learnerClientArgs("get", "pods")[4] != "--request-timeout=5s" {
		t.Fatal("internal 5s policy changed")
	}
}
func TestUserClientTimeoutContextBounds(t *testing.T) {
	for _, tc := range []struct {
		name    string
		wall    time.Duration
		cutoff  time.Time
		limited bool
		bad     bool
	}{
		{"stock", 5 * time.Second, time.Time{}, false, false},
		{"learner-short", 5 * time.Second, time.Now().Add(100 * time.Millisecond), true, false},
		{"learner-long", 5 * time.Second, time.Now().Add(time.Hour), false, false},
		{"learner-expired", 5 * time.Second, time.Now().Add(-time.Second), true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel, limited, e := userClientContext(context.Background(), tc.wall, tc.cutoff)
			if limited != tc.limited || (e != nil) != tc.bad {
				t.Fatal(limited, e)
			}
			if e != nil {
				return
			}
			defer cancel()
			d, _ := ctx.Deadline()
			if d.Sub(time.Now()) > tc.wall || limited && d.After(tc.cutoff.Add(2*time.Millisecond)) {
				t.Fatal("deadline exceeds policy")
			}
		})
	}
}
func TestUserClientTimeoutProcessAndNoRetry(t *testing.T) {
	for _, mode := range []string{"success", "operation-timeout", "cancel", "learner-cutoff", "already-expired", "ordinary-failure"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			lock, e := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0600)
			if e != nil {
				t.Fatal(e)
			}
			defer lock.Close()
			l := &location{lock: lock}
			marker := filepath.Join(dir, "calls")
			script := "printf '%s\\n' \"$$\" >> " + marker + "; "
			switch mode {
			case "success":
				script += "exec sleep 0.03"
			case "ordinary-failure":
				script += "exit 7"
			default:
				script += "exec sleep 10"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "cancel" {
				timer := time.AfterFunc(100*time.Millisecond, cancel)
				defer timer.Stop()
			}
			cutoff := time.Time{}
			if mode == "learner-cutoff" {
				cutoff = time.Now().Add(100 * time.Millisecond)
			} else if mode == "already-expired" {
				cutoff = time.Now().Add(-time.Second)
			}
			wall := time.Second
			if mode == "success" || mode == "ordinary-failure" {
				wall = 2 * time.Second
			}
			start := time.Now()
			e = runUserClient(ctx, l, "/bin/sh", []string{"-c", script}, []string{"PATH=/usr/bin:/bin"}, nil, io.Discard, io.Discard, wall, cutoff, false)
			if time.Since(start) > 3*time.Second {
				t.Fatal("unbounded client")
			}
			if mode == "success" {
				if e != nil {
					t.Fatal(e)
				}
			} else if mode == "ordinary-failure" {
				var ex *exec.ExitError
				if !errors.As(e, &ex) || ex.ExitCode() != 7 {
					t.Fatal(e)
				}
			} else {
				expected := context.DeadlineExceeded
				if mode == "cancel" {
					expected = context.Canceled
				}
				if !errors.Is(e, expected) {
					t.Fatal(e)
				}
				if mode == "learner-cutoff" && !strings.Contains(e.Error(), "local cutoff") {
					t.Fatal(e)
				}
				if mode != "already-expired" && !strings.Contains(e.Error(), "server outcome may be uncertain") {
					t.Fatal(e)
				}
			}
			raw, readErr := os.ReadFile(marker)
			if mode == "already-expired" {
				if !os.IsNotExist(readErr) {
					t.Fatal("expired process started")
				}
				return
			}
			if readErr != nil || strings.Count(string(raw), "\n") != 1 {
				t.Fatal("missing or repeated call", readErr)
			}
			pid, pe := strconv.Atoi(strings.TrimSpace(string(raw)))
			if pe != nil || pid <= 1 || syscall.Kill(pid, 0) != syscall.ESRCH {
				t.Fatal("direct client not reaped", pe)
			}
		})
	}
}
