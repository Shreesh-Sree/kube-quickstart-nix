//go:build linux

package cluster

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// A standalone fake manager marks entry then blocks as one direct child;
// no systemd, kube API, sockets, real cluster or external host operation.
func slowStatusSnapshotManager(t *testing.T) (manager, string) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash unavailable")
	}
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep unavailable")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "started")
	ctl := filepath.Join(dir, "ctl")
	script := "#!" + bash + "\n" + fmt.Sprintf("printf started > %q\nexec %q 10\n", marker, sleep)
	if err = os.WriteFile(ctl, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	return manager{ctl: ctl}, marker
}

func snapshotFixtureEntries(t *testing.T, path string) []string {
	t.Helper()
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, v := range entries {
		names = append(names, v.Name())
	}
	return names
}

func TestStatusSnapshotsBoundedWithoutLifecycleLock(t *testing.T) {
	for _, mode := range []string{"quick", "busy"} {
		t.Run(mode, func(t *testing.T) {
			l, _ := statusYieldFixture(t)
			before, err := os.ReadFile(l.path("state.json"))
			if err != nil {
				t.Fatal(err)
			}
			names := snapshotFixtureEntries(t, l.dir)
			m, marker := slowStatusSnapshotManager(t)
			o := options{root: l.root, name: l.name}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var out bytes.Buffer
			done := make(chan error, 1)
			started := time.Now()
			go func() {
				if mode == "quick" {
					done <- quickStatusSnapshot(ctx, m, o, &out)
				} else {
					done <- busyStatus(ctx, m, o, &out)
				}
			}()
			// The original lifecycle owner still holds the flock. The
			// read-only snapshot must enter its manager call concurrently.
			observed := false
			for end := time.Now().Add(time.Second); time.Now().Before(end); {
				if _, e := os.Stat(marker); e == nil {
					observed = true
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if !observed {
				cancel()
				<-done
				t.Fatal("snapshot blocked behind lifecycle owner")
			}
			// Release the original owner while manager remains blocked;
			// another lifecycle operation must acquire the same root lock.
			l.close()
			other, err := openLocation(o.root, o.name, false)
			if err != nil {
				cancel()
				<-done
				t.Fatal("snapshot acquired/retained lifecycle lock", err)
			}
			defer other.close()
			select {
			case err = <-done:
			case <-time.After(5 * time.Second):
				cancel()
				<-done
				t.Fatal("snapshot did not respect deadline")
			}
			elapsed := time.Since(started)
			if !errors.Is(err, context.DeadlineExceeded) ||
				!strings.Contains(err.Error(), "indeterminate") ||
				elapsed < statusSnapshotBudget || elapsed >= 4*time.Second {
				t.Fatalf("snapshot deadline/classification elapsed=%s err=%v", elapsed, err)
			}
			if mode == "busy" && !errors.Is(err, errLifecycleBusy) {
				t.Fatal("busy cause lost", err)
			}
			if out.Len() != 0 {
				t.Fatal("expired snapshot must not print identity/readiness assertion")
			}
			after, err := os.ReadFile(other.path("state.json"))
			if err != nil || !bytes.Equal(before, after) || !reflect.DeepEqual(names, snapshotFixtureEntries(t, other.dir)) {
				t.Fatal("snapshot mutated state/credentials", err)
			}
		})
	}
}

func TestStatusSnapshotEarlierCallerBudgetAndCancellation(t *testing.T) {
	l, _ := statusYieldFixture(t)
	m, marker := slowStatusSnapshotManager(t)
	o := options{root: l.root, name: l.name}
	canceled, stop := context.WithCancel(context.Background())
	stop()
	var out bytes.Buffer
	err := quickStatusSnapshot(canceled, m, o, &out)
	if !errors.Is(err, context.Canceled) || out.Len() != 0 {
		t.Fatal("caller cancellation lost", err)
	}
	if _, err = os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("canceled snapshot started manager", err)
	}
	parent, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	started := time.Now()
	err = busyStatus(parent, m, o, &out)
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, errLifecycleBusy) || out.Len() != 0 || time.Since(started) >= time.Second {
		t.Fatal("earlier caller deadline or busy classification lost", err)
	}
}
