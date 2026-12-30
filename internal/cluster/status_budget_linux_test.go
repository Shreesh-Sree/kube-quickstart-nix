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

// A self-contained fake pinned client: no real shell network, API, listener,
// service manager or hardware. Delays model the observed sequential 17s case.
func TestStatusBudgetFixtureClient(t *testing.T) {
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
	if len(payload) != 3 {
		os.Exit(90)
	}
	mode, marker, command := payload[0], payload[1], payload[2]
	f, err := os.OpenFile(marker, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
	if err != nil {
		os.Exit(91)
	}
	_, err = f.WriteString(command + "\n")
	if err != nil || f.Close() != nil {
		os.Exit(92)
	}
	if mode == "wedge" {
		time.Sleep(30 * time.Second)
		os.Exit(93)
	}
	if mode != "slow" {
		os.Exit(94)
	}
	delay := 5 * time.Second
	if command == "rollout" {
		delay = 6 * time.Second
	}
	time.Sleep(delay)
	os.Exit(0)
}

func statusBudgetFixture(t *testing.T, mode string) (*location, *State, string) {
	t.Helper()
	l, err := openLocation(filepath.Join(t.TempDir(), "state"), "trial", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.close)
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatal(err)
	}
	binary := fixtureBinary(t)
	s := &State{Token: "0123456789abcdef0123456789abcdef", APIPort: 16443, DemoPort: 18080, Client: filepath.Join(t.TempDir(), "kubectl")}
	if err = recordData(l, s, "fixture-mapping"); err != nil {
		t.Fatal(err)
	}
	if err = writePrivate(l.path("data/kubeconfig"), fixture(t, 6443)); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "calls")
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }
	body := "#!" + bash + "\nexec " + quote(binary) + " -test.run=^TestStatusBudgetFixtureClient$ -- " + quote(mode) + " " + quote(marker) + " \"$6\"\n"
	if err = os.WriteFile(s.Client, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	return l, s, marker
}

func TestStatusObservationBudgetSlowAggregate(t *testing.T) {
	l, s, marker := statusBudgetFixture(t, "slow")
	start := time.Now()
	ctx, cancel := statusObservationContext(context.Background())
	defer cancel()
	verifyCalls := 0
	stage, err := inspectRunningStatus(ctx, s.APIPort, s.DemoPort,
		func(int) (bool, error) { return true, nil },
		func(ctx context.Context, mark func(statusStage)) (bool, error) {
			return apiReadyWithStage(ctx, l, s, nil, mark)
		},
		func(ctx context.Context, _ int) bool {
			timer := time.NewTimer(time.Second)
			defer timer.Stop()
			select {
			case <-timer.C:
				return true
			case <-ctx.Done():
				return false
			}
		},
		func(context.Context) error { verifyCalls++; return nil }, time.Millisecond)
	elapsed := time.Since(start)
	if stage != statusReady || err != nil || verifyCalls != 2 || elapsed <= 12*time.Second || elapsed >= statusObservationBudget {
		t.Fatalf("stage=%s err=%v verifies=%d elapsed=%v", stage, err, verifyCalls, elapsed)
	}
	raw, err := os.ReadFile(marker)
	if err != nil || string(raw) != "get\nwait\nrollout\n" {
		t.Fatalf("unexpected command attempts %q err=%v", raw, err)
	}
}

func TestStatusObservationBudgetWedgedCommand(t *testing.T) {
	l, s, marker := statusBudgetFixture(t, "wedge")
	start := time.Now()
	ctx, cancel := statusObservationContext(context.Background())
	defer cancel()
	var stage statusStage
	ready, err := apiReadyWithStage(ctx, l, s, nil, func(v statusStage) { stage = v })
	elapsed := time.Since(start)
	if ready || err != nil || stage != statusAPI || ctx.Err() != nil || elapsed < readinessClientBudget || elapsed >= statusObservationBudget {
		t.Fatalf("wedged command stage=%s ready=%v err=%v elapsed=%v parent=%v", stage, ready, err, elapsed, ctx.Err())
	}
	raw, err := os.ReadFile(marker)
	if err != nil || string(raw) != "get\n" {
		t.Fatalf("unexpected command attempts %q err=%v", raw, err)
	}
}

func TestStatusObservationBudgetParentAndDiagnosis(t *testing.T) {
	parent, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	ctx, cancel := statusObservationContext(parent)
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > statusObservationBudget || time.Until(deadline) < 40*time.Second {
		t.Fatal("status budget not bounded")
	}
	stop()
	<-ctx.Done()
	if !errors.Is(ctx.Err(), context.Canceled) || !strings.Contains(statusObservationOutcome(ctx, statusAPI), "observation canceled") {
		t.Fatal("caller cancel lost")
	}
	parent2, stop2 := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer stop2()
	ctx2, cancel2 := statusObservationContext(parent2)
	defer cancel2()
	d1, _ := parent2.Deadline()
	d2, _ := ctx2.Deadline()
	if !d1.Equal(d2) {
		t.Fatal("earlier caller deadline overridden")
	}
	<-ctx2.Done()
	if !errors.Is(ctx2.Err(), context.DeadlineExceeded) || !strings.Contains(statusObservationOutcome(ctx2, statusRollout), "observation deadline exceeded") {
		t.Fatal("deadline diagnosis lost")
	}
	if statusObservationOutcome(ctx2, statusAPIPort) != string(statusAPIPort) {
		t.Fatal("positive missing-listener observation masked")
	}
}

func TestStatusObservationBudgetRetryCap(t *testing.T) {
	ctx, cancel := statusObservationContext(context.Background())
	defer cancel()
	calls, verifies := 0, 0
	stage, err := inspectRunningStatus(ctx, 16443, 18080,
		func(int) (bool, error) { return true, nil },
		func(_ context.Context, mark func(statusStage)) (bool, error) {
			calls++
			mark(statusAPI)
			return false, nil
		},
		func(context.Context, int) bool { t.Fatal("uncertain API reached Hello"); return false },
		func(context.Context) error { verifies++; return nil }, 0)
	if err != nil || calls != 48 || verifies != 48 || !strings.Contains(string(stage), "observation retry limit reached") || ctx.Err() != nil {
		t.Fatalf("stage=%q err=%v calls=%d verifies=%d", stage, err, calls, verifies)
	}
}
