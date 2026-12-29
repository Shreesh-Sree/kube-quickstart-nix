//go:build linux

package cluster

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestInspectRunningStatusOffline(t *testing.T) {
	for _, tc := range []struct {
		name                                    string
		want                                    statusStage
		refuse                                  bool
		probeCalls, helloCalls, generationCalls int
	}{
		{"ready", statusReady, false, 1, 1, 2},
		{"api-uncertain-despite-hello", statusAPI, false, 1, 0, 1},
		{"transient-then-ready", statusReady, false, 2, 1, 3},
		{"node-uncertain", statusNodes, false, 1, 0, 1},
		{"rollout-uncertain", statusRollout, false, 1, 0, 1},
		{"pending-kubeconfig", statusKubeconfig, false, 1, 0, 1},
		{"persistent-uncertain", statusPersistent, false, 1, 0, 1},
		{"hello-uncertain", statusHello, false, 1, 1, 1},
		{"api-absent", statusAPIPort, false, 0, 0, 1},
		{"demo-absent", statusDemoPort, false, 0, 0, 1},
		{"listener-refusal", statusListeners, true, 0, 0, 1},
		{"local-probe-refusal", statusKubeconfig, true, 1, 0, 1},
		{"changed-before-retry", statusGeneration, true, 1, 0, 2},
		{"changed-after-success", statusGeneration, true, 1, 1, 2},
		{"already-canceled", statusDeadline, false, 0, 0, 0},
		{"cancel-after-final-verification", statusGeneration, false, 1, 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			probeCalls, helloCalls, generationCalls := 0, 0, 0
			var refusal = errors.New("synthetic exact refusal")
			if tc.name == "already-canceled" {
				cancel()
			}
			listener := func(port int) (bool, error) {
				if tc.name == "listener-refusal" {
					return false, refusal
				}
				return !(tc.name == "api-absent" && port == 6443 || tc.name == "demo-absent" && port == 8080), nil
			}
			probe := func(_ context.Context, mark func(statusStage)) (bool, error) {
				probeCalls++
				switch tc.name {
				case "api-uncertain-despite-hello":
					mark(statusAPI)
					cancel()
				case "node-uncertain":
					mark(statusNodes)
					cancel()
				case "rollout-uncertain":
					mark(statusRollout)
					cancel()
				case "pending-kubeconfig":
					mark(statusKubeconfig)
					cancel()
				case "persistent-uncertain":
					mark(statusPersistent)
					cancel()
				case "local-probe-refusal":
					return false, refusal
				case "transient-then-ready":
					if probeCalls > 1 {
						return true, nil
					}
					mark(statusAPI)
				case "changed-before-retry":
					mark(statusAPI)
				default:
					return true, nil
				}
				return false, nil
			}
			hello := func(_ context.Context, _ int) bool {
				helloCalls++
				if tc.name == "hello-uncertain" {
					cancel()
					return false
				}
				return true
			}
			verify := func(_ context.Context) error {
				generationCalls++
				if generationCalls == 2 {
					if tc.name == "changed-before-retry" || tc.name == "changed-after-success" {
						return refusal
					}
					if tc.name == "cancel-after-final-verification" {
						cancel()
					}
				}
				return nil
			}
			got, err := inspectRunningStatus(ctx, 6443, 8080, listener, probe, hello, verify, time.Millisecond)
			if got != tc.want || (err != nil) != tc.refuse || probeCalls != tc.probeCalls || helloCalls != tc.helloCalls || generationCalls != tc.generationCalls {
				t.Fatalf("stage=%q err=%v calls=%d/%d/%d, want %q refusal=%v calls=%d/%d/%d", got, err, probeCalls, helloCalls, generationCalls, tc.want, tc.refuse, tc.probeCalls, tc.helloCalls, tc.generationCalls)
			}
		})
	}
}

func TestInspectRunningStatusDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	stage, err := inspectRunningStatus(ctx, 6443, 8080,
		func(int) (bool, error) { return true, nil },
		func(ctx context.Context, mark func(statusStage)) (bool, error) {
			mark(statusAPI)
			<-ctx.Done()
			return false, nil
		},
		func(context.Context, int) bool {
			t.Fatal("uncertain API must not infer readiness from Hello")
			return false
		},
		func(context.Context) error { return nil }, time.Millisecond)
	if stage != statusAPI || err != nil || ctx.Err() != context.DeadlineExceeded {
		t.Fatalf("stage=%q err=%v ctx=%v", stage, err, ctx.Err())
	}
}

// Exercise the actual readiness command pipeline and stage reporting with an
// isolated synthetic executable; no API endpoint, shell network or live socket.
func TestInspectRunningStatusActualProbeStage(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		fail string
		want statusStage
	}{
		{"get", statusAPI}, {"wait", statusNodes}, {"rollout", statusRollout},
	} {
		t.Run(tc.fail, func(t *testing.T) {
			l, err := openLocation(filepath.Join(t.TempDir(), "state"), "trial", true)
			if err != nil {
				t.Fatal(err)
			}
			defer l.close()
			s := &State{Token: "0123456789abcdef0123456789abcdef", APIPort: 16443, Client: filepath.Join(t.TempDir(), "kubectl")}
			if err = recordData(l, s, "fixture-mapping"); err != nil {
				t.Fatal(err)
			}
			if err = writePrivate(l.path("data/kubeconfig"), fixture(t, 6443)); err != nil {
				t.Fatal(err)
			}
			body := "#!" + bash + "\nif [[ \"$6\" == \"" + tc.fail + "\" ]]; then printf 'synthetic-secret' >&2; exit 1; fi\nexit 0\n"
			if err = os.WriteFile(s.Client, []byte(body), 0700); err != nil {
				t.Fatal(err)
			}
			var stage statusStage
			ready, err := apiReadyWithStage(context.Background(), l, s, nil, func(v statusStage) { stage = v })
			if ready || err != nil || stage != tc.want {
				t.Fatalf("ready=%v err=%v stage=%q want=%q", ready, err, stage, tc.want)
			}
		})
	}
}
