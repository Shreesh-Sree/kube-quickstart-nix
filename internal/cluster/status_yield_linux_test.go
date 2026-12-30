//go:build linux

package cluster

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func statusYieldFixture(t *testing.T) (*location, *State) {
	t.Helper()
	l, err := openLocation(filepath.Join(t.TempDir(), "root"), "trial", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.close)
	z := 0
	limits := defaultPIDLimits
	s := &State{Schema: schema, Name: "trial", Runtime: "1.36.6+k3s1", Client: "/nix/store/example/bin/kubectl", Launcher: "/nix/store/example/bin/launcher", Backend: "outer-stock-experimental", Token: strings.Repeat("a", 32), ServerInvocation: strings.Repeat("b", 32), APIPort: 16443, DemoPort: 18080, Memory: 2048, Cores: 2, SwapMiB: &z, PIDLimits: &limits}
	s.ServerCGroup = "/user.slice/nixnetes-fixture/" + s.serverUnit()
	if err = l.save(s); err != nil {
		t.Fatal(err)
	}
	return l, s
}

func TestStatusRetryYieldOwnership(t *testing.T) {
	for _, mode := range []string{"same", "busy", "state", "replace-lock", "pending", "cancel", "replace-cluster"} {
		t.Run(mode, func(t *testing.T) {
			l, s := statusYieldFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var held *location
			defer func() {
				if held != nil {
					held.close()
				}
			}()
			err := statusRetryYield(ctx, l, s, func(context.Context) error {
				// Independent OFD proves the lock is actually available.
				other, e := openLocation(l.root, l.name, false)
				if e != nil {
					t.Fatal(e)
				}
				if mode == "busy" {
					held = other
					return nil
				}
				defer other.close()
				switch mode {
				case "state":
					changed := *s
					changed.ServerInvocation = strings.Repeat("c", 32)
					if e := other.save(&changed); e != nil {
						t.Fatal(e)
					}
				case "replace-lock":
					if e := os.Rename(filepath.Join(l.root, ".lock"), filepath.Join(l.root, "old-lock")); e != nil {
						t.Fatal(e)
					}
					if e := os.WriteFile(filepath.Join(l.root, ".lock"), nil, 0600); e != nil {
						t.Fatal(e)
					}
				case "pending":
					if e := os.Mkdir(filepath.Join(l.root, purgeIntentName), 0700); e != nil {
						t.Fatal(e)
					}
				case "cancel":
					cancel()
					return ctx.Err()
				case "replace-cluster":
					if e := os.Rename(l.dir, l.dir+"-old"); e != nil {
						t.Fatal(e)
					}
					if e := os.Mkdir(l.dir, 0700); e != nil {
						t.Fatal(e)
					}
					if e := other.save(s); e != nil {
						t.Fatal(e)
					}
				}
				return nil
			})
			if mode == "same" {
				if err != nil {
					t.Fatal(err)
				}
				if l.lock == nil {
					t.Fatal("lock not restored")
				}
				if other, e := openLocation(l.root, l.name, false); !errors.Is(e, errLifecycleBusy) {
					if other != nil {
						other.close()
					}
					t.Fatalf("not locked: %v", e)
				}
			} else {
				if err == nil || l.lock != nil {
					t.Fatalf("unsafe continuation mode=%s err=%v lock=%v", mode, err, l.lock)
				}
			}
		})
	}
}

func TestStatusRetryYieldRestartsFullProof(t *testing.T) {
	for _, mode := range []string{"retry", "changed", "busy", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			// Independent fixture every time; set no actual network or process.
			l, s := statusYieldFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			probes, verify, hello, yields := 0, 0, 0, 0
			var held *location
			defer func() {
				if held != nil {
					held.close()
				}
			}()
			stage, err := inspectRunningStatusWithRetry(ctx, s.APIPort, s.DemoPort,
				func(int) (bool, error) { return true, nil },
				func(_ context.Context, mark func(statusStage)) (bool, error) {
					probes++
					mark(statusRollout)
					return probes > 1, nil
				},
				func(context.Context, int) bool { hello++; return true },
				func(context.Context) error {
					verify++
					if l.lock == nil {
						t.Fatal("unlocked verification")
					}
					return nil
				},
				func(ctx context.Context) error {
					yields++
					return statusRetryYield(ctx, l, s, func(context.Context) error {
						other, e := openLocation(l.root, l.name, false)
						if e != nil {
							t.Fatal(e)
						}
						if mode == "busy" {
							held = other
							return nil
						}
						defer other.close()
						if mode == "changed" {
							next := *s
							next.Memory++
							return other.save(&next)
						}
						if mode == "cancel" {
							cancel()
							return ctx.Err()
						}
						return nil
					})
				})
			if yields != 1 {
				t.Fatalf("yields=%d", yields)
			}
			if mode == "retry" {
				if stage != statusReady || err != nil || probes != 2 || verify != 3 || hello != 1 {
					t.Fatalf("stage=%s err=%v probes=%d verify=%d hello=%d", stage, err, probes, verify, hello)
				}
			} else if stage == statusReady || probes != 1 || verify != 1 || hello != 0 {
				t.Fatalf("unsafe reuse stage=%s err=%v probes=%d", stage, err, probes)
			}
		})
	}
}

func TestQuickStatusFlagExplicit(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	o, _, err := parse("status", []string{"--state-dir", root, "--quick"}, io.Discard)
	if err != nil || !o.quickStatus {
		t.Fatalf("quick parse %v", err)
	}
	o, _, err = parse("status", []string{"--state-dir", root}, io.Discard)
	if err != nil || o.quickStatus {
		t.Fatalf("default parse %v", err)
	}
	if _, _, err = parse("up", []string{"--state-dir", root, "--quick"}, io.Discard); err == nil {
		t.Fatal("quick applied to startup")
	}
}

func TestQuickStatusWhileLifecycleLocked(t *testing.T) {
	l, s := statusYieldFixture(t)
	m, _ := fakeBusyManager(t, s)
	var out bytes.Buffer
	err := quickStatusSnapshot(context.Background(), m, options{root: l.root, name: l.name}, &out)
	if err == nil || !strings.Contains(out.String(), "readiness not verified") || strings.Contains(out.String(), ": ready") {
		t.Fatalf("quick status err=%v output=%q", err, out.String())
	}
	if other, e := openLocation(l.root, l.name, false); !errors.Is(e, errLifecycleBusy) {
		if other != nil {
			other.close()
		}
		t.Fatalf("lifecycle lock changed: %v", e)
	}
}
