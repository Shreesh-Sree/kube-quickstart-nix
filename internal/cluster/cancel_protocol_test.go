//go:build linux

package cluster

import (
	"context"
	"testing"
	"time"
)

func sampleGeneration() generation {
	s := &State{Token: "0123456789abcdef0123456789abcdef", ServerInvocation: "abcdef0123456789abcdef0123456789"}
	s.ServerCGroup = "/user.slice/lab/" + s.serverUnit()
	return generationOf("/tmp/review", "trial", s)
}
func TestReadinessLinearization(t *testing.T) {
	for _, order := range []string{"cancel-first", "ready-first", "expired", "concurrent"} {
		t.Run(order, func(t *testing.T) {
			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			g, _ := newReadinessGate(parent, time.Second)
			defer g.cancel()
			switch order {
			case "cancel-first":
				if g.requestCancel() != ackCanceled || g.commitReady() || g.requestCancel() != alreadyCanceled {
					t.Fatal("cancel lost")
				}
			case "ready-first":
				if !g.commitReady() || g.requestCancel() != alreadyReady {
					t.Fatal("ready lost")
				}
			case "expired":
				cancel()
				if g.requestCancel() != ackTimedOut || g.commitReady() {
					t.Fatal("expired gate accepted")
				}
			case "concurrent":
				start := make(chan struct{})
				ready := make(chan bool, 1)
				reply := make(chan byte, 1)
				go func() { <-start; ready <- g.commitReady() }()
				go func() { <-start; reply <- g.requestCancel() }()
				close(start)
				r, a := <-ready, <-reply
				if r && a != alreadyReady || !r && a != ackCanceled {
					t.Fatal("multiple terminal winners", r, a)
				}
			}
		})
	}
}
func TestGenerationLatch(t *testing.T) {
	g := sampleGeneration()
	abs := generationOf(g.root, g.name, nil)
	blank := g
	blank.invocation = ""
	blank.cgroup = ""
	next := g
	next.invocation = "00112233445566778899aabbccddeeff"
	for _, test := range []struct {
		a, b generation
		want bool
	}{{abs, abs, true}, {abs, g, false}, {blank, blank, true}, {blank, g, false}, {g, g, true}, {g, next, false}, {g, blank, false}, {g, abs, false}} {
		if test.a.matches(test.b) != test.want {
			t.Fatal("wrong generation comparison")
		}
	}
	if abs.known() || blank.known() || !g.known() {
		t.Fatal("known state misclassified")
	}
	a, e := g.address()
	if e != nil || len(a) != 84 {
		t.Fatal("bad abstract name", e)
	}
	b, e := next.address()
	if e != nil || a == b {
		t.Fatal("same endpoint for different invocation")
	}
	frame, e := g.frame()
	if e != nil || len(frame) != 38 || validResponse(response(99)) {
		t.Fatal("bad wire protocol")
	}
}

func TestMonotonicDeadlineBeforeTimerDelivery(t *testing.T) {
	g, ctx := newReadinessGate(context.Background(), time.Hour)
	defer g.cancel()
	d, _ := ctx.Deadline()
	g.now = func() time.Time { return d }
	if ctx.Err() != nil {
		t.Fatal("test needs timer still pending")
	}
	if g.commitReady() || g.requestCancel() != ackTimedOut {
		t.Fatal("deadline bypassed by delayed timer")
	}
}

func TestInterruptibleReadinessGate(t *testing.T) {
	t.Run("delivered-before-commit", func(t *testing.T) {
		interrupt, stop := context.WithCancel(context.Background())
		g, ctx, join := newInterruptibleReadinessGate(interrupt, time.Second)
		defer join()
		defer g.cancel()
		stop()
		if g.commitReady() || g.result() != canceled || g.requestCancel() != alreadyCanceled {
			t.Fatal("delivered interrupt lost before gate commit")
		}
		if ctx.Err() == nil {
			t.Fatal("probe context not canceled")
		}
	})
	t.Run("ready-first", func(t *testing.T) {
		interrupt, stop := context.WithCancel(context.Background())
		g, _, join := newInterruptibleReadinessGate(interrupt, time.Second)
		defer join()
		defer g.cancel()
		if !g.commitReady() {
			t.Fatal("ready commit failed")
		}
		stop()
		if g.result() != readyCommitted || g.requestCancel() != alreadyReady {
			t.Fatal("late interrupt displaced ready")
		}
	})
	t.Run("wake-blocked-probe", func(t *testing.T) {
		interrupt, stop := context.WithCancel(context.Background())
		g, ctx, join := newInterruptibleReadinessGate(interrupt, time.Second)
		defer join()
		defer g.cancel()
		stop()
		select {
		case <-ctx.Done():
			if g.result() != canceled {
				t.Fatal("interrupt reported as timeout")
			}
		case <-time.After(time.Second):
			t.Fatal("probe not woken")
		}
	})
}
