//go:build linux

package cluster

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type readinessState byte

const (
	waiting readinessState = iota
	canceled
	readyCommitted
	timedOut
)
const (
	ackCanceled     byte = 1
	alreadyReady    byte = 2
	alreadyCanceled byte = 3
	ackTimedOut     byte = 4
)

type readinessGate struct {
	mu        sync.Mutex
	state     readinessState
	ctx       context.Context
	interrupt context.Context
	cancel    context.CancelFunc
	now       func() time.Time
}

func newReadinessGate(parent context.Context, timeout time.Duration) (*readinessGate, context.Context) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	return &readinessGate{ctx: ctx, cancel: cancel, now: time.Now}, ctx
}

// Interrupt is separate from the timeout context: it wins the same
// waiting->canceled transition as a socket cancellation. Checking its
// state under the gate mutex prevents a delivered signal from becoming
// a false Ready while the wake callback has not yet run.
func newInterruptibleReadinessGate(interrupt context.Context, timeout time.Duration) (*readinessGate, context.Context, func()) {
	g, ctx := newReadinessGate(context.Background(), timeout)
	g.interrupt = interrupt
	done := make(chan struct{})
	stop := context.AfterFunc(interrupt, func() {
		defer close(done)
		g.requestCancel()
	})
	join := func() {
		if !stop() {
			<-done
		}
	}
	return g, ctx, join
}
func (g *readinessGate) expireLocked() {
	if g.state != waiting {
		return
	}
	deadline, ok := g.ctx.Deadline()
	if ok && !g.now().Before(deadline) {
		g.state = timedOut
		g.cancel()
	} else if g.interrupt != nil && g.interrupt.Err() != nil {
		g.state = canceled
		g.cancel()
	} else if g.ctx.Err() != nil {
		g.state = timedOut
		g.cancel()
	}
}
func (g *readinessGate) requestCancel() byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.expireLocked()
	switch g.state {
	case waiting:
		g.state = canceled
		g.cancel()
		return ackCanceled
	case canceled:
		return alreadyCanceled
	case readyCommitted:
		return alreadyReady
	default:
		return ackTimedOut
	}
}
func (g *readinessGate) commitReady() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.expireLocked()
	if g.state != waiting {
		return false
	}
	g.state = readyCommitted
	return true
}

// Close the waiting state atomically before an early error path.
// An accepted cancel remains the terminal result even when a concurrent
// probe reports an unrelated error; don't allow another cancel ACK.
func (g *readinessGate) finishFailure() readinessState {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.expireLocked()
	if g.state == waiting {
		g.state = timedOut
	}
	g.cancel()
	return g.state
}
func (g *readinessGate) result() readinessState {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.expireLocked()
	return g.state
}

type generation struct {
	root, name, token, invocation, cgroup string
	absent                                bool
}

func generationOf(root, name string, s *State) generation {
	if s == nil {
		return generation{root: root, name: name, absent: true}
	}
	return generation{root: root, name: name, token: s.Token, invocation: s.ServerInvocation, cgroup: s.ServerCGroup}
}
func (g generation) matches(other generation) bool { return g == other }
func (g generation) known() bool {
	return !g.absent && validToken.MatchString(g.token) && validToken.MatchString(g.invocation) &&
		strings.HasPrefix(g.cgroup, "/user.slice/") && filepath.Clean(g.cgroup) == g.cgroup &&
		strings.HasSuffix(g.cgroup, "/nixnetes-"+g.token+"-server.service")
}
func (g generation) address() (string, error) {
	if !g.known() || !filepath.IsAbs(g.root) || filepath.Clean(g.root) != g.root || len(g.root) > 4096 ||
		strings.ContainsAny(g.root, "\r\n\x00") || !validName.MatchString(g.name) {
		return "", errors.New("invalid cancellation generation")
	}
	t, _ := hex.DecodeString(g.token)
	i, _ := hex.DecodeString(g.invocation)
	h := sha256.New()
	for _, field := range [][]byte{[]byte("nixnetes/cancel/v1"), []byte(g.root), []byte(g.name), t, i} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(field)))
		h.Write(length[:])
		h.Write(field)
	}
	// Go's Linux sockaddr convention translates @ to the leading NUL.
	return "@nixnetes.cancel.v1." + hex.EncodeToString(h.Sum(nil)), nil
}
func (g generation) frame() ([38]byte, error) {
	var b [38]byte
	if !g.known() {
		return b, errors.New("invalid cancellation generation")
	}
	copy(b[:4], "NNCL")
	b[4] = 1
	b[5] = 1
	t, _ := hex.DecodeString(g.token)
	i, _ := hex.DecodeString(g.invocation)
	copy(b[6:22], t)
	copy(b[22:], i)
	return b, nil
}
func response(code byte) [6]byte { return [6]byte{'N', 'N', 'C', 'L', 1, code} }
func validResponse(b [6]byte) bool {
	return string(b[:4]) == "NNCL" && b[4] == 1 && b[5] >= ackCanceled && b[5] <= ackTimedOut
}
