//go:build linux

package cluster

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestAuthenticatedCancellationTransport(t *testing.T) {
	g := sampleGeneration()
	gate, _ := newReadinessGate(context.Background(), 2*time.Second)
	defer gate.cancel()
	c, e := startCancelEndpoint(g, gate, peerUID)
	if e != nil {
		t.Fatal(e)
	}
	defer c.close()
	if other, e := startCancelEndpoint(g, gate, peerUID); e == nil {
		other.close()
		t.Fatal("endpoint collision accepted")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	code, e := requestCancellation(ctx, g, peerUID)
	if e != nil || code != ackCanceled || gate.result() != canceled {
		t.Fatal(code, e)
	}
	code, e = requestCancellation(ctx, g, peerUID)
	if e != nil || code != alreadyCanceled {
		t.Fatal("duplicate ack", code, e)
	}
	c.close()
	if _, e = requestCancellation(ctx, g, peerUID); e == nil {
		t.Fatal("endpoint retained")
	}
}
func TestReadyCommitTransport(t *testing.T) {
	g := sampleGeneration()
	gate, _ := newReadinessGate(context.Background(), 2*time.Second)
	defer gate.cancel()
	c, e := startCancelEndpoint(g, gate, peerUID)
	if e != nil {
		t.Fatal(e)
	}
	defer c.close()
	if !gate.commitReady() {
		t.Fatal("ready")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	code, e := requestCancellation(ctx, g, peerUID)
	if e != nil || code != alreadyReady || gate.result() != readyCommitted {
		t.Fatal(code, e)
	}
}
func TestWrongServerUIDNoTokenSent(t *testing.T) {
	g := sampleGeneration()
	address, _ := g.address()
	ln, e := listenCancelAddress(address)
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	received := make(chan int, 1)
	go func() {
		c, e := ln.AcceptUnix()
		if e != nil {
			received <- -1
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		b, e := io.ReadAll(c)
		if e != nil {
			received <- -1
			return
		}
		received <- len(b)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, e = requestCancellation(ctx, g, func(*net.UnixConn) (uint32, error) { return uint32(os.Geteuid()) + 1, nil }); e == nil {
		t.Fatal("wrong peer accepted")
	}
	select {
	case n := <-received:
		if n != 0 {
			t.Fatal("credentials transmitted to wrong UID", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("peer did not close")
	}
}
func TestWrongClientAndMalformedFrames(t *testing.T) {
	g := sampleGeneration()
	gate, _ := newReadinessGate(context.Background(), 4*time.Second)
	defer gate.cancel()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	bad, e := startCancelEndpoint(g, gate, func(*net.UnixConn) (uint32, error) { return uint32(os.Geteuid()) + 1, nil })
	if e != nil {
		t.Fatal(e)
	}
	if _, e = requestCancellation(ctx, g, peerUID); e == nil {
		t.Fatal("wrong client authenticated")
	}
	bad.close()
	if gate.result() != waiting {
		t.Fatal("wrong client canceled")
	}
	c, e := startCancelEndpoint(g, gate, peerUID)
	if e != nil {
		t.Fatal(e)
	}
	defer c.close()
	address, _ := g.address()
	frame, _ := g.frame()
	for _, b := range [][]byte{frame[:37], append(frame[:], 9), append([]byte("BAD!"), frame[4:]...)} {
		conn, e := net.DialUnix("unix", nil, &net.UnixAddr{Name: address, Net: "unix"})
		if e != nil {
			t.Fatal(e)
		}
		conn.SetDeadline(time.Now().Add(time.Second))
		_ = writeFull(conn, b)
		_ = conn.CloseWrite()
		r, _ := io.ReadAll(conn)
		conn.Close()
		if len(r) != 0 || gate.result() != waiting {
			t.Fatal("malformed authenticated frame accepted")
		}
	}
}

func TestCancelEndpointClosesStalledHandlers(t *testing.T) {
	g := sampleGeneration()
	gate, _ := newReadinessGate(context.Background(), 5*time.Second)
	defer gate.cancel()
	c, e := startCancelEndpoint(g, gate, peerUID)
	if e != nil {
		t.Fatal(e)
	}
	address, _ := g.address()
	conns := []*net.UnixConn{}
	for i := 0; i < 4; i++ {
		conn, e := net.DialUnix("unix", nil, &net.UnixAddr{Name: address, Net: "unix"})
		if e != nil {
			t.Fatal(e)
		}
		defer conn.Close()
		conns = append(conns, conn)
	}
	// No frame sent: active handlers stall. Observe their bounded set
	// before closing, and confirm closure interrupts them immediately.
	until := time.Now().Add(time.Second)
	for {
		c.activeMu.Lock()
		n := len(c.active)
		c.activeMu.Unlock()
		if n > 2 {
			t.Fatal("handler ceiling exceeded")
		}
		if n == 2 {
			break
		}
		if time.Now().After(until) {
			t.Fatal("handlers not observed")
		}
		time.Sleep(time.Millisecond)
	}
	closed := make(chan struct{})
	go func() { c.close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("close/join watchdog expired")
	}
	c.activeMu.Lock()
	n := len(c.active)
	c.activeMu.Unlock()
	if n != 0 {
		t.Fatal("active connections remain after join")
	}
	for _, conn := range conns {
		conn.SetReadDeadline(time.Now().Add(time.Second))
		b, e := io.ReadAll(conn)
		if len(b) != 0 || (e != nil && !errors.Is(e, syscall.ECONNRESET)) {
			t.Fatal("unexpected response or connection retained", e)
		}
	}
}

func TestWithheldHalfCloseTimesOutWithoutCancel(t *testing.T) {
	g := sampleGeneration()
	gate, _ := newReadinessGate(context.Background(), 3*time.Second)
	defer gate.cancel()
	c, e := startCancelEndpoint(g, gate, peerUID)
	if e != nil {
		t.Fatal(e)
	}
	defer c.close()
	address, _ := g.address()
	conn, e := net.DialUnix("unix", nil, &net.UnixAddr{Name: address, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	frame, _ := g.frame()
	if e = writeFull(conn, frame[:]); e != nil {
		t.Fatal(e)
	}
	// A complete frame without EOF must not be accepted.
	b, e := io.ReadAll(conn)
	if len(b) != 0 || (e != nil && !errors.Is(e, syscall.ECONNRESET)) || gate.result() != waiting {
		t.Fatal("withheld EOF accepted or unbounded", e)
	}
}
