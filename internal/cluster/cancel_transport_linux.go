//go:build linux

package cluster

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

type peerUIDFunc func(*net.UnixConn) (uint32, error)

func peerUID(c *net.UnixConn) (uint32, error) {
	raw, e := c.SyscallConn()
	if e != nil {
		return 0, e
	}
	var cred *syscall.Ucred
	var inner error
	if e = raw.Control(func(fd uintptr) {
		cred, inner = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); e != nil {
		return 0, e
	}
	if inner != nil || cred == nil {
		return 0, errors.New("peer credentials unavailable")
	}
	return cred.Uid, nil
}
func endpointDeadline(ctx context.Context) time.Time {
	d := time.Now().Add(500 * time.Millisecond)
	if parent, ok := ctx.Deadline(); ok && parent.Before(d) {
		d = parent
	}
	return d
}
func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, e := w.Write(b)
		if e != nil {
			return e
		}
		if n <= 0 || n > len(b) {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
func readEOF(r io.Reader) bool {
	var extra [1]byte
	n, e := r.Read(extra[:])
	return n == 0 && e == io.EOF
}
func listenCancelAddress(address string) (*net.UnixListener, error) {
	fd, e := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	if e != nil {
		return nil, errors.New("cancel endpoint socket unavailable")
	}
	f := os.NewFile(uintptr(fd), "cancel-listener")
	defer f.Close()
	if e = syscall.Bind(fd, &syscall.SockaddrUnix{Name: address}); e != nil {
		return nil, errors.New("cancel endpoint bind refused")
	}
	if e = syscall.Listen(fd, 4); e != nil {
		return nil, errors.New("cancel endpoint listen failed")
	}
	ln, e := net.FileListener(f)
	if e != nil {
		return nil, errors.New("cancel endpoint conversion failed")
	}
	u, ok := ln.(*net.UnixListener)
	if !ok {
		ln.Close()
		return nil, errors.New("cancel endpoint not Unix stream")
	}
	u.SetUnlinkOnClose(false)
	return u, nil
}

type cancelEndpoint struct {
	ln         *net.UnixListener
	gate       *readinessGate
	frame      [38]byte
	uid        uint32
	peer       peerUIDFunc
	acceptDone chan struct{}
	handlers   sync.WaitGroup
	closeOnce  sync.Once
	activeMu   sync.Mutex
	active     map[*net.UnixConn]struct{}
}

func startCancelEndpoint(g generation, gate *readinessGate, peer peerUIDFunc) (*cancelEndpoint, error) {
	address, e := g.address()
	if e != nil {
		return nil, e
	}
	frame, e := g.frame()
	if e != nil {
		return nil, e
	}
	ln, e := listenCancelAddress(address)
	if e != nil {
		return nil, e
	}
	c := &cancelEndpoint{ln: ln, gate: gate, frame: frame, uid: uint32(os.Geteuid()), peer: peer, acceptDone: make(chan struct{}), active: make(map[*net.UnixConn]struct{})}
	go c.accept()
	return c, nil
}
func (c *cancelEndpoint) accept() {
	defer close(c.acceptDone)
	slots := make(chan struct{}, 2)
	for {
		conn, e := c.ln.AcceptUnix()
		if e != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			c.activeMu.Lock()
			c.active[conn] = struct{}{}
			c.activeMu.Unlock()
			c.handlers.Add(1)
			go func() {
				defer c.handlers.Done()
				defer func() { <-slots }()
				defer func() { conn.Close(); c.activeMu.Lock(); delete(c.active, conn); c.activeMu.Unlock() }()
				c.handle(conn)
			}()
		default:
			conn.Close()
		}
	}
}
func (c *cancelEndpoint) handle(conn *net.UnixConn) {
	if e := conn.SetDeadline(endpointDeadline(c.gate.ctx)); e != nil {
		return
	}
	uid, e := c.peer(conn)
	if e != nil || uid != c.uid {
		return
	}
	var request [38]byte
	if _, e = io.ReadFull(conn, request[:]); e != nil || !readEOF(conn) || !bytes.Equal(request[:], c.frame[:]) {
		return
	}
	code := c.gate.requestCancel()
	b := response(code)
	// The deadline was set before reading; ACK never extends it. If the
	// caller observes a lost ACK, it must treat it as uncertain.
	_ = writeFull(conn, b[:])
	_ = conn.CloseWrite()
}
func (c *cancelEndpoint) close() {
	c.closeOnce.Do(func() {
		_ = c.ln.Close()
		<-c.acceptDone
		// No accept-side Add after this point. Explicit closure interrupts
		// all reads/writes; lost ACK is uncertain and the requester must
		// still wait for the normal lock.
		c.activeMu.Lock()
		for conn := range c.active {
			_ = conn.Close()
		}
		c.activeMu.Unlock()
		c.handlers.Wait()
	})
}
func requestCancellation(ctx context.Context, g generation, peer peerUIDFunc) (byte, error) {
	address, e := g.address()
	if e != nil {
		return 0, e
	}
	frame, e := g.frame()
	if e != nil {
		return 0, e
	}
	deadline := endpointDeadline(ctx)
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	dialer := net.Dialer{Deadline: deadline}
	conn, e := dialer.DialContext(ctx, "unix", address)
	if e != nil {
		return 0, errors.New("cancel endpoint unavailable")
	}
	defer conn.Close()
	u, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, errors.New("cancel endpoint not Unix stream")
	}
	if e = u.SetDeadline(deadline); e != nil {
		return 0, e
	}
	uid, e := peer(u)
	if e != nil || uid != uint32(os.Geteuid()) {
		return 0, errors.New("cancel endpoint peer identity refused")
	}
	if e = writeFull(u, frame[:]); e != nil {
		return 0, errors.New("cancellation request not confirmed")
	}
	if e = u.CloseWrite(); e != nil {
		return 0, errors.New("cancellation request not confirmed")
	}
	var b [6]byte
	if _, e = io.ReadFull(u, b[:]); e != nil || !validResponse(b) || !readEOF(u) {
		return 0, errors.New("cancellation response not confirmed")
	}
	return b[5], nil
}
