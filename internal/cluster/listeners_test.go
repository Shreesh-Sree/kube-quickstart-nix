//go:build linux

package cluster

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
)

func TestOptionalIPv6ListenerTable(t *testing.T) {
	v4 := tcpHeader + " 0: 0100007F:403B 00000000:0000 0A" + tcpCounters
	v6 := tcp6Header + " 0: 00000000000000000000000001000000:403B 00000000000000000000000000000000:0000 0A" + tcpCounters
	wild6 := tcp6Header + " 0: 00000000000000000000000000000000:403B 00000000000000000000000000000000:0000 0A" + tcpCounters
	for _, tc := range []struct {
		name, v4, v6 string
		v4err, v6err error
		want, fail   bool
	}{
		{name: "IPv6 absent IPv4 ready", v4: v4, v6err: syscall.ENOENT, want: true},
		{name: "IPv6 absent IPv4 free", v4: tcpHeader, v6err: syscall.ENOENT},
		{name: "IPv6 present both loopback", v4: v4, v6: v6, want: true},
		{name: "IPv6 loopback only", v4: tcpHeader, v6: v6, want: true},
		{name: "IPv6 wildcard", v4: v4, v6: wild6, fail: true},
		{name: "IPv4 missing", v4err: syscall.ENOENT, v6: v6, fail: true},
		{name: "IPv4 denied", v4err: os.ErrPermission, v6: v6, fail: true},
		{name: "IPv6 denied", v4: v4, v6err: os.ErrPermission, fail: true},
		{name: "IPv6 I/O error", v4: v4, v6err: syscall.EIO, fail: true},
		{name: "IPv6 empty", v4: v4, fail: true},
		{name: "IPv4 empty", v6: v6, fail: true},
		{name: "IPv6 malformed row", v4: v4, v6: tcp6Header + "broken\n", fail: true},
		{name: "IPv4 malformed row", v4: tcpHeader + " 0: 0100007F:zzzz 00000000:0000 0A" + tcpCounters, v6: v6, fail: true},
		{name: "IPv6 wrong family", v4: v4, v6: tcp6Header + " 0: 0100007F:403B 00000000:0000 0A" + tcpCounters, fail: true},
		{name: "IPv4 invalid state", v4: tcpHeader + " 0: 0100007F:403B 00000000:0000 QZ" + tcpCounters, v6: v6, fail: true},
		{name: "IPv4 malformed tail", v4: tcpHeader + " 0: 0100007F:403B 00000000:0000 0A bogus bogus bogus 1000 0 42", v6: v6, fail: true},
		{name: "truncated header", v4: "sl local_address rem_address st\n", v6: v6, fail: true},
		{name: "header missing inode", v4: "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout\n", v6: v6, fail: true},
		{name: "wrong header column", v4: "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt user timeout inode\n", v6: v6, fail: true},
		{name: "IPv4 unknown FF state", v4: tcpHeader + " 0: 0100007F:403B 00000000:0000 FF" + tcpCounters, v6: v6, fail: true},
		{name: "IPv6 sentinel 0E state", v4: tcpHeader, v6: tcp6Header + " 0: 00000000000000000000000001000000:403B 00000000000000000000000000000000:0000 0E" + tcpCounters, fail: true},
		{name: "unknown state unrelated port", v4: tcpHeader + " 0: 0100007F:403C 00000000:0000 00" + tcpCounters, v6: v6, fail: true},
		{name: "bound inactive not listener", v4: tcpHeader + " 0: 0100007F:403B 00000000:0000 0D" + tcpCounters, v6: tcp6Header},
		{name: "established not listener", v4: tcpHeader + " 0: 0100007F:403B 00000000:0000 01" + tcpCounters, v6: tcp6Header},
		{name: "IPv6 not a directory", v4: v4, v6err: syscall.ENOTDIR, fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, e := loopbackStateFrom(16443, func(path string) ([]byte, error) {
				switch path {
				case "/proc/net/tcp":
					return []byte(tc.v4), tc.v4err
				case "/proc/net/tcp6":
					return []byte(tc.v6), tc.v6err
				default:
					return nil, errors.New("unexpected path")
				}
			})
			if (e != nil) != tc.fail || got != tc.want {
				t.Fatalf("found=%t error=%v", got, e)
			}
		})
	}
}

// Read actual procfs while holding harmless loopback listener sockets;
// never bind a wildcard or a fixed/shared application port.
func TestActualProcLoopbackListeners(t *testing.T) {
	for _, family := range []struct{ network, address string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		t.Run(family.network, func(t *testing.T) {
			ln, e := net.Listen(family.network, family.address)
			if e != nil {
				if family.network == "tcp6" {
					t.Skip("IPv6 loopback unavailable")
				}
				t.Fatal(e)
			}
			defer ln.Close()
			got, e := loopbackState(ln.Addr().(*net.TCPAddr).Port)
			if e != nil || !got {
				t.Fatalf("real private listener not observed: %t %v", got, e)
			}
		})
	}
}
