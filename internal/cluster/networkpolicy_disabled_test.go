//go:build linux

package cluster

import (
	"os"
	"strings"
	"testing"
)

// Static wiring only: the native disposable matrix must still verify actual
// discovery and direct dry-run rejection on both pinned servers.
func TestNetworkPolicyDisabledAtAPIServer(t *testing.T) {
	src, e := os.ReadFile("../../scripts/inner.sh")
	if e != nil {
		t.Fatal(e)
	}
	const execServer = `exec "$NIXNETES_K3S" server`
	parts := strings.Split(string(src), execServer)
	if len(parts) != 2 {
		t.Fatal("isolated server invocation changed")
	}
	args := parts[1]
	for _, exact := range []string{
		" --disable-network-policy ",
		" --kube-apiserver-arg=runtime-config=networking.k8s.io/v1/networkpolicies=false ",
	} {
		if strings.Count(args, exact) != 1 {
			t.Fatal("required unsupported network policy refusal absent or duplicated")
		}
	}
	if strings.Count(args, "--kube-apiserver-arg=runtime-config=") != 1 || strings.Contains(args, "runtime-config=networking.k8s.io/v1=false") {
		t.Fatal("unexpected runtime API configuration")
	}
}
