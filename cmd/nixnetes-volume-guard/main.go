//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/AlgoQX/nixnetes/internal/volumeguard"
)

func parseNumber(s string, nonzero bool) (uint64, bool) {
	n, e := strconv.ParseUint(s, 10, 64)
	return n, e == nil && strconv.FormatUint(n, 10) == s && (!nonzero || n != 0)
}

func number(s string, nonzero bool) uint64 {
	n, ok := parseNumber(s, nonzero)
	if !ok {
		reject()
	}
	return n
}

// cleanupInvocation is the same guarded cleanup sequence without process
// termination or a hardwired exec. Production supplies exact mapping and
// descriptor checks and syscall.Exec; tests supply synthetic callbacks and
// never execute rm. The caller still independently verifies namespace-root
// identity before calling this function.
func cleanupInvocation(args, env []string, verifyMapping func(string) error,
	checkIdentity func(string, uint64, uint64, uint64, uint64) error,
	execPinned func(string, []string, []string) error) bool {
	if len(args) != 7 {
		return false
	}
	data, rm, digest := args[0], args[1], args[2]
	if !filepath.IsAbs(rm) || filepath.Clean(rm) != rm ||
		!strings.HasPrefix(rm, "/nix/store/") || !strings.HasSuffix(rm, "/bin/rm") ||
		verifyMapping(digest) != nil {
		return false
	}
	dataDev, ok1 := parseNumber(args[3], false)
	dataIno, ok2 := parseNumber(args[4], true)
	volDev, ok3 := parseNumber(args[5], false)
	volIno, ok4 := parseNumber(args[6], false)
	if !ok1 || !ok2 || !ok3 || !ok4 || checkIdentity(data, dataDev, dataIno, volDev, volIno) != nil {
		return false
	}
	// Preserve process identity: production syscall.Exec replaces the
	// helper, never forks, never invokes a shell, never adds arguments.
	return execPinned(rm, []string{rm, "--one-file-system", "-rf", "--", data}, env) == nil
}

func main() {
	// Never mutate in the initial host user namespace. The full actual
	// UID/GID map must match the expected generation in either helper path.
	if os.Getuid() != 0 || os.Getgid() != 0 || os.Geteuid() != 0 || os.Getegid() != 0 {
		reject()
	}
	if len(os.Args) == 9 && os.Args[1] == "cleanup" {
		if !cleanupInvocation(os.Args[2:], os.Environ(), volumeguard.VerifyCurrentMapping,
			volumeguard.CheckCleanupIdentity, syscall.Exec) {
			reject()
		}
		return
	}
	// Invoked from inner.sh only after it independently proved
	// mount/user/network/PID separation.
	if len(os.Args) != 6 {
		reject()
	}
	ns, e := os.Readlink("/proc/self/ns/user")
	if e != nil || ns == os.Args[2] || os.Args[2] == "" ||
		volumeguard.VerifyCurrentMapping(os.Args[5]) != nil {
		reject()
	}
	if e = volumeguard.Prepare(os.Args[1], number(os.Args[3], false), number(os.Args[4], true)); e != nil {
		fmt.Fprintln(os.Stderr, "nixnetes volume guard: persistent volume preflight refused; data retained:", e)
		os.Exit(1)
	}
}

func reject() {
	fmt.Fprintln(os.Stderr, "nixnetes volume guard: invalid isolated invocation or mapping")
	os.Exit(1)
}
