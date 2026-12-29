//go:build linux

package cluster

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const help = `Nixnetes — reproducible local rootless Kubernetes
Usage: nixnetes <command> [flags]
  up          start selected rootless single-node cluster and Hello World
  status      report Kubernetes/demo readiness; --quick observes identity only
  down        stop only the owned user units; retained data by default
  kubeconfig  print private cluster kubeconfig path (not contents)
  kubectl     run pinned client against this cluster
  import      import an OCI/Docker image archive into the running cluster
  doctor      check rootless prerequisites without changing system settings
All commands accept --name (default: default) and --state-dir.
up accepts --api-port 16443 --demo-port 18080 --memory 2048 --swap-memory 0 --cores 2
           --tasks-max 2048 --pod-max-pids 128 --max-pods 10
           --timeout 300s; --timing emits opt-in stderr milestone JSON.
           --experimental-low-memory permits 1024–2047 MiB only for benchmarks.
           --experimental-learner requires fresh state, no renewal or reuse.
           --experimental-persistent enables one static trusted local PV (no hard quota), use same flag on reuse.
kubeconfig/kubectl: --trusted-admin explicitly selects owner-private admin credentials for learner clusters.
kubectl wrapper (before --): --request-timeout 30s (1s–120s per request),
           --operation-timeout 180s (1s–10m client wall cap; no longer than learner local cutoff).
down accepts --timeout 60s --force (abrupt owned unit kill) --purge (delete managed data).
`

type options struct {
	root, name                                   string
	api, demo, memory, swapMiB, cores            int
	timeout                                      time.Duration
	clientRequestTimeout, clientOperationTimeout time.Duration
	lowMemory, force, purge                      bool
	pidLimits                                    pidLimits
	timingEnabled, quickStatus                   bool
	learner, trustedAdmin                        bool
	persistent                                   bool
	timing                                       *phaseTiming
}
type runtimeConfig struct{ client, version, image, manifest, launcher, airgap string }

func parse(cmd string, args []string, errout io.Writer) (options, []string, error) {
	var o options
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	f.SetOutput(errout)
	// New kubectl wrapper parsing errors must not echo arbitrary user values.
	if cmd == "kubectl" {
		f.SetOutput(io.Discard)
	}
	f.StringVar(&o.name, "name", "default", "cluster name")
	f.StringVar(&o.root, "state-dir", "", "private absolute state directory")
	if cmd == "up" {
		f.IntVar(&o.api, "api-port", 16443, "loopback API port")
		f.IntVar(&o.demo, "demo-port", 18080, "loopback demo port")
		f.IntVar(&o.memory, "memory", 2048, "cluster cgroup RAM limit MiB")
		f.IntVar(&o.swapMiB, "swap-memory", 0, "cluster cgroup swap limit MiB (0 disables swap)")
		f.IntVar(&o.cores, "cores", 2, "cluster CPU quota in cores")
		f.IntVar(&o.pidLimits.TasksMax, "tasks-max", defaultPIDLimits.TasksMax, "finite outer unit task cap (threads included)")
		f.IntVar(&o.pidLimits.PodMaxPIDs, "pod-max-pids", defaultPIDLimits.PodMaxPIDs, "finite kubelet per-pod PID cap")
		f.IntVar(&o.pidLimits.MaxPods, "max-pods", defaultPIDLimits.MaxPods, "maximum pods including system pods")
		f.DurationVar(&o.timeout, "timeout", 300*time.Second, "readiness timeout")
		f.BoolVar(&o.lowMemory, "experimental-low-memory", false, "unsupported experiments only")
		f.BoolVar(&o.timingEnabled, "timing", false, "emit redacted monotonic up milestone JSON on stderr")
		f.BoolVar(&o.learner, "experimental-learner", false, "fresh restricted learner experiment; no reuse or renewal")
		f.BoolVar(&o.persistent, "experimental-persistent", false, "trusted static local volume experiment; no dynamic provisioning")
	}
	if cmd == "status" {
		f.BoolVar(&o.quickStatus, "quick", false, "observe exact unit identity without readiness or lifecycle lock")
	}
	if cmd == "kubectl" || cmd == "kubeconfig" {
		f.BoolVar(&o.trustedAdmin, "trusted-admin", false, "explicit trusted admin credentials")
	}
	if cmd == "kubectl" {
		f.DurationVar(&o.clientRequestTimeout, "request-timeout", defaultUserRequestTimeout, "per API request; wrapper option before --")
		f.DurationVar(&o.clientOperationTimeout, "operation-timeout", defaultUserOperationTimeout, "maximum pinned client process wall time; wrapper option before --")
	}
	if cmd == "down" {
		f.DurationVar(&o.timeout, "timeout", 60*time.Second, "stop timeout")
		f.BoolVar(&o.force, "force", false, "kill only recorded unit")
		f.BoolVar(&o.purge, "purge", false, "remove cluster-managed data")
	}
	if e := f.Parse(args); e != nil {
		if cmd == "kubectl" {
			if errors.Is(e, flag.ErrHelp) {
				f.SetOutput(errout)
				f.Usage()
				return o, nil, e
			}
			return o, nil, errors.New("invalid kubectl wrapper flags; use --help and put client arguments after --")
		}
		return o, nil, e
	}
	if !validName.MatchString(o.name) {
		return o, nil, errors.New("invalid cluster name")
	}
	if cmd != "kubectl" && cmd != "import" && len(f.Args()) != 0 {
		return o, nil, errors.New("unexpected positional arguments")
	}
	if cmd == "import" && len(f.Args()) != 1 {
		return o, nil, errors.New("import requires exactly one image archive path")
	}
	var e error
	o.root, e = rootPath(o.root)
	if e != nil {
		return o, nil, e
	}
	if o.learner && o.persistent {
		return o, nil, errors.New("learner and persistent modes are mutually exclusive")
	}
	if o.persistent {
		for _, masked := range []string{"/run", "/etc", "/var/lib", "/var/log", "/tmp", "/var/tmp", "/dev/shm"} {
			if o.root == masked || strings.HasPrefix(o.root, masked+"/") {
				return o, nil, errors.New("persistent state must be outside private or temporary mount paths")
			}
		}
	}
	if o.learner {
		for _, masked := range []string{"/run", "/tmp", "/var"} {
			if o.root == masked || strings.HasPrefix(o.root, masked+"/") {
				return o, nil, errors.New("learner state must be outside private /run, /tmp and /var")
			}
		}
	}
	if strings.ContainsAny(o.root, "\r\n\x00") {
		return o, nil, errors.New("invalid state path")
	}
	if cmd == "up" && (!validPort(o.api) || !validPort(o.demo) || o.api == o.demo || o.memory < 1024 || o.memory > 16384 || o.swapMiB < 0 || o.swapMiB > 4096 || (!o.lowMemory && o.memory < 2048) || o.cores < 2 || o.cores > 16 || o.timeout < time.Second || o.timeout > 30*time.Minute) {
		return o, nil, errors.New("invalid ports, memory, cores or timeout")
	}
	if cmd == "up" {
		if e := o.pidLimits.validate(); e != nil {
			return o, nil, e
		}
	}
	if cmd == "kubectl" {
		if e := validateUserClientTimeouts(o.clientRequestTimeout, o.clientOperationTimeout); e != nil {
			return o, nil, e
		}
	}
	if cmd == "down" && (o.timeout < time.Second || o.timeout > 10*time.Minute) {
		return o, nil, errors.New("invalid shutdown timeout")
	}
	return o, f.Args(), nil
}
func isStorePath(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && strings.HasPrefix(p, "/nix/store/")
}
func validateClientIdentity(recorded, expected string) error {
	if !isStorePath(recorded) || filepath.Base(recorded) != "kubectl" ||
		!isStorePath(expected) || recorded != expected {
		return errors.New("cluster client does not match this profile's pinned Nix store kubectl; stop and purge using the original profile, then create a new cluster")
	}
	return nil
}
func verifyPinnedClient(recorded, expected string) error {
	if e := validateClientIdentity(recorded, expected); e != nil {
		return e
	}
	resolved, e := filepath.EvalSymlinks(recorded)
	if e != nil || !isStorePath(resolved) {
		return errors.New("pinned kubectl cannot be resolved within the Nix store")
	}
	st, e := os.Stat(resolved)
	if e != nil || !st.Mode().IsRegular() || syscall.Access(resolved, 1) != nil {
		return errors.New("pinned kubectl is not an executable regular Nix store file")
	}
	return nil
}
func pinned() (runtimeConfig, error) {
	r := runtimeConfig{os.Getenv("NIXNETES_CLIENT"), os.Getenv("NIXNETES_RUNTIME"), os.Getenv("NIXNETES_HELLO_IMAGE"), os.Getenv("NIXNETES_MANIFEST"), os.Getenv("NIXNETES_OUTER_LAUNCHER"), os.Getenv("NIXNETES_AIRGAP_IMAGES")}
	if os.Getenv("NIXNETES_BACKEND") != "outer-stock-experimental" || verifyPinnedClient(r.client, r.client) != nil || !isStorePath(r.launcher) || syscall.Access(r.launcher, 1) != nil || r.version == "" {
		return r, errors.New("pinned runtime missing; run Nix flake package")
	}
	for _, p := range []string{r.image, r.manifest, r.airgap} {
		if !isStorePath(p) || syscall.Access(p, 4) != nil {
			return r, errors.New("pinned demo artifact missing")
		}
	}
	return r, nil
}
func mappings(path, name, uid string) bool {
	b, e := os.ReadFile(path)
	if e != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		p := strings.Split(line, ":")
		if len(p) == 3 && (p[0] == name || p[0] == uid) {
			n, e := strconv.ParseUint(p[2], 10, 64)
			if e == nil && n >= 65536 {
				return true
			}
		}
	}
	return false
}
func helperPath() (string, error) {
	dirs := []string{}
	for _, name := range []string{"newuidmap", "newgidmap"} {
		p, e := exec.LookPath(name)
		if e != nil {
			return "", fmt.Errorf("host mapping helper %s missing", name)
		}
		st, e := os.Stat(p)
		if e != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSetuid == 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return "", fmt.Errorf("host %s not installed as root-owned setuid helper", name)
		}
		dirs = append(dirs, filepath.Dir(p))
	}
	return strings.Join(append(dirs, "/run/wrappers/bin", "/usr/bin", "/bin", "/run/current-system/sw/bin"), ":"), nil
}
func availableRAMMiB() int {
	b, e := os.ReadFile("/proc/meminfo")
	if e != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "MemAvailable:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				n, _ := strconv.Atoi(f[1])
				return n / 1024
			}
		}
	}
	return 0
}
func preflight(parent context.Context, m manager, memory int) (string, error) {
	if contextExpired(parent) {
		if parent.Err() != nil {
			return "", probeFailure("host", parent.Err())
		}
		return "", probeFailure("host", context.DeadlineExceeded)
	}
	if os.Geteuid() == 0 {
		return "", errors.New("refusing root; only rootless Linux is supported")
	}
	var fs syscall.Statfs_t
	if e := syscall.Statfs("/sys/fs/cgroup", &fs); e != nil || uint64(fs.Type) != 0x63677270 {
		return "", errors.New("pure cgroup v2 required")
	}
	b, e := os.ReadFile("/sys/fs/cgroup/cgroup.controllers")
	if e != nil {
		return "", e
	}
	fields := map[string]bool{}
	for _, f := range strings.Fields(string(b)) {
		fields[f] = true
	}
	for _, f := range []string{"cpu", "memory", "pids", "cpuset"} {
		if !fields[f] {
			return "", fmt.Errorf("cgroup controller %s unavailable", f)
		}
	}
	u, e := user.Current()
	if e != nil {
		return "", e
	}
	if !mappings("/etc/subuid", u.Username, u.Uid) || !mappings("/etc/subgid", u.Username, u.Uid) {
		return "", errors.New("existing subordinate UID/GID mapping of at least 65536 required; no host modifications made")
	}
	path, e := helperPath()
	if e != nil {
		return "", e
	}
	b, e = os.ReadFile("/proc/filesystems")
	if e != nil || !strings.Contains(string(b), "overlay") {
		return "", errors.New("overlayfs unavailable; no kernel modules loaded")
	}
	if b, e = os.ReadFile("/proc/sys/kernel/unprivileged_userns_clone"); e == nil && strings.TrimSpace(string(b)) != "1" {
		return "", errors.New("unprivileged user namespaces disabled")
	}
	if n := availableRAMMiB(); n < memory+512 {
		return "", fmt.Errorf("available RAM %d MiB insufficient for %d MiB cluster plus host margin", n, memory)
	}
	if e = m.ensureBus(parent); e != nil {
		return "", e
	}
	unshare, truth := os.Getenv("NIXNETES_UNSHARE"), os.Getenv("NIXNETES_TRUE")
	for _, p := range []string{unshare, truth} {
		if !isStorePath(p) || syscall.Access(p, 1) != nil {
			return "", errors.New("pinned namespace probe missing")
		}
	}
	if e = namespacePreflight(parent, unshare, truth, path); e != nil {
		return "", e
	}
	return path, nil
}

// Inspect host kernel listening sockets. An unexpected external listener on a
// selected port is a hard failure, not proof of rootless isolation.
func parseListeners(raw string, port, addressWidth int) (bool, error) {
	if !validPort(port) || (addressWidth != 8 && addressWidth != 32) {
		return false, errors.New("invalid listener table parameters")
	}
	// Require the actual proc table header. An empty/truncated/malformed
	// read must not be mistaken for proof that a port is free/loopback.
	lines := strings.Split(raw, "\n")
	header := strings.Fields(lines[0])
	// Linux tcp4_seq_show/tcp6_seq_show emit this complete common
	// prefix, with different spellings for the remote address column.
	if len(header) < 12 || header[0] != "sl" || header[1] != "local_address" ||
		(header[2] != "rem_address" && header[2] != "remote_address") ||
		!slices.Equal(header[3:12], []string{"st", "tx_queue", "rx_queue", "tr", "tm->when", "retrnsmt", "uid", "timeout", "inode"}) {
		return false, errors.New("malformed proc TCP listener table header")
	}
	validHex := func(s string, width int) bool {
		if len(s) != width {
			return false
		}
		_, e := hex.DecodeString(s)
		return e == nil
	}
	endpoint := func(s string) (string, string, bool) {
		addr, p, ok := strings.Cut(s, ":")
		return strings.ToUpper(addr), strings.ToUpper(p), ok && validHex(addr, addressWidth) && validHex(p, 4)
	}
	want := fmt.Sprintf("%04X", port)
	found := false
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 10 || !validHex(f[3], 2) {
			return false, errors.New("malformed proc TCP listener table row")
		}
		// Linux include/net/tcp_states.h enumerates 01..0D. 0D
		// (bound inactive, inet_diag pseudo-state) is not a listener;
		// 0A is LISTEN. Unknown/sentinel states are not evidence of
		// a free port. Reject even when the row is for another port.
		state, e := strconv.ParseUint(f[3], 16, 8)
		if e != nil || state < 1 || state > 13 {
			return false, errors.New("unknown proc TCP socket state")
		}
		index, ok := strings.CutSuffix(f[0], ":")
		if _, e := strconv.ParseUint(index, 10, 64); !ok || e != nil {
			return false, errors.New("malformed proc TCP listener slot")
		}
		addr, p, ok := endpoint(f[1])
		_, _, remoteOK := endpoint(f[2])
		if !ok || !remoteOK {
			return false, errors.New("malformed proc TCP listener endpoint")
		}
		// Validate the common queue/timer/retransmission and numeric fields.
		// Ignore optional kernel-version-specific fields after the inode.
		q1, q2, queuesOK := strings.Cut(f[4], ":")
		t1, t2, timerOK := strings.Cut(f[5], ":")
		if !queuesOK || !validHex(q1, 8) || !validHex(q2, 8) ||
			!timerOK || !validHex(t1, 2) || len(t2) < 8 || len(t2) > 16 ||
			!validHex(f[6], 8) {
			return false, errors.New("malformed proc TCP listener counters")
		}
		if _, e := strconv.ParseUint(t2, 16, 64); e != nil {
			return false, errors.New("malformed proc TCP listener timer")
		}
		for _, field := range f[7:10] {
			if _, e := strconv.ParseUint(field, 10, 64); e != nil {
				return false, errors.New("malformed proc TCP listener numeric field")
			}
		}
		if state != 10 || p != want {
			continue
		}
		if addr != "0100007F" && addr != "00000000000000000000000001000000" {
			return false, fmt.Errorf("non-loopback listener on selected port %d", port)
		}
		found = true
	}
	return found, nil
}

func loopbackStateFrom(port int, read func(string) ([]byte, error)) (bool, error) {
	found := false
	for _, table := range []struct {
		path  string
		width int
	}{
		{"/proc/net/tcp", 8},
		{"/proc/net/tcp6", 32},
	} {
		b, e := read(table.path)
		// On a kernel with IPv6 unavailable /proc/net/tcp6 may not
		// exist. Only this exact optional table's ENOENT is benign.
		if table.path == "/proc/net/tcp6" && errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return false, e
		}
		yes, e := parseListeners(string(b), port, table.width)
		if e != nil {
			return false, e
		}
		found = found || yes
	}
	return found, nil
}
func loopbackState(port int) (bool, error) {
	var fs syscall.Statfs_t
	if e := syscall.Statfs("/proc/net", &fs); e != nil || uint64(fs.Type) != 0x9fa0 {
		return false, errors.New("proc TCP listener tables unavailable or not procfs")
	}
	return loopbackStateFrom(port, os.ReadFile)
}
func checkFreePorts(a, b int) error {
	var ls []net.Listener
	defer func() {
		for _, l := range ls {
			l.Close()
		}
	}()
	for _, p := range []int{a, b} {
		if found, e := loopbackState(p); e != nil {
			return e
		} else if found {
			return fmt.Errorf("selected port %d already listening", p)
		}
		l, e := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)))
		if e != nil {
			return fmt.Errorf("loopback port %d unavailable: %w", p, e)
		}
		ls = append(ls, l)
	}
	return nil
}

// Keep interrupt delivery active until startup returns, including the
// bounded exact-identity cleanup path. A delivered terminal hangup during
// foreground startup is cancellation too. Do not override an inherited
// ignored SIGHUP (for example, an explicit nohup invocation).
func startupInterruptContext() (context.Context, context.CancelFunc) {
	signals := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) {
		signals = append(signals, syscall.SIGHUP)
	}
	return signal.NotifyContext(context.Background(), signals...)
}

func Run(args []string, out, errout io.Writer) (result error) {
	syscall.Umask(0077)
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprint(out, help)
		return nil
	}
	cmd := args[0]
	// The alternate outer-RootlessKit candidate must not run the direct K3s
	// command with an unpatched binary. Keep disabled pending exact reviewed invocation.
	if cmd == "up" && os.Getenv("NIXNETES_BACKEND") == "outer-skeleton" {
		return errors.New("outer RootlessKit experiment: cluster startup intentionally disabled until the exact isolated invocation is reviewed")
	}

	switch cmd {
	case "up", "status", "down", "kubeconfig", "kubectl", "import", "doctor":
	default:
		return fmt.Errorf("unknown command %q", cmd)
	}
	o, rest, e := parse(cmd, args[1:], errout)
	if errors.Is(e, flag.ErrHelp) {
		return nil
	}
	if e != nil {
		return e
	}
	if cmd == "up" && o.timingEnabled {
		o.timing = newPhaseTiming(errout)
		o.timing.mark(markerUpStart)
		defer func() { o.timing.finish(result) }()
	}
	if os.Geteuid() == 0 {
		return errors.New("refusing root; only rootless Linux is supported")
	}
	if cmd != "doctor" {
		if e = refusePendingPurgeAtPath(o.root); e != nil {
			return e
		}
	}
	ctx := context.Background()
	if cmd == "down" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, o.timeout)
		defer cancel()
	} else if cmd == "up" || cmd == "doctor" || cmd == "kubectl" || cmd == "status" {
		var stop context.CancelFunc
		ctx, stop = startupInterruptContext()
		defer stop()
		if cmd == "status" {
			var cancel context.CancelFunc
			ctx, cancel = statusObservationContext(ctx)
			defer cancel()
		}
	}
	m, e := managerFromEnv()
	if e != nil {
		return e
	}
	if cmd == "doctor" {
		r, e := pinned()
		if e != nil {
			return e
		}
		_, e = preflight(ctx, m, 2048)
		if e != nil {
			return e
		}
		if contextExpired(ctx) {
			if ctx.Err() != nil {
				return probeFailure("host", ctx.Err())
			}
			return probeFailure("host", context.DeadlineExceeded)
		}
		fmt.Fprintf(out, "rootless prerequisites present; runtime %s; full cluster boot not tested by doctor\n", r.version)
		return nil
	}
	var r runtimeConfig
	var hostPath string
	if cmd == "up" {
		m.separateTerminalGroup = true
		r, e = pinned()
		if e != nil {
			return e
		}
		hostPath, e = preflight(ctx, m, o.memory)
		if e != nil {
			return e
		}
		if ctx.Err() != nil {
			return errors.New("startup canceled before cluster state creation")
		}
		if _, e = os.Lstat(filepath.Join(o.root, o.name, "state.json")); errors.Is(e, os.ErrNotExist) {
			if e = checkFreePorts(o.api, o.demo); e != nil {
				return e
			}
		}
		o.timing.mark(markerPreflightDone)
	}
	if cmd == "up" && ctx.Err() != nil {
		return errors.New("startup canceled before cluster state creation")
	}
	if cmd == "status" && o.quickStatus {
		return quickStatusSnapshot(ctx, m, o, out)
	}
	l, e := openLocationMaybeAbsent(o.root, o.name, cmd == "up", cmd == "down")
	if errors.Is(e, errLifecycleBusy) {
		switch cmd {
		case "status":
			return busyStatus(ctx, m, o, out)
		case "down":
			return waitBusyDown(ctx, m, o, out)
		default:
			return e
		}
	}
	if errors.Is(e, os.ErrNotExist) && (cmd == "status" || cmd == "down") {
		fmt.Fprintln(out, "not created")
		return nil
	}
	if e != nil {
		return e
	}
	defer l.close()
	if cmd == "up" {
		return up(ctx, m, l, o, r, hostPath, out)
	}
	s, e := l.read()
	if errors.Is(e, os.ErrNotExist) && cmd == "down" {
		return reportAbsentDown(l, out, "not created")
	}
	if e != nil {
		return e
	}
	if cmd == "down" {
		// Stop/purge never executes the recorded client, including state
		// created by the historical embedded-K3s profile.
		return downContext(ctx, m, l, s, o, out)
	}
	if e = verifyPinnedClient(s.Client, os.Getenv("NIXNETES_CLIENT")); e != nil {
		return e
	}
	u, e := m.showContext(ctx, s.serverUnit())
	if e != nil {
		return e
	}
	if e = verifyOwned(u, s.description(), s.ServerInvocation); e != nil {
		return e
	}
	if u.running() && !validToken.MatchString(s.ServerInvocation) {
		return errors.New("active unit invocation not recorded; refuse adoption; private state retained for inspection")
	}
	if u.running() {
		if e = verifyLivePersistentVolume(l, s, expectedPersistentMapping); e != nil {
			return e
		}
		if u.CGroup != s.ServerCGroup {
			return errors.New("active unit cgroup changed; stop and inspect")
		}
		if e = m.verifyResourceLimits(s); e != nil {
			return e
		}
	}
	if cmd == "status" {
		if !u.running() {
			fmt.Fprintf(out, "%s: stopped (%s)\n", s.Name, s.Runtime)
			return nil
		}
		stage, probeErr := inspectRunningStatusWithRetry(ctx, s.APIPort, s.DemoPort, loopbackState,
			func(ctx context.Context, stage func(statusStage)) (bool, error) {
				return apiReadyWithStage(ctx, l, s, nil, stage)
			},
			demoOK, func(ctx context.Context) error {
				if err := verifyLivePersistentVolume(l, s, expectedPersistentMapping); err != nil {
					return err
				}
				_, err := m.confirmReadyGeneration(ctx, s)
				return err
			}, func(ctx context.Context) error {
				return statusRetryYield(ctx, l, s, func(ctx context.Context) error { return statusPause(ctx, 250*time.Millisecond) })
			})
		// No status assertion from the prior unlocked/superseded snapshot.
		if l.lock == nil {
			if probeErr != nil {
				return fmt.Errorf("%s: readiness unverified after yielding lifecycle lock: %w", s.Name, probeErr)
			}
			return fmt.Errorf("%s: readiness unverified after yielding lifecycle lock: %s", s.Name, statusObservationOutcome(ctx, stage))
		}
		if probeErr != nil {
			return fmt.Errorf("%s: readiness probe refused (%s): %w", s.Name, stage, probeErr)
		}
		if stage == statusReady && !contextExpired(ctx) {
			return reportReadyStatus(l, s, out)
		}
		if stage == statusReady {
			stage = statusGeneration
		}
		return fmt.Errorf("%s: running; %s; see %s", s.Name, statusObservationOutcome(ctx, stage), l.path("server.log"))
	}
	if !u.running() {
		return errors.New("cluster stopped")
	}
	if found, e := loopbackState(s.APIPort); e != nil {
		return e
	} else if !found {
		return errors.New("owned loopback API not listening")
	}

	learner := s.Learner && !o.trustedAdmin
	if o.trustedAdmin && !s.Learner {
		return errors.New("--trusted-admin applies only to learner experiment")
	}
	var learnerCutoff time.Time
	if learner {
		if learnerCutoff, e = l.learnerLocalCutoff(s); e != nil {
			return errors.New("learner credential unavailable or past local cutoff; renewal unsupported; workload retained; no admin fallback or automatic purge")
		}
	} else {
		if e = l.exportKubeconfig(s); e != nil {
			return errors.New("cluster kubeconfig unavailable")
		}
		if s.Learner {
			fmt.Fprintln(errout, "Trusted admin: privileged cluster access is outside learner restrictions.")
		}
	}
	if cmd == "kubeconfig" {
		name := "kubeconfig.json"
		if learner {
			name = learnerCredentialName
		}
		fmt.Fprintln(out, l.path(name))
		return nil
	}
	if cmd == "import" {
		return importImageArchive(ctx, m, s, rest[0], out, errout)
	}
	if e = validateKubectlArgs(rest); e != nil {
		return e
	}
	if learner {
		if e = validateLearnerClientArgs(rest); e != nil {
			return e
		}
	}
	env, e := clientEnvironmentForMode(l, s, learner)
	if e != nil {
		return e
	}
	clientArgs := l.operationClientArgs(learner, o.clientRequestTimeout, rest...)
	return runUserClient(ctx, l, s.Client, clientArgs, env, os.Stdin, out, errout, o.clientOperationTimeout, learnerCutoff, !learner && explicitClientTTY(rest))
}
func copyPrivate(dst, src string) error {
	input, e := os.Open(src)
	if e != nil {
		return e
	}
	defer input.Close()
	f, e := os.CreateTemp(filepath.Dir(dst), ".nixnetes-image-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = io.Copy(f, input)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	return os.Rename(f.Name(), dst)
}

// Link an immutable Nix store archive into the private K3s import directory.
func linkArchive(dst, src string) error {
	if !strings.HasPrefix(src, "/nix/store/") || !filepath.IsAbs(src) {
		return errors.New("archive must be a pinned Nix store path")
	}
	st, e := os.Stat(src)
	if e != nil || !st.Mode().IsRegular() {
		return errors.New("pinned archive unavailable")
	}
	old, e := os.Lstat(dst)
	if e == nil {
		if old.Mode()&os.ModeSymlink == 0 {
			return errors.New("unexpected existing archive file")
		}
		target, e := os.Readlink(dst)
		if e != nil || target != src {
			return errors.New("existing archive link differs")
		}
		return nil
	}
	if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	return os.Symlink(src, dst)
}
func prepare(l *location, s *State, r runtimeConfig) (string, error) {
	digest, e := mappingDigest()
	if e != nil {
		return "", e
	}
	if s.Persistent {
		if e = checkPersistentBacking(l); e != nil {
			return "", e
		}
		mapping, err := expectedPersistentMapping()
		if err != nil {
			return "", err
		}
		if e = recordPersistentMapping(l, s, mapping); e != nil {
			return "", e
		}
	}
	if e = recordData(l, s, digest); e != nil {
		return "", e
	}
	if e = preparePersistent(l, s); e != nil {
		return "", e
	}
	for _, d := range []string{"data/k3s", "data/k3s/agent", "data/k3s/agent/images", "data/k3s/server", "data/k3s/server/manifests", "data/kl", "data/logs", "data/logs/pods", "data/logs/containers"} {
		p := l.path(d)
		if e = os.Mkdir(p, 0700); e != nil && !errors.Is(e, os.ErrExist) {
			return "", e
		}
		st, e := os.Lstat(p)
		if e != nil {
			return "", e
		}
		if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
			return "", fmt.Errorf("unsafe managed data subdirectory %s", d)
		}
	}
	if s.Learner {
		cfg, e := learnerAdmission(s.Runtime)
		if e != nil {
			return "", e
		}
		cluster, data, e := l.credentialDirectories(s, false)
		if e != nil {
			return "", e
		}
		defer cluster.Close()
		defer data.Close()
		if e = privateWriteAt(data, "learner-admission.json", cfg); e != nil {
			return "", e
		}
	}
	if e = writePrivate(l.path("data/config.yaml"), []byte("{}\n")); e != nil {
		return "", e
	}
	if e = linkArchive(l.path("data/k3s/agent/images/k3s-airgap.tar.zst"), r.airgap); e != nil {
		return "", e
	}
	if e = linkArchive(l.path("data/k3s/agent/images/hello.tar.gz"), r.image); e != nil {
		return "", e
	}
	if e = copyPrivate(l.path("data/k3s/server/manifests/nixnetes-demo.yaml"), r.manifest); e != nil {
		return "", e
	}
	if e = stagePersistentManifests(l, s); e != nil {
		return "", e
	}
	return os.MkdirTemp(l.path("data"), "rk-")
}
func serverArgs(l *location, s *State, rkstate string) []string {
	args := []string{s.Launcher, l.path("data"), strconv.Itoa(s.APIPort), strconv.Itoa(s.DemoPort), "nn-" + s.Token[:12], rkstate, strconv.Itoa(s.PIDLimits.TasksMax), strconv.Itoa(s.PIDLimits.PodMaxPIDs), strconv.Itoa(s.PIDLimits.MaxPods)}
	if s.Learner {
		args = append(args, "learner", strconv.Itoa(s.Memory))
	} else if s.Persistent {
		args = append(args, "persistent", strconv.FormatUint(s.PersistentDev, 10), strconv.FormatUint(s.PersistentInode, 10), s.PersistentMapDigest)
	}
	return args
}

// Called only after the identity-verifying stop has succeeded, while the
// lifecycle lock is held. An observed generation and its recorded cgroup
// are required even when the manager now reports a collected unit.
// The port probe must positively establish absence on both selected ports;
// ambiguous observations never authorize nested credential access.
func failedLearnerCredentialCleanup(l *location, s *State, probe func(int) (bool, error)) error {
	if !validToken.MatchString(s.ServerInvocation) || s.ServerCGroup == "" {
		return errors.New("exact learner generation identity unconfirmed")
	}
	for _, p := range []int{s.APIPort, s.DemoPort} {
		found, e := probe(p)
		if e != nil {
			return e
		}
		if found {
			return fmt.Errorf("selected port %d still listening", p)
		}
	}
	// Preparation was complete for an observed generation. Missing/moved
	// data is therefore a refusal, not evidence that exports are absent.
	return l.removeCredentials(s, false)
}

// Preserve the primary failure and keep the ownership record, logs and
// managed PKI intact. Unlinking exports is not revocation of copied keys.
func learnerFailureAfterStop(l *location, s *State, outcome string, cause error) error {
	if !s.Learner {
		return fmt.Errorf("%s; %w", outcome, cause)
	}
	if e := failedLearnerCredentialCleanup(l, s, loopbackState); e != nil {
		return fmt.Errorf("%s; learner credential cleanup unconfirmed: %v; some managed credential files may already be gone and an admin export may remain; %w", outcome, e, cause)
	}
	return fmt.Errorf("%s; no managed learner or admin credential exports remain (retained PKI not revoked); %w", outcome, cause)
}

// A transient unit has already been launched and its invocation was
// observed. If a subsequent observation/persistence fails, stop only the
// exact known unit via the normal identity-verifying cleanup path. Do not
// claim cleanup or erase metadata when ownership cannot be re-established.
func recordLaunched(m manager, l *location, s *State) error {
	recoverFailure := func(cause error) error {
		if !validToken.MatchString(s.ServerInvocation) {
			return fmt.Errorf("post-launch failure, invocation unknown; cleanup unconfirmed; private state retained: %w", cause)
		}
		if stopErr := m.stopped(s, false, 60*time.Second); stopErr != nil {
			return fmt.Errorf("post-launch failure, scoped cleanup unconfirmed: %v; private state retained: %w", stopErr, cause)
		}
		if s.Learner {
			return learnerFailureAfterStop(l, s, "post-launch failure, exact owned unit stopped; private state retained", cause)
		}
		return fmt.Errorf("post-launch failure, exact owned unit stopped; private state retained: %w", cause)
	}
	if !validToken.MatchString(s.ServerInvocation) {
		return recoverFailure(errors.New("launch invocation not recorded"))
	}
	owned, e := m.show(s.serverUnit())
	if e != nil {
		return recoverFailure(e)
	}
	if e = verifyOwned(owned, s.description(), s.ServerInvocation); e != nil {
		return recoverFailure(e)
	}
	if !owned.running() {
		return recoverFailure(errors.New("owned unit exited before identity persistence"))
	}
	if owned.CGroup == "" || !strings.HasPrefix(owned.CGroup, "/user.slice/") || !strings.HasSuffix(owned.CGroup, "/"+s.serverUnit()) || filepath.Clean(owned.CGroup) != owned.CGroup {
		return recoverFailure(errors.New("owned unit returned invalid cgroup identity"))
	}
	s.ServerCGroup = owned.CGroup
	if e = m.verifyResourceLimits(s); e != nil {
		return recoverFailure(e)
	}
	if e = l.save(s); e != nil {
		return recoverFailure(e)
	}
	return nil
}

// All readiness failure exits close/join the controller before any
// scoped cleanup. If cancellation already won, preserve that terminal
// outcome without weakening identity checks or claiming cleanup success.
func finishReadinessFailure(m manager, l *location, s *State, gate *readinessGate, closeEndpoint func(), cause error, allowStop bool) error {
	terminal := gate.finishFailure()
	closeEndpoint()
	if !allowStop {
		if terminal == canceled {
			return fmt.Errorf("startup canceled; cleanup unconfirmed because exact unit identity could not be verified; private state retained: %w", cause)
		}
		return fmt.Errorf("readiness failed; cleanup unconfirmed because exact unit identity could not be verified; private state retained: %w", cause)
	}
	if stopErr := m.stopped(s, false, 60*time.Second); stopErr != nil {
		if terminal == canceled {
			return fmt.Errorf("startup canceled; scoped cleanup unconfirmed: %v; private state retained: %w", stopErr, cause)
		}
		return fmt.Errorf("readiness failed; scoped cleanup unconfirmed: %v; private state retained: %w", stopErr, cause)
	}
	if s.Learner {
		outcome := fmt.Sprintf("readiness failed; exact owned unit stopped; state/log retained; see %s", l.path("server.log"))
		if terminal == canceled {
			outcome = "startup canceled; exact owned unit stopped; private state retained"
		}
		return learnerFailureAfterStop(l, s, outcome, cause)
	}
	if terminal == canceled {
		return fmt.Errorf("startup canceled; exact owned unit stopped; private state retained: %w", cause)
	}
	return fmt.Errorf("readiness failed; exact owned unit stopped; state/log retained; see %s: %w", l.path("server.log"), cause)
}

// Preserve the complete reuse identity predicate. Persistent refusals must
// never suggest purge as a way to resolve a profile or launcher mismatch:
// the recorded data may be the only copy of the database.
func profileReuseRefusal(s *State, o options, r runtimeConfig) error {
	if s.Persistent != o.persistent || s.Client != r.client || s.Launcher != r.launcher || s.Backend != "outer-stock-experimental" || s.Runtime != r.version || s.APIPort != o.api || s.DemoPort != o.demo || s.Memory != o.memory || s.SwapMiB == nil || *s.SwapMiB != o.swapMiB || s.Cores != o.cores || s.PIDLimits == nil || *s.PIDLimits != o.pidLimits {
		if s.Persistent {
			if s.Client != r.client || s.Launcher != r.launcher || s.Runtime != r.version {
				return errors.New("persistent runtime/client/launcher identity differs; retain data; use original exact profile only if safe, or verified backup restore into a fresh state root; do not purge")
			}
			return errors.New("persistent profile/resources differ; retain data; use original exact profile or verified backup restore into a fresh state root; do not purge")
		}
		return errors.New("reuse same profile/resources or choose a new name; legacy uncapped state must be stopped and purged before reuse")
	}
	return nil
}

func up(interrupt context.Context, m manager, l *location, o options, r runtimeConfig, hostPath string, out io.Writer) error {
	if o.learner {
		if runtime.GOARCH != "amd64" {
			return errors.New("learner experiment requires x86_64 Linux")
		}
		if _, e := learnerPolicyVersion(r.version); e != nil {
			return e
		}
	}
	if e := o.pidLimits.validate(); e != nil {
		return e
	}
	m.separateTerminalGroup = true
	if interrupt.Err() != nil {
		return errors.New("startup canceled before launch; existing cluster not stopped by this command")
	}
	s, e := l.read()
	if errors.Is(e, os.ErrNotExist) {
		entries, e := os.ReadDir(l.dir)
		if e != nil {
			return e
		}
		if len(entries) != 0 {
			return errors.New("refusing unmanaged existing cluster directory")
		}
		b := make([]byte, 16)
		if _, e = rand.Read(b); e != nil {
			return e
		}
		s = &State{Schema: schema, Name: o.name, Runtime: r.version, Client: r.client, Launcher: r.launcher, Backend: "outer-stock-experimental", APIPort: o.api, DemoPort: o.demo, Memory: o.memory, SwapMiB: &o.swapMiB, Cores: o.cores, PIDLimits: &o.pidLimits, Token: hex.EncodeToString(b)}
		if o.learner {
			s.Learner = true
			s.Schema = learnerSchema
		} else if o.persistent {
			s.Persistent = true
			s.Schema = persistentSchema
		}
		if e = l.save(s); e != nil {
			return e
		}
	} else if e != nil {
		return e
	} else if o.learner || s.Learner {
		return errors.New("learner experiment forbids reuse or renewal; retained state unchanged; use a separate fresh name or explicitly manage retained state; purge deletes workload data")
	}
	if e := profileReuseRefusal(s, o, r); e != nil {
		return e
	}
	u, e := m.show(s.serverUnit())
	if e != nil {
		return e
	}
	if e = verifyOwned(u, s.description(), s.ServerInvocation); e != nil {
		return e
	}
	if u.running() && !validToken.MatchString(s.ServerInvocation) {
		return errors.New("active unit invocation not recorded; refuse adoption; private state retained for inspection")
	}
	if u.running() {
		if e = verifyLivePersistentVolume(l, s, expectedPersistentMapping); e != nil {
			return e
		}
		if u.CGroup != s.ServerCGroup {
			return errors.New("active unit cgroup changed; stop and inspect")
		}
		if e = m.verifyResourceLimits(s); e != nil {
			return e
		}
	}
	launchedHere := false
	if !u.running() {
		if interrupt.Err() != nil {
			return errors.New("startup canceled before launch; no new unit created")
		}
		if e = m.stopped(s, false, 60*time.Second); e != nil {
			return e
		}
		if e = checkFreePorts(s.APIPort, s.DemoPort); e != nil {
			return e
		}
		s.ServerInvocation = ""
		s.ServerCGroup = ""
		if e = l.save(s); e != nil {
			return e
		}
		if interrupt.Err() != nil {
			return errors.New("startup canceled before preparation; no new unit created")
		}
		rkstate, e := prepare(l, s, r)
		if e != nil {
			return e
		}
		if e = l.removeCredentials(s, false); e != nil {
			return e
		}
		o.timing.mark(markerArchivePrepareDone)
		if interrupt.Err() != nil {
			return errors.New("startup canceled before launch; private state retained")
		}
		// A systemd-run already in flight stays bounded but is not
		// interrupted mid-launch by the terminal process-group signal.
		// Observe/persist exact invocation before scoped cleanup instead.
		s.ServerInvocation, e = m.launch(l, s, serverArgs(l, s, rkstate), hostPath)
		if e != nil {
			if stopErr := m.stopped(s, false, 60*time.Second); stopErr != nil {
				if interrupt.Err() != nil {
					return fmt.Errorf("startup canceled during launch; cleanup unconfirmed; private state retained: %w", stopErr)
				}
				return fmt.Errorf("launch failed and cleanup unconfirmed: %v; %w", stopErr, e)
			}
			if interrupt.Err() != nil {
				return errors.New("startup canceled during failed launch; no active owned unit observed, private state retained")
			}
			return e
		}
		if e = recordLaunched(m, l, s); e != nil {
			if interrupt.Err() != nil {
				return fmt.Errorf("startup canceled during launch observation; %w", e)
			}
			return e
		}
		launchedHere = true
		o.timing.mark(markerUnitLaunchObserved)
	}
	return waitReadiness(interrupt, m, l, s, o, out, launchedHere)
}

// An invocation observed running before this up call is never stopped
// implicitly by a readiness/health-check failure. The explicit down
// command remains the only way to stop that generation.
func finishCheckFailure(m manager, l *location, s *State, gate *readinessGate, closeEndpoint func(), cause error, allowStop, launchedHere bool) error {
	if launchedHere {
		return finishReadinessFailure(m, l, s, gate, closeEndpoint, cause, allowStop)
	}
	terminal := gate.finishFailure()
	closeEndpoint()
	if terminal == canceled {
		return fmt.Errorf("health check canceled; existing cluster not stopped by this command; private state retained: %w", cause)
	}
	return fmt.Errorf("health check failed; existing cluster not stopped by this command; inspect status/logs or use explicit down: %w", cause)
}
func waitReadiness(interrupt context.Context, m manager, l *location, s *State, o options, out io.Writer, launchedHere bool) error {
	gate, ctx, joinInterrupt := newInterruptibleReadinessGate(interrupt, o.timeout)
	defer joinInterrupt()
	if gate.result() == canceled {
		return finishCheckFailure(m, l, s, gate, func() {}, errors.New("interrupt received before readiness"), true, launchedHere)
	}
	endpoint, e := startCancelEndpoint(generationOf(l.root, l.name, s), gate, peerUID)
	if e != nil {
		return finishCheckFailure(m, l, s, gate, func() {}, errors.New("cancel endpoint unavailable"), true, launchedHere)
	}
	closeController := func() { gate.cancel(); endpoint.close() }
	defer closeController()
	for !contextExpired(ctx) {
		u, e := m.showContext(ctx, s.serverUnit())
		if e != nil {
			if contextExpired(ctx) {
				break
			}
			return finishCheckFailure(m, l, s, gate, endpoint.close, e, true, launchedHere)
		}
		if e = verifyOwned(u, s.description(), s.ServerInvocation); e != nil {
			return finishCheckFailure(m, l, s, gate, endpoint.close, e, false, launchedHere)
		}
		if u.running() && u.CGroup != s.ServerCGroup {
			return finishCheckFailure(m, l, s, gate, endpoint.close, errors.New("owned unit cgroup identity changed"), false, launchedHere)
		}
		if !u.running() {
			return finishCheckFailure(m, l, s, gate, endpoint.close, errors.New("rootless server exited"), true, launchedHere)
		}
		apiLoop, err := loopbackState(s.APIPort)
		if err != nil {
			return finishCheckFailure(m, l, s, gate, endpoint.close, fmt.Errorf("unsafe API listener: %w", err), true, launchedHere)
		}
		demoLoop, err := loopbackState(s.DemoPort)
		if err != nil {
			return finishCheckFailure(m, l, s, gate, endpoint.close, fmt.Errorf("unsafe demo listener: %w", err), true, launchedHere)
		}
		probeReady := false
		if apiLoop && demoLoop {
			probeReady, e = apiReadyWithTiming(ctx, l, s, o.timing)
			if e != nil {
				return finishCheckFailure(m, l, s, gate, endpoint.close, e, true, launchedHere)
			}
		}
		if probeReady && demoOK(ctx, s.DemoPort) {
			// The cap or invocation may change during lengthy API/Hello
			// probes. Never commit readiness from their earlier snapshot.
			allowStop, e := m.confirmReadyGeneration(ctx, s)
			if e != nil {
				return finishCheckFailure(m, l, s, gate, endpoint.close, e, allowStop, launchedHere)
			}
			o.timing.mark(markerHelloHTTP)
			if s.Learner {
				if !launchedHere {
					return finishCheckFailure(m, l, s, gate, endpoint.close, errors.New("learner generation must be fresh"), false, launchedHere)
				}
				cluster, data, e := l.credentialDirectories(s, false)
				if e != nil {
					return finishCheckFailure(m, l, s, gate, endpoint.close, e, allowStop, launchedHere)
				}
				data.Close()
				admin, e := privateReadAt(cluster, "kubeconfig.json", 262144)
				if e != nil {
					cluster.Close()
					return finishCheckFailure(m, l, s, gate, endpoint.close, e, allowStop, launchedHere)
				}
				factory := func(token string) (learnerHTTP, error) { return newLearnerHTTP(admin, s.APIPort, token) }
				raw, expiry, e := learnerActivate(ctx, s.Runtime, admin, s.APIPort, true, factory, time.Now)
				if e != nil {
					cluster.Close()
					return finishCheckFailure(m, l, s, gate, endpoint.close, e, allowStop, launchedHere)
				}
				gen := generationOf(l.root, l.name, s)
				stage, e := stageLearnerCredential(ctx, cluster, raw, s.APIPort, gen, time.Now(), expiry)
				if e != nil {
					cluster.Close()
					return finishCheckFailure(m, l, s, gate, endpoint.close, e, allowStop, launchedHere)
				}
				allowStop, e = m.confirmReadyGeneration(ctx, s)
				if e != nil {
					if ce := stage.discard(); ce != nil {
						e = ce
					}
					cluster.Close()
					return finishCheckFailure(m, l, s, gate, endpoint.close, e, allowStop, launchedHere)
				}
				ok, e := gate.commitLearnerReady(stage, gen)
				cluster.Close()
				if !ok {
					return finishCheckFailure(m, l, s, gate, endpoint.close, e, allowStop, launchedHere)
				}
				endpoint.close()
				fmt.Fprintf(out, "ready: %s (experimental restricted learner)\napi: https://127.0.0.1:%d\nhello: http://127.0.0.1:%d/\nkubeconfig: %s\n", s.Name, s.APIPort, s.DemoPort, l.path(learnerCredentialName))
				return nil
			}
			if gate.commitReady() {
				endpoint.close()
				fmt.Fprintf(out, "ready: %s\napi: https://127.0.0.1:%d\nhello: http://127.0.0.1:%d/\nkubeconfig: %s\n", s.Name, s.APIPort, s.DemoPort, l.path("kubeconfig.json"))
				return nil
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
	cause := errors.New("readiness timed out")
	if gate.result() == canceled {
		cause = errors.New("readiness context canceled")
	}
	return finishCheckFailure(m, l, s, gate, endpoint.close, cause, true, launchedHere)
}

// Treat cache data as private, generated state, not user-provided executable
// preferences. Check all existing entries without following symlinks or
// reading file contents. Normalize only specifically generated kubectl
// cache files that explicitly reset their mode to 0660. Concurrent
// same-user mutation is outside the model.
func validateClientTree(home string, homeDir *os.File, port int) error {
	canonical, e := filepath.EvalSymlinks(home)
	if e != nil || canonical != home {
		return errors.New("noncanonical private client home")
	}
	count := 0
	return filepath.WalkDir(home, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		count++
		if count > 20000 {
			return errors.New("private client cache exceeds entry limit; use a new cluster or purge")
		}
		info, e := entry.Info()
		if e != nil {
			return e
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Getuid()) || info.Mode()&os.ModeSymlink != 0 ||
			(!info.IsDir() && (!info.Mode().IsRegular() || st.Nlink != 1)) {
			return errors.New("unsafe private client cache entry; refuse to follow links or use unowned data")
		}
		relative, e := filepath.Rel(home, path)
		if e != nil {
			return e
		}
		if !info.IsDir() && strings.HasPrefix(relative, "cache/") &&
			(st.Gid != uint32(os.Getegid()) || (st.Mode&07777 != 0600 && st.Mode&07777 != 0660)) {
			return errors.New("unexpected generated cache file mode or group")
		}
		if info.Mode().Perm()&0022 != 0 {
			if info.IsDir() || st.Mode&07777 != 0660 {
				return errors.New("unsafe private client cache entry; refuse to use writable data")
			}
			if e = normalizeKubectlCacheFile(homeDir, relative, port, *st); e != nil {
				return e
			}
		}
		return nil
	})
}
func clientEnvironment(l *location, s *State) ([]string, error) {
	return clientEnvironmentForMode(l, s, false)
}
func clientEnvironmentForMode(l *location, s *State, learner bool) ([]string, error) {
	// Do not execute the embedded K3s multicall client: it may unpack
	// hundreds of MB per first invocation into the caller's real home.
	// Standalone kubectl is pinned by the same immutable Nixpkgs input.
	if filepath.Base(s.Client) != "kubectl" {
		return nil, errors.New("legacy embedded client state: down --purge with the original profile, then create a new cluster")
	}
	homeName := "client-home"
	if learner {
		homeName = "learner-client-home"
	}
	home := l.path("data/" + homeName)
	cluster, data, e := l.credentialDirectories(s, false)
	if e != nil {
		return nil, e
	}
	defer cluster.Close()
	defer data.Close()
	homeDir, e := ensurePrivateChild(data, homeName)
	if e != nil {
		return nil, e
	}
	defer homeDir.Close()
	if e := validateClientTree(home, homeDir, s.APIPort); e != nil {
		return nil, e
	}
	for _, name := range []string{"cache", "config", "state"} {
		dir, e := ensurePrivateChild(homeDir, name)
		if e != nil {
			return nil, e
		}
		dir.Close()
	}
	if e := validateClientTree(home, homeDir, s.APIPort); e != nil {
		return nil, e
	}
	return []string{"PATH=", "KUBECTL_KUBERC=false", "HOME=" + home, "XDG_CACHE_HOME=" + filepath.Join(home, "cache"), "XDG_CONFIG_HOME=" + filepath.Join(home, "config"), "XDG_STATE_HOME=" + filepath.Join(home, "state"), "LANG=C.UTF-8", "KUBECONFIG=/dev/null"}, nil
}

// A local readiness refusal is deterministic and must not be hidden by
// retrying API probes. Messages contain only fixed stages, not raw command,
// credential, filesystem or server responses.
type localReadinessFailure struct{ reason string }

func (e *localReadinessFailure) Error() string { return e.reason }

// Pass the same flock open file description only to the verified pinned
// kubectl. It remains held if the CLI dies before the direct child exits.
// Do not pass this descriptor to user systemd, K3s or arbitrary helpers.
// Linux Pdeathsig is tied to the creating thread, not merely the parent
// process. Pin the calling goroutine until Start and Wait have completed;
// otherwise a normal Go thread retirement could kill an active client.
// The kernel kills the direct child only; the inherited lock remains valid
// until that process actually exits. Do not change its terminal group.
func retainClientLock(c *exec.Cmd, l *location) func() {
	runtime.LockOSThread()
	c.ExtraFiles = []*os.File{l.lock}
	c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return runtime.UnlockOSThread
}

func runClient(ctx context.Context, l *location, s *State, args ...string) error {
	if contextExpired(ctx) {
		return context.DeadlineExceeded
	}
	env, e := clientEnvironment(l, s)
	if e != nil {
		return &localReadinessFailure{"private kubectl cache/state validation failed; inspect managed state or use a new cluster name"}
	}
	if contextExpired(ctx) {
		return context.DeadlineExceeded
	}
	c := exec.CommandContext(ctx, s.Client, l.clientArgs(s, args...)...)
	releaseThread := retainClientLock(c, l)
	defer releaseThread()
	c.Env = env
	c.Stdout = io.Discard
	c.Stderr = io.Discard
	if e = c.Start(); e != nil {
		if contextExpired(ctx) {
			return context.DeadlineExceeded
		}
		return &localReadinessFailure{"pinned kubectl could not start; verify the selected Nix profile"}
	}
	// Nonzero API client exit and per-probe timeout remain retryable.
	return c.Wait()
}

// K3s writes its guest kubeconfig via clientcmd.WriteToFile/os.WriteFile,
// not atomic replacement. An owned, anchored payload can be incomplete
// while the guest writes it. Retry only that content rejection briefly;
// unsafe filesystem identity/modes and failed host export never retry.
// No unvalidated bytes are written or passed to kubectl.
func exportReadinessKubeconfig(ctx context.Context, export func() error, grace, interval time.Duration) error {
	deadline := time.Now().Add(grace)
	for {
		if contextExpired(ctx) {
			return context.DeadlineExceeded
		}
		e := export()
		if !errors.Is(e, errGuestKubeconfigInvalid) || !time.Now().Before(deadline) {
			return e
		}
		delay := min(interval, time.Until(deadline))
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return context.DeadlineExceeded
		case <-timer.C:
		}
	}
}

func apiReady(parent context.Context, l *location, s *State) (bool, error) {
	return apiReadyWithTiming(parent, l, s, nil)
}
func apiReadyWithTiming(parent context.Context, l *location, s *State, timing *phaseTiming) (bool, error) {
	return apiReadyWithStage(parent, l, s, timing, nil)
}

func apiReadyWithStage(parent context.Context, l *location, s *State, timing *phaseTiming, stage func(statusStage)) (bool, error) {
	if stage == nil {
		stage = func(statusStage) {}
	}
	stage(statusKubeconfig)
	if contextExpired(parent) {
		return false, nil
	}
	if e := exportReadinessKubeconfig(parent, func() error { return l.exportKubeconfig(s) }, readinessKubeconfigRetryBudget, 100*time.Millisecond); e != nil {
		if contextExpired(parent) || errors.Is(e, errGuestKubeconfigPending) {
			return false, nil
		}
		return false, &localReadinessFailure{"private kubeconfig validation/export failed; inspect managed state and server log"}
	}
	for i, args := range [][]string{
		{"get", "--raw=/readyz"},
		{"wait", "--for=condition=Ready", "nodes", "--all", "--timeout=2s"},
		{"rollout", "status", "deployment/nixnetes-hello", "-n", "nixnetes-demo", "--timeout=2s"},
	} {
		stage([3]statusStage{statusAPI, statusNodes, statusRollout}[i])
		ctx, cancel := context.WithTimeout(parent, readinessClientBudget)
		err := runClient(ctx, l, s, args...)
		cancel()
		if err != nil {
			if contextExpired(parent) {
				return false, nil
			}
			var refusal *localReadinessFailure
			if errors.As(err, &refusal) {
				return false, refusal
			}
			return false, nil
		}
		// Successful observed probe, not an internal K3s timestamp.
		timing.mark([3]phaseMarker{markerAPIReady, markerNodeReady, markerRolloutReady}[i])
	}
	if s.Persistent {
		stage(statusPersistent)
		return persistentReady(parent, l, s)
	}
	return !contextExpired(parent), nil
}
func demoOK(ctx context.Context, port int) bool {
	c := http.Client{Timeout: readinessHelloBudget, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer c.CloseIdleConnections()
	req, e := http.NewRequestWithContext(ctx, "GET", "http://"+net.JoinHostPort("127.0.0.1", strconv.Itoa(port))+"/", nil)
	if e != nil {
		return false
	}
	resp, e := c.Do(req)
	if e != nil {
		return false
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(io.LimitReader(resp.Body, 1024))
	return e == nil && ctx.Err() == nil && resp.StatusCode == 200 && string(b) == "Hello from Nixnetes!\n"
}

// reportReadyStatus is the final reporting path, after both readiness probes
// and exact-generation verification in status. The learner cutoff is read
// from the same validated local credential as before; this path is read-only.
func reportReadyStatus(l *location, s *State, out io.Writer) error {
	var learnerCutoff time.Time
	if s.Learner {
		var e error
		learnerCutoff, e = l.learnerLocalCutoff(s)
		if e != nil {
			return errors.New("running; learner credential unavailable or past local cutoff; renewal unsupported; workload retained; no automatic purge")
		}
	}
	fmt.Fprintf(out, "%s: ready (%s); hello http://127.0.0.1:%d/\n", s.Name, s.Runtime, s.DemoPort)
	if s.Learner {
		fmt.Fprintf(out, "learner CLI local cutoff: %s (server-reported expiry; not a bearer revocation guarantee)\n", learnerCutoff.Format(time.RFC3339Nano))
	}
	return nil
}

func down(m manager, l *location, s *State, o options, out io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
	defer cancel()
	return downContext(ctx, m, l, s, o, out)
}
func downContext(ctx context.Context, m manager, l *location, s *State, o options, out io.Writer) error {
	return downContextWithCommit(ctx, m, l, s, o, out, persistStoppedState)
}

// The commit seam is internal only: tests can inject deterministic disk
// errors without filling a real filesystem or touching a real service.
func downContextWithCommit(ctx context.Context, m manager, l *location, s *State, o options, out io.Writer, commit func(*location, *State, *State) error) error {
	if e := m.stoppedContext(ctx, s, o.force); e != nil {
		return e
	}
	for _, p := range []int{s.APIPort, s.DemoPort} {
		found, e := loopbackState(p)
		if e != nil {
			return e
		}
		if found {
			return fmt.Errorf("selected port %d still listening; retain state", p)
		}
	}

	if contextExpired(ctx) {
		return errors.New("down budget expired; state retained for retry")
	}
	// Explicit data destruction must verify its persistent identity before
	// removing credentials or clearing ownership metadata. Ordinary down
	// retains the persistent data and does not invoke destructive cleanup.
	if o.purge {
		if e := verifyPersistentPurge(l, s); e != nil {
			return fmt.Errorf("stopped, but persistent purge refused; private state retained; credential exports may remain (not revoked): %w", e)
		}
		if e := preflightPurgeMetadata(l, s, true, true); e != nil {
			return fmt.Errorf("stopped, but purge metadata preflight refused; private state retained; credential exports may remain (not revoked): %w", e)
		}
	}
	// Validate every credential target before changing ownership metadata.
	// A linked/unrecorded entry must preserve its prior state exactly.
	if e := l.preflightCredentialCleanup(s, true); e != nil {
		return fmt.Errorf("stopped, but managed credential cleanup refused; private state retained; credential exports may remain (not revoked): %w", e)
	}
	if contextExpired(ctx) {
		return errors.New("down budget expired after stop; state retained for retry")
	}
	// Persist a refusal-only intent before any credential or data mutation.
	// It is deliberately left on every failure or interruption. Only this
	// synchronous invocation can clear it after exact durable completion.
	var intent *persistentPurgeIntent
	if o.purge && s.Persistent {
		var e error
		intent, e = beginPersistentPurgeIntent(l, s)
		if e != nil {
			return fmt.Errorf("stopped, but persistent purge intent refused; private state retained; credential exports may remain (not revoked): %w", e)
		}
		defer intent.close()
	}
	// Exact stop and selected-port absence have already been established.
	// Durably commit the stopped state before any credential or data
	// unlink. ENOSPC/EIO must not retain a running server merely because
	// metadata cannot be persisted, nor claim success or begin cleanup.
	stopped := *s
	stopped.ServerInvocation = ""
	stopped.ServerCGroup = ""
	if e := commit(l, s, &stopped); e != nil {
		return fmt.Errorf("server stopped, but stopped-state metadata commit unconfirmed; credential exports retained (not revoked); no purge attempted: %w", e)
	}
	*s = stopped
	if contextExpired(ctx) {
		return errors.New("server stopped; budget expired after metadata commit; credential exports retained (not revoked); no purge attempted")
	}
	if e := l.removeCredentials(s, true); e != nil {
		return fmt.Errorf("stopped, but managed credential cleanup refused after metadata commit; private data retained; credential exports may remain (not revoked): %w", e)
	}
	if contextExpired(ctx) {
		return errors.New("down budget expired after credential cleanup; state retained for retry")
	}

	if o.purge {
		if contextExpired(ctx) {
			return errors.New("down budget expired after stop; state retained for retry")
		}
		for _, p := range []int{s.APIPort, s.DemoPort} {
			found, e := loopbackState(p)
			if e != nil {
				return e
			}
			if found {
				return fmt.Errorf("selected port %d still listening; retain state", p)
			}
		}
		if e := secureDir(l.dir, false); e != nil {
			return e
		}
		// Keep state metadata intact until the user-owned data tree has been removed.
		if e := purgeManagedDataContext(ctx, l, s); e != nil {
			return fmt.Errorf("stopped, but some userns-owned data could not be removed; private state retained: %w", e)
		}
		if contextExpired(ctx) {
			return errors.New("down budget expired after data cleanup; state retained for retry")
		}
		if intent != nil {
			if e := intent.confirmDataRemoved(); e != nil {
				return fmt.Errorf("persistent purge completion unconfirmed; intent retained: %w", e)
			}
		}
		// Check all remaining entries before removing the ownership marker,
		// so a failed purge never discards metadata due to an unknown file.
		if e := preflightPurgeMetadata(l, s, false, false); e != nil {
			return fmt.Errorf("stopped, but final metadata recheck refused; private state retained: %w", e)
		}
		if contextExpired(ctx) {
			return errors.New("down budget expired before final metadata removal; state retained for retry")
		}
		if intent != nil {
			if e := intent.finalize(); e != nil {
				return fmt.Errorf("persistent purge finalization incomplete; inspect state root and intent status manually: %w", e)
			}
			fmt.Fprintf(out, "stopped and purged %s\n", s.Name)
			return nil
		}
		// Final short local metadata operations form one phase: no external
		// command and no deadline-induced interruption after marker unlink.
		for _, name := range []string{"server.log", ".nixnetes-data-owner"} {
			if e := os.Remove(l.path(name)); e != nil && !errors.Is(e, os.ErrNotExist) {
				return e
			}
		}
		if e := os.Remove(l.path("state.json")); e != nil {
			return e
		}
		if e := os.Remove(l.dir); e != nil {
			return e
		}
		fmt.Fprintf(out, "stopped and purged %s\n", s.Name)
	} else {
		fmt.Fprintf(out, "stopped %s; private data retained\n", s.Name)
	}
	return nil
}
