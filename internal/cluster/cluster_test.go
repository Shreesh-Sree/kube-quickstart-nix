//go:build linux

package cluster

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func fixture(t *testing.T, port int) []byte {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	pk, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	c := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	k := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
	return []byte(fmt.Sprintf(`apiVersion: v1
clusters:
- cluster:
    certificate-authority-data: %s
    server: https://127.0.0.1:%d
  name: default
contexts:
- context:
    cluster: default
    user: default
  name: default
current-context: default
kind: Config
preferences: {}
users:
- name: default
  user:
    client-certificate-data: %s
    client-key-data: %s
`, c, port, c, k))
}
func TestKubeconfigWhitelist(t *testing.T) {
	raw := fixture(t, 16443)
	b, e := sanitizeKubeconfig(raw, 16443)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Contains(b, []byte("https://127.0.0.1:16443")) || bytes.Contains(b, []byte("preferences")) {
		t.Fatal("not clean sanitized JSON")
	}
	if _, e = sanitizeKubeconfig(b, 16443); e != nil {
		t.Fatal("JSON round trip rejected:", e)
	}
	if _, e = sanitizeKubeconfig(fixture(t, 6443), 16443); e == nil {
		t.Fatal("accepted unexpected port")
	}
	if _, e = sanitizeKubeconfig([]byte("{}"), 16443); e == nil {
		t.Fatal("accepted empty config")
	}
	forwarded, e := sanitizeKubeconfigFromGuest(fixture(t, 6443), 6443, 16443)
	if e != nil || !bytes.Contains(forwarded, []byte("https://127.0.0.1:16443")) {
		t.Fatal("explicit guest forwarding rejected", e)
	}
}
func TestRejectUntrustedYAML(t *testing.T) {
	base := string(fixture(t, 16443))
	variants := []string{
		strings.Replace(base, "server: https://127.0.0.1:16443", "server: https://192.0.2.3:16443", 1),
		strings.Replace(base, "server: https://127.0.0.1:16443", "server: https://localhost.evil:16443", 1),
		strings.Replace(base, "server: https://127.0.0.1:16443", "server: https://127.0.0.1:16443/other", 1),
		strings.Replace(base, "server: https://127.0.0.1:16443", "server: https://127.0.0.1:16443\n    proxy-url: https://example.invalid", 1),
		strings.Replace(base, "    client-key-data:", "    exec:\n      command: malicious\n    client-key-data:", 1),
		strings.Replace(base, "    client-key-data:", "    auth-provider:\n      name: oidc\n    client-key-data:", 1),
		strings.Replace(base, "    client-key-data:", "    client-key: /home/user/.ssh/key\n    client-key-data:", 1),
		strings.Replace(base, "    client-key-data:", "    token: secret\n    client-key-data:", 1),
		strings.Replace(base, "    server:", "    insecure-skip-tls-verify: true\n    server:", 1),
		strings.Replace(base, "    server:", "    server: https://evil.invalid\n    server:", 1),
		strings.Replace(base, "kind: Config", "kind: &anchor Config", 1),
		strings.Replace(base, "kind: Config", "kind: !danger Config", 1),
		strings.Replace(base, "current-context: default", "current-context: *missing", 1),
		strings.Replace(base, "preferences: {}", "preferences: {bad: value}", 1),
		base + "\n---\nkind: Other\n",
		base + "\n---\n",
		strings.Repeat("a", 262145),
	}
	for i, v := range variants {
		if _, e := sanitizeKubeconfig([]byte(v), 16443); e == nil {
			t.Fatalf("accepted untrusted variant %d", i)
		}
	}
}

func TestStateGuard(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	l, e := openLocation(root, "alpha", true)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	if _, e := openLocation(root, "beta", true); e == nil {
		t.Fatal("lock not held")
	}
	if e := writePrivate(l.path("data"), []byte("ok")); e != nil {
		t.Fatal(e)
	}
	b, e := secureRead(l.path("data"), 10)
	if e != nil || string(b) != "ok" {
		t.Fatal(e)
	}
	if e := os.Symlink(l.path("data"), l.path("link")); e != nil {
		t.Fatal(e)
	}
	if _, e = secureRead(l.path("link"), 10); e == nil {
		t.Fatal("accepted symlink")
	}
	if e = os.Chmod(l.path("data"), 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = secureRead(l.path("data"), 10); e == nil {
		t.Fatal("accepted public file")
	}
	if _, e := openLocation(root, "../escape", true); e == nil {
		t.Fatal("accepted name")
	}
}
func TestArgumentProtection(t *testing.T) {
	for _, args := range [][]string{{"get", "pods", "--server=x"}, {"get", "--kubeconfig", "/home/user/config"}, {"config", "view"}, {"get", "-shttps://evil"}, {"get", "-Ashttps://evil"}, {"get", "--context=x"}, {"get", "--cache-dir=/tmp/unsafe"}, {"get", "--cache_dir=/tmp/unsafe"}, {"get", "--client_key=/tmp/unsafe"}, {"get", "--request_timeout=1s"}, {"get", "--kuberc=/tmp/unsafe"}, {"plugin", "list"}, {"edit", "pod"}, {"kustomize", "--enable-exec"}, {"kuberc", "view"}, {"--namespace", "default", "edit", "pod"}} {
		if validateKubectlArgs(args) == nil {
			t.Fatalf("accepted: %v", args)
		}
	}
	if validateKubectlArgs([]string{"get", "pods", "-A", "--selector=app=my_app"}) != nil {
		t.Fatal("valid command rejected")
	}
	for _, args := range [][]string{{"--name", "../x"}, {"--api-port", "80"}, {"--api-port", "18080"}, {"--memory", "1"}, {"--swap-memory", "-1"}, {"--swap-memory", "4097"}, {"--cores", "0"}, {"--state-dir", "relative"}} {
		if _, _, e := parse("up", args, io.Discard); e == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}
func TestMissingRuntimeDoesNotCreateState(t *testing.T) {
	t.Setenv("NIXNETES_VM_RUNNER", "")
	t.Setenv("NIXNETES_CLIENT", "")
	root := filepath.Join(t.TempDir(), "not-created")
	if e := Run([]string{"up", "--state-dir", root}, io.Discard, io.Discard); e == nil {
		t.Fatal("expected missing runtime rejection")
	}
	if _, e := os.Lstat(root); !os.IsNotExist(e) {
		t.Fatalf("unexpected state mutation: %v", e)
	}
}

func TestExperimentalLowMemory(t *testing.T) {
	for _, size := range []string{"1024", "1536"} {
		if _, _, e := parse("up", []string{"--memory", size}, io.Discard); e == nil {
			t.Fatal("unsupported normal profile")
		}
		if _, _, e := parse("up", []string{"--memory", size, "--experimental-low-memory"}, io.Discard); e != nil {
			t.Fatal(e)
		}
	}
	if _, _, e := parse("up", []string{"--allow-software"}, io.Discard); e == nil {
		t.Fatal("software fallback accepted")
	}
}

func TestUnitIdentity(t *testing.T) {
	token := "0123456789abcdef0123456789abcdef"
	s := State{Token: token}
	u := parseUnitInfo("LoadState=loaded\nActiveState=active\nDescription=" + s.description() + "\nInvocationID=" + token + "\n")
	if e := verifyOwned(u, s.description(), token); e != nil {
		t.Fatal(e)
	}
	if e := verifyOwned(u, "unrelated unit", token); e == nil {
		t.Fatal("wrong unit description accepted")
	}
	if e := verifyOwned(u, s.description(), "ffffffffffffffffffffffffffffffff"); e == nil {
		t.Fatal("wrong invocation accepted")
	}
	if e := verifyOwned(unitInfo{Load: "not-found", Active: "inactive"}, s.description(), token); e != nil {
		t.Fatal(e)
	}
}
func TestServerArguments(t *testing.T) {
	l := &location{dir: "/tmp/private-state"}
	s := State{Token: "0123456789abcdef0123456789abcdef", Launcher: "/nix/store/launcher", APIPort: 16443, DemoPort: 18080, PIDLimits: &defaultPIDLimits}
	got := strings.Join(serverArgs(l, &s, "/tmp/private-state/data/rk-run"), "|")
	want := "/nix/store/launcher|/tmp/private-state/data|16443|18080|nn-0123456789ab|/tmp/private-state/data/rk-run|2048|128|10"
	if got != want {
		t.Fatalf("unexpected launcher args %q", got)
	}
}
func TestInnerGuardsBeforeMutation(t *testing.T) {
	bash, e := exec.LookPath("bash")
	if e != nil {
		t.Skip("bash unavailable")
	}
	script, e := filepath.Abs("../../scripts/inner.sh")
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"bad-state-perms", "same-net", "unreadable-net", "shared-mount", "bad-copyup", "extra-interface"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			data := filepath.Join(dir, "data")
			mock := filepath.Join(dir, "bin")
			sentinel := filepath.Join(dir, "mutation")
			if e := os.Mkdir(data, 0700); e != nil {
				t.Fatal(e)
			}
			if e := os.Mkdir(mock, 0700); e != nil {
				t.Fatal(e)
			}
			put := func(name, body string) {
				if e := os.WriteFile(filepath.Join(mock, name), []byte("#!"+bash+"\n"+body+"\n"), 0700); e != nil {
					t.Fatal(e)
				}
			}
			put("id", "printf '0\n'")
			put("stat", `if [ "$MOCK_MODE" = bad-state-perms ]; then echo 755:0; else echo 700:0; fi`)
			put("readlink", `if [ "$1" = "-f" ]; then printf '%s\n' "${@: -1}"; exit; fi
case "$1" in
 /proc/self/ns/net) if [ "$MOCK_MODE" = same-net ]; then echo 'net:[1]'; elif [ "$MOCK_MODE" = unreadable-net ]; then exit 1; else echo 'net:[101]'; fi;;
 /proc/self/ns/mnt) echo 'mnt:[102]';;
 /proc/self/ns/user) echo 'user:[103]';;
 /proc/self/ns/pid) echo 'pid:[104]';;
 *) exit 1;;
esac`)
			put("findmnt", `case "$3" in
 PROPAGATION) if [ "$MOCK_MODE" = shared-mount ]; then echo shared; else echo private; fi;;
 TARGET,FSTYPE,PROPAGATION) if [ "$MOCK_MODE" = bad-copyup ]; then printf '%s ext4 private\n' "${@: -1}"; else printf '%s tmpfs private\n' "${@: -1}"; if [ "${@: -1}" = /run ]; then printf '%s tmpfs private\n' "${@: -1}"; fi; fi;;
 *) exit 1;;
esac`)
			put("ip", `if [ "$*" = "-o link show" ]; then printf '1: lo: <LOOPBACK>\n2: eth0: <UP>\n'; exit; fi
printf 'ip mutation' > "$SENTINEL"; exit 99`)
			for _, name := range []string{"mount", "mkdir", "rm"} {
				put(name, `printf 'mutation' > "$SENTINEL"; exit 99`)
			}
			cmd := exec.Command(bash, script, data, "nn-0123456789ab", "net:[1]", "mnt:[2]", "user:[3]", "pid:[4]", "2048", "128", "10")
			cmd.Env = append(os.Environ(), "PATH="+mock+":"+os.Getenv("PATH"), "MOCK_MODE="+mode, "SENTINEL="+sentinel)
			out, e := cmd.CombinedOutput()
			if e == nil {
				t.Fatalf("guard allowed %s: %s", mode, out)
			}
			if _, e := os.Lstat(sentinel); !os.IsNotExist(e) {
				t.Fatalf("mutation before guard: %v %s", e, out)
			}
			if !strings.Contains(string(out), "nixnetes inner:") {
				t.Fatalf("expected guard diagnostic: %s", out)
			}
		})
	}
}

const tcpHeader = "  sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
const tcp6Header = "  sl local_address remote_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
const tcpCounters = " 00000000:00000000 00:00000000 00000000 1000 0 42\n"

func TestListenerBinding(t *testing.T) {
	good := tcpHeader + " 0: 0100007F:403B 00000000:0000 0A" + tcpCounters
	if found, e := parseListeners(good, 16443, 8); !found || e != nil {
		t.Fatalf("%t %v", found, e)
	}
	if _, e := parseListeners(tcpHeader+" 0: 00000000:403B 00000000:0000 0A"+tcpCounters, 16443, 8); e == nil {
		t.Fatal("wildcard accepted")
	}
	if _, e := parseListeners(tcp6Header+" 0: 00000000000000000000000000000000:403B 00000000000000000000000000000000:0000 0A"+tcpCounters, 16443, 32); e == nil {
		t.Fatal("IPv6 wildcard accepted")
	}
	if found, e := parseListeners(good, 18080, 8); found || e != nil {
		t.Fatalf("%t %v", found, e)
	}
}

func TestOuterSkeletonCannotLaunch(t *testing.T) {
	t.Setenv("NIXNETES_BACKEND", "outer-skeleton")
	root := filepath.Join(t.TempDir(), "no-state")
	if e := Run([]string{"up", "--state-dir", root}, io.Discard, io.Discard); e == nil || !strings.Contains(e.Error(), "disabled") {
		t.Fatalf("%v", e)
	}
	if _, e := os.Lstat(root); !os.IsNotExist(e) {
		t.Fatal("startup gate created state")
	}
}
func TestDataOwnership(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	l, e := openLocation(root, "proof", true)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	s := &State{Token: "0123456789abcdef0123456789abcdef"}
	digest := "matched-fixture"
	if e = recordData(l, s, digest); e != nil {
		t.Fatal(e)
	}
	if e = verifyData(l, s, digest); e != nil {
		t.Fatal(e)
	}
	if e = verifyData(l, s, "changed"); e == nil {
		t.Fatal("mapping change accepted")
	}
	if e = os.Rename(l.path("data"), l.path("renamed")); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(l.path("data"), 0700); e != nil {
		t.Fatal(e)
	}
	if e = verifyData(l, s, digest); e == nil {
		t.Fatal("replaced inode accepted")
	}
}
func TestMountInside(t *testing.T) {
	raw := "23 19 0:31 / /tmp/private\\040state/data/nested rw - tmpfs tmpfs rw"
	if !mountInside(raw, "/tmp/private state/data") {
		t.Fatal("mount missed")
	}
	if mountInside(raw, "/tmp/private state/different") {
		t.Fatal("unrelated mount")
	}
}

func TestPrivateStandaloneClientDeadline(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	l, e := openLocation(root, "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	s := &State{Token: "0123456789abcdef0123456789abcdef", APIPort: 16443}
	if e = recordData(l, s, "fixture-mapping"); e != nil {
		t.Fatal(e)
	}
	if e = writePrivate(l.path("data/kubeconfig"), fixture(t, 6443)); e != nil {
		t.Fatal(e)
	}
	bash, e := exec.LookPath("bash")
	if e != nil {
		t.Skip("bash unavailable")
	}
	sleeper, e := exec.LookPath("sleep")
	if e != nil {
		t.Skip("sleep unavailable")
	}
	binary := filepath.Join(t.TempDir(), "kubectl")
	fake := "#!" + bash + "\n" + `set -eu
[ "$HOME" = "$XDG_CACHE_HOME/.." ] || [ "${XDG_CACHE_HOME%/cache}" = "$HOME" ]
[ "$KUBECONFIG" = /dev/null ]
[ "$PATH" = "" ]
[ "$KUBECTL_KUBERC" = false ]
[ "$1" = --kubeconfig ]
[ "$3" = --cache-dir ]
[ "$4" = "$XDG_CACHE_HOME" ]
[ "$5" = --request-timeout=5s ]
printf '%s\n' "$6" >> "$HOME/calls"
`
	s.Client = binary
	if e = os.WriteFile(binary, []byte(fake+"exec "+sleeper+" 0.04\n"), 0700); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	if ready, err := apiReady(ctx, l, s); !ready || err != nil {
		t.Fatal("standalone healthy client did not become ready")
	}
	cancel()
	b, e := os.ReadFile(l.path("data/client-home/calls"))
	if e != nil || string(b) != "get\nwait\nrollout\n" {
		t.Fatalf("unexpected commands: %q %v", b, e)
	}
	// Separate cancellation of a known-started process from the absolute
	// deadline test. Slow VM scheduling may consume the entire parent
	// deadline before kubectl is even spawned; requiring a fourth log
	// entry in that case is an invalid assertion.
	const healthyCalls = "get\nwait\nrollout\n"
	const blockedCalls = healthyCalls + "get\n"
	pidPath := l.path("data/client-home/blocked-pid")
	assertReaped := func(pid int) {
		t.Helper()
		if pid <= 1 || syscall.Kill(pid, 0) != syscall.ESRCH {
			t.Fatal("blocked standalone client still exists after return")
		}
	}
	readPID := func() (int, bool) {
		b, err := os.ReadFile(pidPath)
		if err != nil || !bytes.HasSuffix(b, []byte("\n")) {
			return 0, false
		}
		pid, err := strconv.Atoi(strings.TrimSuffix(string(b), "\n"))
		return pid, err == nil && pid > 1
	}
	// Deliberately take longer than the old 120ms deadline to even
	// reach the log statement; the cancel test must not race startup.
	slowLog := strings.Replace(fake, "printf '%s\\n' \"$6\" >> \"$HOME/calls\"", "exec_delay=0.35\n"+sleeper+" \"$exec_delay\"\nprintf '%s\\n' \"$6\" >> \"$HOME/calls\"", 1)
	if slowLog == fake {
		t.Fatal("slow client fixture log anchor changed")
	}
	blocked := `printf '%s\n' "$$" > "$HOME/blocked-pid"
` + "exec " + sleeper + " 5\n"
	if e = os.WriteFile(binary, []byte(slowLog+blocked), 0700); e != nil {
		t.Fatal(e)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	type probeResult struct {
		ready bool
		err   error
	}
	results := make(chan probeResult, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ready, err := apiReady(ctx, l, s)
		results <- probeResult{ready, err}
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("blocked fixture did not terminate after cleanup")
		}
	}()
	wait := time.NewTimer(5 * time.Second)
	defer wait.Stop()
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	var blockedPID int
	for blockedPID == 0 {
		select {
		case <-wait.C:
			t.Fatal("slow client never reached its blocked request")
		case early := <-results:
			t.Fatalf("slow client returned before requested cancellation: %+v", early)
		case <-poll.C:
			pid, ok := readPID()
			if !ok {
				continue
			}
			calls, err := os.ReadFile(l.path("data/client-home/calls"))
			if err != nil || string(calls) != blockedCalls {
				t.Fatalf("unexpected commands at cancellation handshake: %q %v", calls, err)
			}
			blockedPID = pid
		}
	}
	cancel()
	select {
	case result := <-results:
		if result.ready || result.err != nil || ctx.Err() != context.Canceled {
			t.Fatalf("canceled client falsely ready or refused: %+v", result)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled client did not terminate promptly")
	}
	<-done
	assertReaped(blockedPID)
	b, e = os.ReadFile(l.path("data/client-home/calls"))
	if e != nil || string(b) != blockedCalls {
		t.Fatalf("unexpected post-cancel calls: %q %v", b, e)
	}

	// Exercise a real short absolute deadline independently, retaining
	// the original bound. Startup may legitimately be skipped entirely.
	if e = os.Remove(pidPath); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(binary, []byte(fake+blocked), 0700); e != nil {
		t.Fatal(e)
	}
	ctx, deadlineCancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer deadlineCancel()
	started := time.Now()
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("absolute parent deadline missing")
	}
	ready, err := apiReady(ctx, l, s)
	// The production gate also compares the monotonic deadline directly.
	// Its wall-clock fallback may return before the context timer goroutine
	// publishes DeadlineExceeded; require the actual deadline to have passed.
	if ready || err != nil || time.Now().Before(deadline) {
		t.Fatal("slow client did not respect absolute parent deadline", ready, err, ctx.Err())
	}
	if time.Since(started) > time.Second {
		t.Fatal("client exceeded absolute parent deadline")
	}
	b, e = os.ReadFile(l.path("data/client-home/calls"))
	if e != nil || (string(b) != blockedCalls && string(b) != blockedCalls+"get\n") {
		t.Fatalf("unexpected post-deadline calls: %q %v", b, e)
	}
	if pid, ok := readPID(); ok {
		assertReaped(pid)
	}
	for _, p := range []string{"data/client-home", "data/client-home/cache", "data/client-home/config", "data/client-home/state"} {
		st, e := os.Stat(l.path(p))
		if e != nil || st.Mode().Perm() != 0700 {
			t.Fatalf("unsafe private directory %s: %v", p, e)
		}
	}
	s.Client = "/nix/store/legacy/bin/k3s"
	if _, e = clientEnvironment(l, s); e == nil {
		t.Fatal("legacy multicall client allowed")
	}
	s.Client = binary
	if e = os.Remove(l.path("data/client-home/config")); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(t.TempDir(), l.path("data/client-home/config")); e != nil {
		t.Fatal(e)
	}
	if _, e = clientEnvironment(l, s); e == nil {
		t.Fatal("symlink config accepted")
	}
}

func TestExactPinnedClientIdentity(t *testing.T) {
	expected := "/nix/store/pinned-kubectl/bin/kubectl"
	if e := validateClientIdentity(expected, expected); e != nil {
		t.Fatal(e)
	}
	for _, got := range []string{"/tmp/kubectl", "/home/example/kubectl", "/nix/store/other/bin/kubectl", "/nix/store/pinned-kubectl/bin/../bin/kubectl", "/nix/store/legacy/bin/k3s"} {
		if e := validateClientIdentity(got, expected); e == nil {
			t.Fatalf("accepted %s", got)
		}
	}
	l, e := openLocation(filepath.Join(t.TempDir(), "state"), "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	s := &State{Schema: schema, Name: "trial", Token: "0123456789abcdef0123456789abcdef", Runtime: "1.36.6+k3s1", Client: "/tmp/kubectl", Launcher: "/nix/store/example/bin/launcher", Backend: "outer-stock-experimental", APIPort: 16443, DemoPort: 18080, Memory: 2048, Cores: 2}
	if e = l.save(s); e != nil {
		t.Fatal(e)
	}
	if _, e = l.read(); e == nil {
		t.Fatal("non-store absolute client accepted by state reader")
	}
	s.Client = "/nix/store/legacy/bin/k3s"
	if e = l.save(s); e != nil {
		t.Fatal(e)
	}
	if _, e = l.read(); e != nil {
		t.Fatal("legacy Nix-store state must remain readable for down", e)
	}
}
func TestPrivateClientNestedCacheSymlink(t *testing.T) {
	l, e := openLocation(filepath.Join(t.TempDir(), "state"), "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	s := &State{Client: "/nix/store/pinned-kubectl/bin/kubectl", Token: "0123456789abcdef0123456789abcdef"}
	if e = recordData(l, s, "fixture-mapping"); e != nil {
		t.Fatal(e)
	}
	if _, e = clientEnvironment(l, s); e != nil {
		t.Fatal(e)
	}
	nested := l.path("data/client-home/cache/discovery")
	if e = os.Mkdir(nested, 0700); e != nil {
		t.Fatal(e)
	}
	outside := filepath.Join(t.TempDir(), "fixture")
	if e = os.WriteFile(outside, []byte("untouched"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(outside, filepath.Join(nested, "file")); e != nil {
		t.Fatal(e)
	}
	if _, e = clientEnvironment(l, s); e == nil {
		t.Fatal("nested cache link accepted")
	}
	b, e := os.ReadFile(outside)
	if e != nil || string(b) != "untouched" {
		t.Fatal("symlink target changed", e)
	}
}

func TestAnchoredCredentialsOutsideSentinel(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	l, e := openLocation(root, "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	s := fixtureState(t, "trial")
	ports := []int{}
	listeners := []net.Listener{}
	for i := 0; i < 2; i++ {
		ln, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		listeners = append(listeners, ln)
		ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
	}
	for _, ln := range listeners {
		ln.Close()
	}
	s.APIPort, s.DemoPort = ports[0], ports[1]
	if e = recordData(l, s, "fixture-mapping"); e != nil {
		t.Fatal(e)
	}
	if e = writePrivate(l.path("data/kubeconfig"), fixture(t, 6443)); e != nil {
		t.Fatal(e)
	}
	if e = l.exportKubeconfig(s); e != nil {
		t.Fatal("valid export", e)
	}
	outside := t.TempDir()
	sentinel := fixture(t, 6443)
	if e = writePrivate(filepath.Join(outside, "kubeconfig"), sentinel); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(l.path("data"), l.path("original-data")); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(outside, l.path("data")); e != nil {
		t.Fatal(e)
	}
	if e = l.exportKubeconfig(s); e == nil {
		t.Fatal("linked data accepted for export")
	}
	bash, e := exec.LookPath("bash")
	if e != nil {
		t.Skip("bash unavailable")
	}
	fake := filepath.Join(t.TempDir(), "systemctl")
	if e = os.WriteFile(fake, []byte("#!"+bash+"\nprintf 'LoadState=not-found\nActiveState=inactive\n'\n"), 0700); e != nil {
		t.Fatal(e)
	}
	m := manager{ctl: fake}
	before, e := os.ReadFile(l.path("state.json"))
	if e != nil {
		t.Fatal(e)
	}
	if e = down(m, l, s, options{timeout: time.Second}, io.Discard); e == nil {
		t.Fatal("down no-purge accepted linked data")
	}
	after, e := os.ReadFile(l.path("state.json"))
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("state changed on credential refusal", e)
	}
	got, e := os.ReadFile(filepath.Join(outside, "kubeconfig"))
	if e != nil || !bytes.Equal(got, sentinel) {
		t.Fatal("outside sentinel changed", e)
	}
	// A directory replacement with unrelated inode must fail as well.
	if e = os.Remove(l.path("data")); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(l.path("data"), 0700); e != nil {
		t.Fatal(e)
	}
	if e = writePrivate(l.path("data/kubeconfig"), sentinel); e != nil {
		t.Fatal(e)
	}
	if e = l.exportKubeconfig(s); e == nil {
		t.Fatal("changed inode accepted for export")
	}
	if e = l.removeCredentials(s, true); e == nil {
		t.Fatal("changed inode accepted for cleanup")
	}
	if _, e = os.Stat(l.path("data/kubeconfig")); e != nil {
		t.Fatal("replacement file removed", e)
	}
	if e = os.Remove(l.path("data/kubeconfig")); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(l.path("data")); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(l.path("original-data"), l.path("data")); e != nil {
		t.Fatal(e)
	}
	if e = down(m, l, s, options{timeout: time.Second}, io.Discard); e != nil {
		t.Fatal("valid down failed", e)
	}
	if _, e = os.Stat(l.path("data/kubeconfig")); !os.IsNotExist(e) {
		t.Fatal("valid credential retained", e)
	}
	if _, e = os.Stat(l.path("kubeconfig.json")); !os.IsNotExist(e) {
		t.Fatal("valid export retained", e)
	}
}
func TestClientCacheHardlink(t *testing.T) {
	l, e := openLocation(filepath.Join(t.TempDir(), "state"), "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	s := &State{Client: "/nix/store/pinned-kubectl/bin/kubectl", Token: "0123456789abcdef0123456789abcdef"}
	if e = recordData(l, s, "fixture-mapping"); e != nil {
		t.Fatal(e)
	}
	if _, e = clientEnvironment(l, s); e != nil {
		t.Fatal(e)
	}
	outside := filepath.Join(t.TempDir(), "fixture")
	if e = os.WriteFile(outside, []byte("untouched"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Link(outside, l.path("data/client-home/cache/hardlink")); e != nil {
		t.Fatal(e)
	}
	if _, e = clientEnvironment(l, s); e == nil {
		t.Fatal("hardlink accepted")
	}
}

func TestAnchoredCredentialDirectorySubstitution(t *testing.T) {
	l, e := openLocation(filepath.Join(t.TempDir(), "state"), "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	s := &State{Token: "0123456789abcdef0123456789abcdef"}
	if e = recordData(l, s, "fixture-mapping"); e != nil {
		t.Fatal(e)
	}
	if e = writePrivate(l.path("data/kubeconfig"), []byte("owned")); e != nil {
		t.Fatal(e)
	}
	cluster, data, e := l.credentialDirectories(s, false)
	if e != nil {
		t.Fatal(e)
	}
	defer cluster.Close()
	defer data.Close()
	external := t.TempDir()
	if e = writePrivate(filepath.Join(external, "kubeconfig"), []byte("external")); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(l.path("data"), l.path("original-data")); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(external, l.path("data")); e != nil {
		t.Fatal(e)
	}
	b, e := privateReadAt(data, "kubeconfig", 128)
	if e != nil || string(b) != "owned" {
		t.Fatal("descriptor followed changed parent", e)
	}
	if e = privateUnlinkAt(data, "kubeconfig"); e != nil {
		t.Fatal(e)
	}
	b, e = os.ReadFile(filepath.Join(external, "kubeconfig"))
	if e != nil || string(b) != "external" {
		t.Fatal("outside file changed", e)
	}
}
func TestMissingStoppedCredentials(t *testing.T) {
	l, e := openLocation(filepath.Join(t.TempDir(), "state"), "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	s := &State{Token: "0123456789abcdef0123456789abcdef"}
	if e = l.removeCredentials(s, true); e != nil {
		t.Fatal("legitimate pre-prepare stop failed", e)
	}
	if e = l.exportKubeconfig(s); e == nil {
		t.Fatal("missing live data accepted")
	}
	if e = writePrivate(l.path(".nixnetes-data-owner"), []byte("other")); e != nil {
		t.Fatal(e)
	}
	if e = l.removeCredentials(s, true); e == nil {
		t.Fatal("unrecorded marker accepted")
	}
}

func TestPostLaunchFailureScopedRecovery(t *testing.T) {
	bash, e := exec.LookPath("bash")
	if e != nil {
		t.Skip("bash unavailable")
	}
	for _, mode := range []string{"show-failure", "save-failure", "pid-cap-failure", "unrelated", "unknown-invocation"} {
		t.Run(mode, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "state")
			l, e := openLocation(root, "trial", true)
			if e != nil {
				t.Fatal(e)
			}
			defer l.close()
			zero := 0
			s := &State{Token: "0123456789abcdef0123456789abcdef", ServerInvocation: "abcdef0123456789abcdef0123456789", SwapMiB: &zero, PIDLimits: &defaultPIDLimits}
			// Force save failure by making the target an existing directory,
			// not by modifying the real filesystem outside this fixture.
			if mode == "save-failure" {
				if e = os.Mkdir(l.path("state.json"), 0700); e != nil {
					t.Fatal(e)
				}
			}
			testdir := t.TempDir()
			fake := filepath.Join(testdir, "systemctl")
			observed := filepath.Join(testdir, "observed")
			stopped := filepath.Join(testdir, "stopped")
			cg := "/user.slice/nixnetes-test-fixture/" + s.serverUnit()
			cgroupRoot := t.TempDir()
			if e = os.MkdirAll(filepath.Join(cgroupRoot, cg), 0700); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(cgroupRoot, cg, "memory.swap.max"), []byte("0\n"), 0600); e != nil {
				t.Fatal(e)
			}
			pids := "2048\n"
			if mode == "pid-cap-failure" {
				pids = "max\n"
			}
			if e = os.WriteFile(filepath.Join(cgroupRoot, cg, "pids.max"), []byte(pids), 0600); e != nil {
				t.Fatal(e)
			}
			script := "#!" + bash + "\n" + fmt.Sprintf("MODE=%q\nOBSERVED=%q\nSTOPPED=%q\nDESC=%q\nINVOCATION=%q\nCGROUP=%q\n", mode, observed, stopped, s.description(), s.ServerInvocation, cg) + `set -eu
if [[ "$2" == stop ]]; then
    printf 'stop' > "$STOPPED"
    exit
fi
[[ "$2" == show ]] || exit 90
if [[ -e "$STOPPED" ]]; then
    printf 'LoadState=not-found
ActiveState=inactive
'
    exit
fi
if [[ "$MODE" == show-failure && ! -e "$OBSERVED" ]]; then
    printf 'seen' > "$OBSERVED"
    exit 9
fi
if [[ "$MODE" == unrelated ]]; then INVOCATION=00000000000000000000000000000000; fi
printf 'LoadState=loaded
ActiveState=active
Description=%s
InvocationID=%s
ControlGroup=%s
' "$DESC" "$INVOCATION" "$CGROUP"
`
			if e = os.WriteFile(fake, []byte(script), 0700); e != nil {
				t.Fatal(e)
			}
			if mode == "unknown-invocation" {
				s.ServerInvocation = ""
			}
			e = recordLaunched(manager{ctl: fake, cgroupRoot: cgroupRoot}, l, s)
			if e == nil {
				t.Fatal("post-launch failure accepted")
			}
			_, statErr := os.Stat(stopped)
			if mode == "unrelated" || mode == "unknown-invocation" {
				if !os.IsNotExist(statErr) || !strings.Contains(e.Error(), "cleanup unconfirmed") {
					t.Fatal("unrelated unit stop attempted or misreported", e)
				}
			} else {
				if statErr != nil || !strings.Contains(e.Error(), "exact owned unit stopped") {
					t.Fatal("owned recovery failed", e, statErr)
				}
			}
		})
	}
}

func TestSwapCapVerification(t *testing.T) {
	root := t.TempDir()
	zero := 0
	s := &State{Token: "0123456789abcdef0123456789abcdef", SwapMiB: &zero}
	s.ServerCGroup = "/user.slice/lab/" + s.serverUnit()
	path := filepath.Join(root, s.ServerCGroup)
	if e := os.MkdirAll(path, 0700); e != nil {
		t.Fatal(e)
	}
	m := manager{cgroupRoot: root}
	if e := m.verifySwapLimit(s); e == nil {
		t.Fatal("missing cap accepted")
	}
	for _, v := range []string{"max", "1048576", "garbage"} {
		if e := os.WriteFile(filepath.Join(path, "memory.swap.max"), []byte(v), 0600); e != nil {
			t.Fatal(e)
		}
		if e := m.verifySwapLimit(s); e == nil {
			t.Fatalf("unverified cap accepted %s", v)
		}
	}
	if e := os.WriteFile(filepath.Join(path, "memory.swap.max"), []byte("0\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := m.verifySwapLimit(s); e != nil {
		t.Fatal(e)
	}
	swap := 128
	s.SwapMiB = &swap
	if e := os.WriteFile(filepath.Join(path, "memory.swap.max"), []byte("134217728"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := m.verifySwapLimit(s); e != nil {
		t.Fatal(e)
	}
	s.SwapMiB = nil
	if e := m.verifySwapLimit(s); e == nil {
		t.Fatal("legacy policy accepted")
	}
}

func TestCleanupArgumentsDirectExec(t *testing.T) {
	expected := "--user|--map-root-user|--map-auto|--|/nix/store/rm/bin/rm|--one-file-system|-rf|--|/tmp/private/data"
	if got := strings.Join(cleanupArgs("/nix/store/rm/bin/rm", "/tmp/private/data"), "|"); got != expected {
		t.Fatalf("unexpected cleanup flags %s", got)
	}
}

// This fixture uses no namespace or deletion. The wrapper execs the Go test
// helper; the same child PID would otherwise write a harmless marker after
// a delay. Verify cancellation waits and prevents the delayed mutation.
func TestDirectCleanupProcessHelper(t *testing.T) {
	if os.Getenv("NIXNETES_TEST_DIRECT_HELPER") != "1" {
		return
	}
	if e := os.WriteFile(os.Getenv("NIXNETES_TEST_STARTED"), []byte(strconv.Itoa(os.Getpid())), 0600); e != nil {
		os.Exit(91)
	}
	time.Sleep(800 * time.Millisecond)
	if e := os.WriteFile(os.Getenv("NIXNETES_TEST_SENTINEL"), []byte("late"), 0600); e != nil {
		os.Exit(92)
	}
	os.Exit(0)
}
func TestDirectCleanupCancellationWaitsForMutator(t *testing.T) {
	bash, e := exec.LookPath("bash")
	if e != nil {
		t.Skip("bash unavailable")
	}
	root := filepath.Join(t.TempDir(), "state")
	l, e := openLocation(root, "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	dir := t.TempDir()
	wrapper := filepath.Join(dir, "wrapper")
	if e = os.WriteFile(wrapper, []byte("#!"+bash+"\nprintf '%s' \"$$\" > \"$NIXNETES_TEST_WRAPPER_PID\"\nexec \"$@\"\n"), 0700); e != nil {
		t.Fatal(e)
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	started := filepath.Join(dir, "started")
	wrapperPID := filepath.Join(dir, "wrapper-pid")
	sentinel := filepath.Join(dir, "sentinel")
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- runDirectCleanup(parent, wrapper, []string{exe, "-test.run=^TestDirectCleanupProcessHelper$"}, []string{"NIXNETES_TEST_DIRECT_HELPER=1", "NIXNETES_TEST_STARTED=" + started, "NIXNETES_TEST_WRAPPER_PID=" + wrapperPID, "NIXNETES_TEST_SENTINEL=" + sentinel, "PATH=/nonexistent"})
	}()
	until := time.Now().Add(3 * time.Second)
	for {
		if b, e := os.ReadFile(started); e == nil && len(b) > 0 {
			break
		}
		if time.Now().After(until) {
			cancel()
			<-done
			t.Fatal("synthetic direct process did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	wrapperBytes, e := os.ReadFile(wrapperPID)
	childBytes, childErr := os.ReadFile(started)
	if e != nil || childErr != nil || !bytes.Equal(wrapperBytes, childBytes) {
		cancel()
		<-done
		t.Fatal("wrapper and direct mutator PID differ", e, childErr)
	}
	if other, e := openLocation(root, "other", true); e == nil {
		other.close()
		t.Fatal("lifecycle lock released during mutation")
	}
	cancel()
	select {
	case e = <-done:
		if e == nil {
			t.Fatal("canceled mutator reported success")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("direct mutator did not reap")
	}
	// Beyond the original child's delay, no late mutation can occur.
	time.Sleep(850 * time.Millisecond)
	if _, e = os.Stat(sentinel); !os.IsNotExist(e) {
		t.Fatal("late mutation after cancellation", e)
	}
}
