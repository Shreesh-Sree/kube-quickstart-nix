//go:build linux

package cluster

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestLocationClosePreservesInheritedDescription(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	l, e := openLocation(root, "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	dup, e := syscall.Dup(int(l.lock.Fd()))
	if e != nil {
		l.close()
		t.Fatal(e)
	}
	defer func() {
		if dup >= 0 {
			syscall.Close(dup)
		}
	}()
	l.close()
	if next, e := openLocation(root, "trial", false); !errors.Is(e, errLifecycleBusy) {
		if next != nil {
			next.close()
		}
		t.Fatal("parent close unlocked inherited description", e)
	}
	if e = syscall.Close(dup); e != nil {
		t.Fatal(e)
	}
	dup = -1
	next, e := openLocation(root, "trial", false)
	if e != nil {
		t.Fatal("last reference close did not release lock", e)
	}
	next.close()
}

// The test parent owns this helper and its pinned kubectl child. It uses
// the exact production private client argument and lock-FD attachment
// path; marker PID is synthetic process evidence, never a production log.
func TestPinnedWriterParentHelper(t *testing.T) {
	if os.Getenv("NIXNETES_TEST_WRITER_PARENT") != "1" {
		return
	}
	old := syscall.Umask(0077)
	defer syscall.Umask(old)
	l, e := openLocation(os.Getenv("NIXNETES_TEST_WRITER_ROOT"), "trial", false)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	s, e := l.read()
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyPinnedClient(s.Client, os.Getenv("NIXNETES_TEST_PINNED_KUBECTL")); e != nil {
		t.Fatal(e)
	}
	if e = l.exportKubeconfig(s); e != nil {
		t.Fatal(e)
	}
	env, e := clientEnvironment(l, s)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, s.Client, l.clientArgs(s, "get", "--raw=/readyz")...)
	releaseThread := retainClientLock(c, l)
	defer releaseThread()
	c.Env = env
	c.Stdout = io.Discard
	c.Stderr = io.Discard
	if e = c.Start(); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(os.Getenv("NIXNETES_TEST_WRITER_PID"), []byte(strconv.Itoa(c.Process.Pid)), 0600); e != nil {
		_ = c.Process.Kill()
		_ = c.Wait()
		t.Fatal(e)
	}
	if e = c.Wait(); e != nil {
		t.Fatal(e)
	}
}

func TestActualPinnedWriterLockLifetime(t *testing.T) {
	binary := os.Getenv("NIXNETES_TEST_PINNED_KUBECTL")
	if binary == "" {
		t.Skip("optional exact pinned standalone kubectl integration")
	}
	if e := verifyPinnedClient(binary, binary); e != nil {
		t.Fatal(e)
	}
	vctx, vcancel := context.WithTimeout(context.Background(), 5*time.Second)
	vc := exec.CommandContext(vctx, binary, "version", "--client=true", "-o=json")
	vc.Env = []string{"PATH=", "HOME=" + t.TempDir(), "KUBECONFIG=/dev/null", "KUBECTL_KUBERC=false"}
	vout, e := vc.Output()
	vcancel()
	var version struct {
		ClientVersion struct {
			GitVersion string `json:"gitVersion"`
		} `json:"clientVersion"`
	}
	if e != nil || json.Unmarshal(vout, &version) != nil || version.ClientVersion.GitVersion != "v1.36.3" {
		t.Fatal("expected exact kubectl v1.36.3")
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	for _, killParent := range []bool{false, true} {
		name := "normal"
		if killParent {
			name = "abrupt-parent-death"
		}
		t.Run(name, func(t *testing.T) {
			requested := make(chan struct{})
			release := make(chan struct{})
			var reqOnce, releaseOnce sync.Once
			releaseWriter := func() { releaseOnce.Do(func() { close(release) }) }
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/readyz" {
					http.NotFound(w, r)
					return
				}
				reqOnce.Do(func() { close(requested) })
				select {
				case <-release:
					_, _ = w.Write([]byte("ok"))
				case <-r.Context().Done():
				}
			}))
			defer srv.Close()
			defer releaseWriter()
			u, _ := url.Parse(srv.URL)
			port, _ := strconv.Atoi(u.Port())
			root := filepath.Join(t.TempDir(), "state")
			l, e := openLocation(root, "trial", true)
			if e != nil {
				t.Fatal(e)
			}
			s := fixtureState(t, "trial")
			s.Client = binary
			s.APIPort = port
			if s.DemoPort == s.APIPort {
				s.DemoPort = 16443
				if s.DemoPort == s.APIPort {
					s.DemoPort = 18080
				}
			}
			if e = recordData(l, s, "fixture-mapping"); e != nil {
				l.close()
				t.Fatal(e)
			}
			cert := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
			raw := strings.Split(string(fixture(t, 6443)), "\n")
			for i, line := range raw {
				if strings.HasPrefix(line, "    certificate-authority-data:") {
					raw[i] = "    certificate-authority-data: " + cert
				}
			}
			if e = writePrivate(l.path("data/kubeconfig"), []byte(strings.Join(raw, "\n"))); e != nil {
				l.close()
				t.Fatal(e)
			}
			if e = l.save(s); e != nil {
				l.close()
				t.Fatal(e)
			}
			l.close()
			pidMarker := filepath.Join(t.TempDir(), "pid")
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestPinnedWriterParentHelper$")
			cmd.Env = append(os.Environ(), "NIXNETES_TEST_WRITER_PARENT=1", "NIXNETES_TEST_WRITER_ROOT="+root, "NIXNETES_TEST_WRITER_PID="+pidMarker)
			// Inherit neither API data nor owner credentials in output.
			cmd.Stdout = io.Discard
			cmd.Stderr = io.Discard
			// The production client uses a 5s request timeout. Start the
			// parent-death evidence clock BEFORE the helper can start
			// kubectl, with a full second of margin. A slow setup must
			// fail the test, never pass on ordinary request expiry.
			proofDeadline := time.Now().Add(4 * time.Second)
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			reaped := false
			defer func() {
				releaseWriter()
				if !reaped {
					_ = cmd.Process.Kill()
					<-done
				}
			}()
			select {
			case <-requested:
			case err := <-done:
				reaped = true
				t.Fatal("writer parent exited before request", err)
			case <-ctx.Done():
				t.Fatal("pinned writer did not reach synthetic API")
			}
			var pid int
			deadline := time.Now().Add(time.Second)
			for time.Now().Before(deadline) {
				b, err := os.ReadFile(pidMarker)
				if err == nil {
					pid, _ = strconv.Atoi(string(b))
					if pid > 0 {
						break
					}
				}
				time.Sleep(5 * time.Millisecond)
			}
			if pid <= 0 {
				t.Fatal("writer PID marker missing")
			}
			lockInfo, e := os.Stat(filepath.Join(root, ".lock"))
			if e != nil {
				t.Fatal(e)
			}
			childLock, e := os.Stat(fmt.Sprintf("/proc/%d/fd/3", pid))
			if e != nil || !os.SameFile(lockInfo, childLock) {
				t.Fatal("actual pinned client did not inherit exact lock fd", e)
			}
			clientInfo, e := os.Stat(binary)
			if e != nil {
				t.Fatal(e)
			}
			childExe, e := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
			if e != nil || !os.SameFile(clientInfo, childExe) {
				t.Fatal("observed process was not exact pinned client", e)
			}
			assertBusy := func() {
				t.Helper()
				next, e := openLocation(root, "trial", false)
				if !errors.Is(e, errLifecycleBusy) {
					if next != nil {
						next.close()
					}
					t.Fatal("writer lock unexpectedly acquirable", e)
				}
			}
			assertBusy()
			if killParent {
				// Kill/reap only our own test helper. The direct pinned
				// child should die via Pdeathsig while its synthetic
				// TLS request remains blocked; no guessed PID signal.
				if !time.Now().Before(proofDeadline) {
					t.Fatal("setup exhausted pre-request-timeout evidence budget")
				}
				if e = cmd.Process.Kill(); e != nil {
					t.Fatal(e)
				}
				select {
				case e = <-done:
					reaped = true
					if e == nil {
						t.Fatal("parent was not killed")
					}
				case <-ctx.Done():
					t.Fatal("parent not reaped")
				}
			} else {
				releaseWriter()
			}
			if !killParent {
				select {
				case e = <-done:
					reaped = true
					if e != nil {
						t.Fatal("normal writer failed", e)
					}
				case <-ctx.Done():
					t.Fatal("normal writer not reaped")
				}
			}
			// Under parent death the child is not ours to reap. Require
			// lock release BEFORE releasing the synthetic HTTP request;
			// no guessed PID kill, force-unlock or request timeout.
			lockCtx, lockCancel := context.WithTimeout(ctx, 3*time.Second)
			if killParent {
				lockCancel()
				lockCtx, lockCancel = context.WithDeadline(ctx, proofDeadline)
			}
			defer lockCancel()
			for !contextExpired(lockCtx) {
				next, e := openLocation(root, "trial", false)
				if e == nil {
					next.close()
					if killParent {
						if !time.Now().Before(proofDeadline) {
							t.Fatal("lock release not established before request-timeout evidence deadline")
						}
						t.Log("parent death released lock before request could time out, with synthetic TLS response withheld")
					}
					return
				}
				if !errors.Is(e, errLifecycleBusy) {
					t.Fatal(e)
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatal("lock leaked after client exit or parent death")
		})
	}
}

func TestFailedPinnedClientStartDoesNotLeakLock(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	l, e := openLocation(root, "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	c := exec.Command(filepath.Join(t.TempDir(), "absent-client"))
	releaseThread := retainClientLock(c, l)
	defer releaseThread()
	if e = c.Start(); e == nil {
		_ = c.Process.Kill()
		_ = c.Wait()
		l.close()
		t.Fatal("unexpected process start")
	}
	l.close()
	next, e := openLocation(root, "trial", false)
	if e != nil {
		t.Fatal("failed start leaked lock", e)
	}
	next.close()
}
