//go:build linux

package cluster

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The readiness probes are harmless localhost/fake-client fixtures. A
// successful Hello response changes the simulated cgroup cap or invocation
// after the earlier observation, deterministically exercising the terminal
// readiness check. No host cgroup, unit or real Kubernetes is modified.
func TestTerminalReadinessGenerationAndCapDrift(t *testing.T) {
	for _, mode := range []string{"stable", "pid-drift", "swap-drift", "invocation-drift", "cgroup-drift", "deactivating", "activating", "reloading", "load-invalid"} {
		for _, launchedHere := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/new=%t", mode, launchedHere), func(t *testing.T) {
				l, err := openLocation(filepath.Join(t.TempDir(), "state"), "trial", true)
				if err != nil {
					t.Fatal(err)
				}
				defer l.close()
				s := fixtureState(t, "trial")
				api, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer api.Close()
				s.APIPort = api.Addr().(*net.TCPAddr).Port
				if err := recordData(l, s, "fixture-mapping"); err != nil {
					t.Fatal(err)
				}
				if err := writePrivate(l.path("data/kubeconfig"), fixture(t, 6443)); err != nil {
					t.Fatal(err)
				}
				// runClient only uses this executable fixture. No real API is
				// contacted; the actual API port is a harmless local listener.
				bash, err := exec.LookPath("bash")
				if err != nil {
					t.Skip("bash unavailable")
				}
				client := filepath.Join(t.TempDir(), "kubectl")
				if err := os.WriteFile(client, []byte("#!"+bash+"\nexit 0\n"), 0700); err != nil {
					t.Fatal(err)
				}
				s.Client = client
				m, stopped := fakeBusyManager(t, s)
				m.cgroupRoot = t.TempDir()
				cg := filepath.Join(m.cgroupRoot, s.ServerCGroup)
				if err := os.MkdirAll(cg, 0700); err != nil {
					t.Fatal(err)
				}
				write := func(path, value string) error { return os.WriteFile(path, []byte(value), 0600) }
				if err := write(filepath.Join(cg, "pids.max"), "2048\n"); err != nil {
					t.Fatal(err)
				}
				if err := write(filepath.Join(cg, "memory.swap.max"), "0\n"); err != nil {
					t.Fatal(err)
				}
				drift := filepath.Join(t.TempDir(), "drift")
				// Change only the fake manager's observed identities.
				raw, err := os.ReadFile(m.ctl)
				if err != nil {
					t.Fatal(err)
				}
				body := string(raw)
				// Make only the fixture's final show record dynamic.
				body = strings.Replace(body, "LoadState=loaded\\nActiveState=active\\nDescription=", "LoadState=%s\\nActiveState=%s\\nDescription=", 1)
				body = strings.Replace(body, `"$DESC" "$INV" "$CG"`, `"$LOAD" "$ACTIVE" "$DESC" "$INV" "$CG"`, 1)
				injected := fmt.Sprintf("LOAD=loaded\nACTIVE=active\nif [[ -e %q ]]; then\n", drift)
				if mode == "invocation-drift" {
					injected += "INV=11111111111111111111111111111111\n"
				}
				if mode == "cgroup-drift" {
					injected += "CG=/user.slice/other/" + s.serverUnit() + "\n"
				}
				switch mode {
				case "deactivating", "activating", "reloading":
					injected += "ACTIVE=" + mode + "\n"
				case "load-invalid":
					injected += "LOAD=masked\n"
				}
				injected += ":\nfi\n"
				body = strings.Replace(body, "set -eu\n", "set -eu\n"+injected, 1)
				if err := os.WriteFile(m.ctl, []byte(body), 0700); err != nil {
					t.Fatal(err)
				}
				demo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					var err error
					switch mode {
					case "pid-drift":
						err = write(filepath.Join(cg, "pids.max"), "max\n")
					case "swap-drift":
						err = write(filepath.Join(cg, "memory.swap.max"), "max\n")
					case "invocation-drift", "cgroup-drift", "deactivating", "activating", "reloading", "load-invalid":
						err = write(drift, "changed\n")
					}
					if err != nil {
						http.Error(w, "fixture failed", 500)
						return
					}
					_, _ = w.Write([]byte("Hello from Nixnetes!\n"))
				}))
				defer demo.Close()
				u, err := url.Parse(demo.URL)
				if err != nil {
					t.Fatal(err)
				}
				s.DemoPort, err = strconv.Atoi(u.Port())
				if err != nil {
					t.Fatal(err)
				}
				// Earlier observation is valid in every case.
				if _, err := m.confirmReadyGeneration(context.Background(), s); err != nil {
					t.Fatal(err)
				}
				if err := l.save(s); err != nil {
					t.Fatal(err)
				}
				var out strings.Builder
				err = waitReadiness(context.Background(), m, l, s, options{timeout: 3 * time.Second}, &out, launchedHere)
				if mode == "stable" {
					if err != nil || !strings.Contains(out.String(), "ready: trial") {
						t.Fatalf("stable readiness refused: %v %q", err, out.String())
					}
				} else {
					if err == nil || strings.Contains(out.String(), "ready:") {
						t.Fatalf("readiness accepted drift: %v %q", err, out.String())
					}
					want := map[string]string{"pid-drift": "PID cap differs", "swap-drift": "swap cap differs", "invocation-drift": "invocation identity", "cgroup-drift": "cgroup identity", "deactivating": "not loaded and active", "activating": "not loaded and active", "reloading": "not loaded and active", "load-invalid": "not loaded and active"}[mode]
					if !strings.Contains(err.Error(), want) {
						t.Fatalf("wrong refusal: %v", err)
					}
				}
				wantStop := launchedHere && (mode == "pid-drift" || mode == "swap-drift" || mode == "deactivating" || mode == "activating" || mode == "reloading" || mode == "load-invalid")
				// Status uses the identical terminal read-only gate. An existing
				// drifted generation must also fail that direct check.
				if !launchedHere && mode != "stable" {
					if _, err := m.confirmReadyGeneration(context.Background(), s); err == nil {
						t.Fatal("status terminal gate accepted drift")
					}
				}
				_, statErr := os.Stat(stopped)
				if (wantStop && statErr != nil) || (!wantStop && !os.IsNotExist(statErr)) {
					t.Fatalf("incorrect stop scope: %v, want stop=%t", statErr, wantStop)
				}
			})
		}
	}
}
