//go:build linux

package cluster

import (
	"bytes"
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

func TestActualPinnedKubectlSyntheticReadiness(t *testing.T) {
	oldUmask := syscall.Umask(0077)
	defer syscall.Umask(oldUmask)
	binary := os.Getenv("NIXNETES_TEST_PINNED_KUBECTL")
	if binary == "" {
		t.Skip("optional exact pinned standalone kubectl integration; provide NIXNETES_TEST_PINNED_KUBECTL")
	}
	if e := verifyPinnedClient(binary, binary); e != nil {
		t.Fatal("test requires pinned store executable", e)
	}
	versionCtx, versionCancel := context.WithTimeout(context.Background(), 5*time.Second)
	versionCmd := exec.CommandContext(versionCtx, binary, "version", "--client=true", "-o=json")
	versionCmd.Env = []string{"PATH=", "HOME=" + t.TempDir(), "KUBECONFIG=/dev/null", "KUBECTL_KUBERC=false"}
	versionOut, e := versionCmd.Output()
	versionCancel()
	var version struct {
		ClientVersion struct {
			GitVersion string `json:"gitVersion"`
		} `json:"clientVersion"`
	}
	if e != nil || json.Unmarshal(versionOut, &version) != nil || version.ClientVersion.GitVersion != "v1.36.3" {
		t.Fatal("expected exact standalone kubectl v1.36.3 fixture", e)
	}
	node := map[string]any{"apiVersion": "v1", "kind": "Node", "metadata": map[string]any{"name": "fixture", "uid": "fixture", "resourceVersion": "1"}, "status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}
	deploy := map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "nixnetes-hello", "namespace": "nixnetes-demo", "uid": "fixture-deploy", "resourceVersion": "1", "generation": 1}, "spec": map[string]any{"replicas": 1}, "status": map[string]any{"observedGeneration": 1, "replicas": 1, "updatedReplicas": 1, "availableReplicas": 1, "readyReplicas": 1}}
	var mu sync.Mutex
	requests := []string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if len(requests) < 30 {
			requests = append(requests, r.URL.Path+"?"+r.URL.RawQuery)
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("watch") == "true" {
			var item map[string]any
			if r.URL.Path == "/api/v1/nodes" {
				item = node
			} else if r.URL.Path == "/apis/apps/v1/namespaces/nixnetes-demo/deployments" {
				item = deploy
			}
			if item != nil {
				enc := json.NewEncoder(w)
				_ = enc.Encode(map[string]any{"type": "ADDED", "object": item})
				_ = enc.Encode(map[string]any{"type": "BOOKMARK", "object": map[string]any{"apiVersion": item["apiVersion"], "kind": item["kind"], "metadata": map[string]any{"resourceVersion": "1", "annotations": map[string]string{"k8s.io/initial-events-end": "true"}}}})
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				select {
				case <-r.Context().Done():
				case <-time.After(3 * time.Second):
				}
				return
			}
		}
		var obj any
		switch r.URL.Path {
		case "/readyz":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "ok")
			return
		case "/api":
			obj = map[string]any{"apiVersion": "v1", "kind": "APIVersions", "versions": []string{"v1"}}
		case "/apis":
			obj = map[string]any{"apiVersion": "v1", "kind": "APIGroupList", "groups": []any{map[string]any{"name": "apps", "versions": []any{map[string]any{"groupVersion": "apps/v1", "version": "v1"}}, "preferredVersion": map[string]any{"groupVersion": "apps/v1", "version": "v1"}}}}
		case "/api/v1":
			obj = map[string]any{"apiVersion": "v1", "kind": "APIResourceList", "groupVersion": "v1", "resources": []any{map[string]any{"name": "nodes", "singularName": "node", "namespaced": false, "kind": "Node", "verbs": []string{"get", "list", "watch"}}}}
		case "/apis/apps/v1":
			obj = map[string]any{"apiVersion": "v1", "kind": "APIResourceList", "groupVersion": "apps/v1", "resources": []any{map[string]any{"name": "deployments", "singularName": "deployment", "namespaced": true, "kind": "Deployment", "verbs": []string{"get", "list", "watch"}}}}
		case "/api/v1/nodes":
			if r.URL.Query().Get("watch") == "true" {
				obj = map[string]any{"type": "ADDED", "object": node}
			} else {
				obj = map[string]any{"apiVersion": "v1", "kind": "NodeList", "metadata": map[string]any{"resourceVersion": "1"}, "items": []any{node}}
			}
		case "/api/v1/nodes/fixture":
			obj = node
		case "/apis/apps/v1/namespaces/nixnetes-demo/deployments":
			if r.URL.Query().Get("watch") == "true" {
				obj = map[string]any{"type": "ADDED", "object": deploy}
			} else {
				obj = map[string]any{"apiVersion": "apps/v1", "kind": "DeploymentList", "metadata": map[string]any{"resourceVersion": "1"}, "items": []any{deploy}}
			}
		case "/apis/apps/v1/namespaces/nixnetes-demo/deployments/nixnetes-hello":
			obj = deploy
		default:
			w.WriteHeader(404)
			obj = map[string]any{"apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "NotFound", "code": 404}
		}
		_ = json.NewEncoder(w).Encode(obj)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	l, e := openLocation(filepath.Join(t.TempDir(), "state"), "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	if other, err := openLocation(l.root, l.name, false); !errors.Is(err, errLifecycleBusy) {
		if other != nil {
			other.close()
		}
		t.Fatalf("shared cache lifecycle lock not exclusive: %v", err)
	}
	s := &State{Token: "0123456789abcdef0123456789abcdef", Client: binary, APIPort: port}
	if e = recordData(l, s, "fixture-mapping"); e != nil {
		t.Fatal(e)
	}
	cert := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	raw := string(fixture(t, 6443))
	lines := strings.Split(raw, "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "    certificate-authority-data:") {
			lines[i] = "    certificate-authority-data: " + cert
		}
	}
	raw = strings.Join(lines, "\n")
	if e = writePrivate(l.path("data/kubeconfig"), []byte(raw)); e != nil {
		t.Fatal(e)
	}
	if e = l.exportKubeconfig(s); e != nil {
		t.Fatal("export", e)
	}
	// Recreate actual pinned source temp naming and mode before the child
	// starts. A kill between chmod and rename can strand these files.
	// The private cache guard must retain their bytes, normalize only mode,
	// and allow real sequential kubectl discovery to continue.
	if _, e = clientEnvironment(l, s); e != nil {
		t.Fatal(e)
	}
	var stranded []string
	for _, temp := range []struct{ dir, pattern string }{
		{"cache/discovery/127.0.0.1_" + strconv.Itoa(port), "servergroups.json."},
		{"cache/discovery/127.0.0.1_" + strconv.Itoa(port) + "/apps/v1", "serverresources.json."},
		{"cache/http/.diskv-temp", ""},
	} {
		d := l.path("data/client-home/" + temp.dir)
		if e = os.MkdirAll(d, 0700); e != nil {
			t.Fatal(e)
		}
		f, err := os.CreateTemp(d, temp.pattern)
		if err != nil {
			t.Fatal(err)
		}
		stranded = append(stranded, f.Name())
		if _, err = f.WriteString("interrupted synthetic cache write"); err != nil {
			t.Fatal(err)
		}
		if err = f.Chmod(0660); err != nil {
			t.Fatal(err)
		}
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
	}

	for _, args := range [][]string{{"get", "--raw=/readyz"}, {"wait", "--for=condition=Ready", "nodes", "--all", "--timeout=2s"}, {"rollout", "status", "deployment/nixnetes-hello", "-n", "nixnetes-demo", "--timeout=2s"}} {
		env, e := clientEnvironment(l, s)
		if e != nil {
			_ = filepath.WalkDir(l.path("data/client-home"), func(path string, entry os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				st, err := entry.Info()
				if err != nil {
					return err
				}
				x := st.Sys().(*syscall.Stat_t)
				if (st.Mode().Perm()&0022 != 0) || (!st.IsDir() && (!st.Mode().IsRegular() || x.Nlink != 1)) || x.Uid != uint32(os.Getuid()) {
					rel, _ := filepath.Rel(l.path("data/client-home"), path)
					t.Logf("synthetic rejected cache path=%s mode=%s nlink=%d ownerMatches=%t", rel, st.Mode(), x.Nlink, x.Uid == uint32(os.Getuid()))
				}
				return nil
			})
			t.Fatal("private client", e)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		c := exec.CommandContext(ctx, binary, l.clientArgs(s, args...)...)
		c.Env = env
		start := time.Now()
		b, e := c.CombinedOutput()
		cancel()
		t.Logf("probe %s elapsed=%v output=%q err=%v", args[0], time.Since(start), b, e)
		if e != nil {
			mu.Lock()
			t.Log("synthetic requests", requests)
			mu.Unlock()
			t.Fatal("probe failed")
		}
	}
	// The first three actual commands exercise the exact failure seen on
	// the public candidate. A second identical readiness cycle proves
	// persistent normalized discovery/HTTP cache remains reusable.
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	ready, probeErr := apiReady(ctx, l, s)
	if probeErr != nil {
		t.Fatal(probeErr)
	}
	cancel()
	if !ready {
		t.Fatal("repeated actual client readiness failed")
	}
	if _, e = clientEnvironment(l, s); e != nil {
		t.Fatal("post-readiness cache cleanup guard", e)
	}
	for _, path := range stranded {
		b, err := os.ReadFile(path)
		if err != nil || string(b) != "interrupted synthetic cache write" {
			t.Fatal("stranded file was removed or changed", err)
		}
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatal("stranded cache mode not normalized", err)
		}
	}

	fixtures := 0
	if e = filepath.WalkDir(l.path("data/client-home/cache"), func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		st, e := entry.Info()
		if e != nil {
			return e
		}
		rel, _ := filepath.Rel(l.path("data/client-home"), path)
		if expectedKubectlCacheFile(strings.Split(rel, "/"), s.APIPort) {
			fixtures++
			if st.Mode().Perm() != 0600 {
				return fmt.Errorf("expected normalized cache file, got mode %s", st.Mode())
			}
		}
		return nil
	}); e != nil || fixtures == 0 {
		t.Fatal("actual normalized cache files not observed", e)
	}
	t.Logf("actual standalone kubectl readiness passes repeated cycle; %d expected generated cache files normalized 0600", fixtures)
	// Full gate/Hello path, still entirely synthetic: real standalone
	// kubectl, fake manager, and local HTTP fixture. No system service.
	demo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("Hello from Nixnetes!\n")) }))
	defer demo.Close()
	demoURL, _ := url.Parse(demo.URL)
	s.DemoPort, _ = strconv.Atoi(demoURL.Port())
	s.Name = l.name
	s.ServerInvocation = "abcdef0123456789abcdef0123456789"
	s.ServerCGroup = "/user.slice/nixnetes-fixture/" + s.serverUnit()
	m, stop := fakeBusyManager(t, s)
	// The terminal gate now checks exact live caps. Keep the real pinned
	// client + synthetic manager fixture independent of any host cgroup.
	zero := 0
	budget := defaultPIDLimits
	s.SwapMiB = &zero
	s.PIDLimits = &budget
	m.cgroupRoot = t.TempDir()
	cg := filepath.Join(m.cgroupRoot, s.ServerCGroup)
	if err := os.MkdirAll(cg, 0700); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"memory.swap.max": "0\n", "pids.max": "2048\n"} {
		if err := os.WriteFile(filepath.Join(cg, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var trace bytes.Buffer
	timing := newPhaseTiming(&trace)
	timing.mark(markerUpStart)
	e = waitReadiness(context.Background(), m, l, s, options{timeout: 8 * time.Second, timing: timing}, io.Discard, false)
	timing.finish(e)
	if e != nil {
		t.Fatal("synthetic complete readiness gate failed", e)
	}
	if _, e = os.Stat(stop); !os.IsNotExist(e) {
		t.Fatal("existing synthetic unit stopped")
	}
	assertTimingMessages(t, trace.String(), []phaseMarker{markerUpStart, markerAPIReady, markerNodeReady, markerRolloutReady, markerHelloHTTP, markerUpSuccess})

}
