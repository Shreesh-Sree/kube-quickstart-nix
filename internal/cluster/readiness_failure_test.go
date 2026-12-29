//go:build linux

package cluster

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadinessLocalRefusalVsRetry(t *testing.T) {
	for _, tc := range []struct {
		name     string
		config   string
		client   string
		unsafe   bool
		canceled bool
		fatal    bool
		calls    string
	}{
		{name: "guest pending", config: "missing"},
		{name: "invalid guest config", config: "invalid", fatal: true},
		{name: "linked guest config", config: "link", fatal: true},
		{name: "unsafe cache", unsafe: true, fatal: true},
		{name: "missing binary", client: "missing", fatal: true},
		{name: "exit then retry", client: "fail", calls: "get\n"},
		{name: "cancel first", unsafe: true, canceled: true},
		{name: "cache refusal after first command", client: "poison", fatal: true, calls: "get\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, e := openLocation(filepath.Join(t.TempDir(), "state"), "trial", true)
			if e != nil {
				t.Fatal(e)
			}
			defer l.close()
			bash, e := exec.LookPath("bash")
			if e != nil {
				t.Skip("bash unavailable")
			}
			s := &State{Token: "0123456789abcdef0123456789abcdef", APIPort: 16443, Client: filepath.Join(t.TempDir(), "kubectl")}
			if e = recordData(l, s, "fixture-mapping"); e != nil {
				t.Fatal(e)
			}
			const marker = "synthetic-secret-should-never-appear"
			switch tc.config {
			case "missing":
			case "invalid":
				e = writePrivate(l.path("data/kubeconfig"), []byte(marker))
			case "link":
				e = os.Symlink(filepath.Join(t.TempDir(), "outside"), l.path("data/kubeconfig"))
			default:
				e = writePrivate(l.path("data/kubeconfig"), fixture(t, 6443))
			}
			if e != nil {
				t.Fatal(e)
			}
			if _, e = clientEnvironment(l, s); e != nil {
				t.Fatal(e)
			}
			if tc.unsafe {
				if e = os.Symlink("missing", l.path("data/client-home/cache/unsafe")); e != nil {
					t.Fatal(e)
				}
			}
			if tc.client != "missing" {
				body := "#!" + bash + "\nprintf '%s\\n' \"$6\" >> \"$HOME/calls\"\n"
				switch tc.client {
				case "fail":
					body += "printf '%s' '" + marker + "' >&2\nexit 1\n"
				case "poison":
					body += "printf 'x' > \"$XDG_CACHE_HOME/unknown\"\n"
					// A regular mode-0600 cache file is acceptable; explicitly
					// set a disallowed mode without relying on PATH.
					chmod, err := exec.LookPath("chmod")
					if err != nil {
						t.Skip("chmod unavailable")
					}
					body += "\"" + chmod + "\" 0666 \"$XDG_CACHE_HOME/unknown\"\n"
				}
				if e = os.WriteFile(s.Client, []byte(body), 0700); e != nil {
					t.Fatal(e)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if tc.canceled {
				cancel()
			}
			ready, err := apiReady(ctx, l, s)
			var local *localReadinessFailure
			if ready || errors.As(err, &local) != tc.fatal || (!tc.fatal && err != nil) {
				t.Fatalf("ready=%t error=%v", ready, err)
			}
			if err != nil && (strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), l.dir)) {
				t.Fatal("leaked local detail")
			}
			b, e := os.ReadFile(l.path("data/client-home/calls"))
			if e != nil && !errors.Is(e, os.ErrNotExist) {
				t.Fatal(e)
			}
			if string(b) != tc.calls {
				t.Fatalf("unexpected probe calls: %q", b)
			}
		})
	}
}

func TestGuestWriteRevalidationIsBounded(t *testing.T) {
	for _, tc := range []struct {
		name     string
		sequence []error
		want     error
		maxCalls int
	}{
		{"transient incomplete write", []error{errGuestKubeconfigInvalid, nil}, nil, 2},
		{"unsafe path never retried", []error{os.ErrPermission, nil}, os.ErrPermission, 1},
		{"invalid then unsafe identity", []error{errGuestKubeconfigInvalid, os.ErrPermission, nil}, os.ErrPermission, 2},
		{"missing leaf never retried inside", []error{errGuestKubeconfigPending, nil}, errGuestKubeconfigPending, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			e := exportReadinessKubeconfig(context.Background(), func() error {
				err := tc.sequence[calls]
				calls++
				return err
			}, time.Second, time.Millisecond)
			if e != tc.want || calls != tc.maxCalls {
				t.Fatalf("calls=%d, error=%v", calls, e)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	e := exportReadinessKubeconfig(ctx, func() error { calls++; cancel(); return errGuestKubeconfigInvalid }, time.Second, time.Millisecond)
	if !errors.Is(e, context.DeadlineExceeded) || calls != 1 {
		t.Fatalf("cancellation calls=%d, error=%v", calls, e)
	}
	e = exportReadinessKubeconfig(context.Background(), func() error { return errGuestKubeconfigInvalid }, 0, time.Millisecond)
	if e != errGuestKubeconfigInvalid {
		t.Fatalf("persistent malformed payload not rejected: %v", e)
	}
}

func TestPartialGuestFileCompletesBeforeExport(t *testing.T) {
	l, e := openLocation(filepath.Join(t.TempDir(), "state"), "trial", true)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	s := &State{Token: "0123456789abcdef0123456789abcdef", APIPort: 16443}
	if e = recordData(l, s, "fixture-mapping"); e != nil {
		t.Fatal(e)
	}
	content := fixture(t, 6443)
	f, e := os.OpenFile(l.path("data/kubeconfig"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	cut := len(content) / 2
	if _, e = f.Write(content[:cut]); e != nil {
		t.Fatal(e)
	}
	calls := 0
	e = exportReadinessKubeconfig(context.Background(), func() error {
		calls++
		err := l.exportKubeconfig(s)
		if calls == 1 {
			if !errors.Is(err, errGuestKubeconfigInvalid) {
				t.Fatalf("partial payload was not rejected: %v", err)
			}
			if _, statErr := os.Lstat(l.path("kubeconfig.json")); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatal("exported incomplete kubeconfig")
			}
			if _, writeErr := f.Write(content[cut:]); writeErr != nil {
				t.Fatal(writeErr)
			}
			if closeErr := f.Close(); closeErr != nil {
				t.Fatal(closeErr)
			}
		}
		return err
	}, time.Second, time.Millisecond)
	if e != nil || calls != 2 {
		t.Fatalf("valid completed write did not export: %v (%d calls)", e, calls)
	}
	want, e := sanitizeKubeconfigFromGuest(content, 6443, s.APIPort)
	if e != nil {
		t.Fatal(e)
	}
	got, e := os.ReadFile(l.path("kubeconfig.json"))
	if e != nil || string(got) != string(want) {
		t.Fatal("unexpected exported content")
	}
}
