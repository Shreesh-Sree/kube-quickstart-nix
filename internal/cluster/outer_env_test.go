//go:build linux

package cluster

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise the actual outer launcher using a synthetic cgroup and a safe
// RootlessKit stand-in. No namespaces, services, network or mounts are created.
// PATH can select the exact minimal Nix Bash, where compgen is not built in.
func TestOuterLauncherScrubsEnvironment(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash unavailable")
	}
	envBin, err := exec.LookPath("env")
	if err != nil {
		t.Skip("env unavailable")
	}
	source, err := os.ReadFile("../../scripts/outer-launch.sh")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(source, []byte("< /proc/self/cgroup")) != 1 ||
		bytes.Count(source, []byte("/sys/fs/cgroup$cg/")) != 3 {
		t.Fatal("outer launcher fixture redirections no longer match")
	}
	script := strings.ReplaceAll(string(source), "< /proc/self/cgroup", `< "$MOCK_CGROUP_FILE"`)
	script = strings.ReplaceAll(script, "/sys/fs/cgroup$cg/", "$MOCK_CGROOT$cg/")
	blocked := []string{
		"K3S_TOKEN", "K3S_CONFIG_FILE", "K3S_", "CONTAINERD_ADDRESS", "CONTAINERD_",
		"ROOTLESSKIT_STATE_DIR", "_ROOTLESSKIT_CHILD", "ROOTLESSKIT_", "_ROOTLESSKIT_",
		"KUBECONFIG", "LISTEN_FDS", "LISTEN_PID", "LISTEN_FDNAMES",
		"NOTIFY_SOCKET", "WATCHDOG_PID", "WATCHDOG_USEC", "SSH_AUTH_SOCK", "GPG_AGENT_INFO",
		"DBUS_SESSION_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS",
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy",
	}
	for _, mode := range []string{"all-blocked", "empty", "readonly", "invalid-name", "enumeration-failure"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			root, err := filepath.EvalSymlinks(root)
			if err != nil {
				t.Fatal(err)
			}
			data, bin := filepath.Join(root, "data"), filepath.Join(root, "bin")
			relative := "/user.slice/user-1000.slice/user@1000.service/nixnetes-test-server.service"
			cgroot := filepath.Join(root, "cgroup")
			for _, dir := range []string{filepath.Join(data, "rk-test"), bin, cgroot + relative} {
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			put := func(path, body string, perm os.FileMode) {
				t.Helper()
				if err := os.WriteFile(path, []byte(body), perm); err != nil {
					t.Fatal(err)
				}
			}
			cgfile := filepath.Join(root, "proc-cgroup")
			put(cgfile, "0::"+relative+"\n", 0600)
			put(cgroot+relative+"/pids.max", "2048\n", 0600)
			put(cgroot+relative+"/cgroup.controllers", "cpu cpuset memory pids\n", 0600)
			standin := filepath.Join(bin, "rootlesskit-stub")
			// The test stub writes a nonsecret marker only when invoked and
			// emits the child environment (synthetic values only).
			put(standin, "#!"+bash+"\n"+`set -eu
[[ " $* " = *" --net=none "* && " $* " = *" --ipcns "* ]] || exit 7
printf 'called' > "$MOCK_EXECUTED"
exec "$MOCK_ENV_BIN" -0
`, 0700)
			runScript := script
			if mode == "readonly" {
				const anchor = "# Do not inherit unrelated cluster credentials/config or proxy variables"
				if strings.Count(runScript, anchor) != 1 {
					t.Fatal("scrub test hook no longer matches")
				}
				runScript = strings.Replace(runScript, anchor, "readonly K3S_TOKEN\n"+anchor, 1)
			}
			if mode == "enumeration-failure" {
				put(filepath.Join(bin, "env"), "#!"+bash+"\nexit 17\n", 0700)
			}
			executed := filepath.Join(root, "executed")
			allowed := map[string]string{
				"PATH": bin + ":" + os.Getenv("PATH"), "HOME": root, "XDG_RUNTIME_DIR": root,
				"NIXNETES_ROOTLESSKIT": standin, "NIXNETES_INNER": "/nix/store/fake-inner",
				"MOCK_CGROUP_FILE": cgfile, "MOCK_CGROOT": cgroot, "MOCK_EXECUTED": executed,
				"MOCK_ENV_BIN": envBin, "SYNTHETIC_ALLOWED": "preserve exactly\n= value",
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bash, "-c", runScript, "outer",
				data, "16443", "18080", "nn-0123456789ab", filepath.Join(data, "rk-test"), "2048", "128", "10")
			// Do not copy the user's actual environment into the test.
			for k, v := range allowed {
				cmd.Env = append(cmd.Env, k+"="+v)
			}
			if mode != "empty" {
				for _, k := range blocked {
					cmd.Env = append(cmd.Env, k+"=synthetic-credential\n=value")
				}
			}
			if mode == "invalid-name" {
				cmd.Env = append(cmd.Env, "K3S_BAD-NAME=synthetic-credential")
			}
			out, err := cmd.Output()
			if mode == "readonly" || mode == "invalid-name" || mode == "enumeration-failure" {
				if err == nil {
					t.Fatal("incomplete scrub reached child")
				}
				if _, statErr := os.Stat(executed); !os.IsNotExist(statErr) {
					t.Fatal("stand-in invoked on incomplete scrub")
				}
				if bytes.Contains(out, []byte("synthetic-credential")) {
					t.Fatal("scrub failure emitted credentials")
				}
				return
			}
			if err != nil {
				if exit, ok := err.(*exec.ExitError); ok {
					t.Fatalf("launcher failed: %v (%s)", err, exit.Stderr)
				}
				t.Fatal(err)
			}
			if _, err := os.Stat(executed); err != nil {
				t.Fatal("stand-in not invoked", err)
			}
			child := map[string]string{}
			for _, entry := range strings.Split(string(out), "\x00") {
				if k, v, ok := strings.Cut(entry, "="); ok {
					child[k] = v
				}
			}
			for _, k := range blocked {
				if _, exists := child[k]; exists {
					t.Fatalf("blocked variable %q inherited", k)
				}
			}
			for k, v := range allowed {
				if child[k] != v {
					t.Fatalf("required variable %q changed", k)
				}
			}
		})
	}
}
