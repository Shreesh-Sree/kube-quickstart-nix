//go:build linux

package cluster

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestPIDBudgetFlagValidation(t *testing.T) {
	o, _, err := parse("up", nil, io.Discard)
	if err != nil || o.pidLimits != defaultPIDLimits {
		t.Fatal(o.pidLimits, err)
	}
	good := []string{"--tasks-max", "4096", "--pod-max-pids", "256", "--max-pods", "12"}
	o, _, err = parse("up", good, io.Discard)
	if err != nil || o.pidLimits != (pidLimits{4096, 256, 12}) {
		t.Fatal(o.pidLimits, err)
	}
	for _, args := range [][]string{{"--tasks-max", "0"}, {"--tasks-max", "infinity"}, {"--tasks-max", "8193"}, {"--pod-max-pids", "-1"}, {"--pod-max-pids", "63"}, {"--pod-max-pids", "513"}, {"--max-pods", "0"}, {"--max-pods", "31"}, {"--max-pods", "11"}, {"--tasks-max", "2047"}, {"--tasks-max", "99999999999999999999"}} {
		if _, _, err := parse("up", args, io.Discard); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}

func TestPIDCapActualCgroupReadback(t *testing.T) {
	s := fixtureState(t, "trial")
	root := t.TempDir()
	cg := filepath.Join(root, s.ServerCGroup)
	if err := os.MkdirAll(cg, 0700); err != nil {
		t.Fatal(err)
	}
	m := manager{cgroupRoot: root}
	p := filepath.Join(cg, "pids.max")
	if err := m.verifyPIDLimit(s); err == nil {
		t.Fatal("accepted missing cap")
	}
	for _, val := range []string{"max", "0", "2049", "2047", "garbage", "2048 2048", "02048", strings.Repeat("2", 65)} {
		if err := os.WriteFile(p, []byte(val), 0600); err != nil {
			t.Fatal(err)
		}
		if err := m.verifyPIDLimit(s); err == nil {
			t.Fatalf("accepted %q", val)
		}
	}
	if err := os.WriteFile(p, []byte("2048\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.verifyPIDLimit(s); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(root, "other")
	if err := os.WriteFile(dest, []byte("2048\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dest, p); err != nil {
		t.Fatal(err)
	}
	if err := m.verifyPIDLimit(s); err == nil {
		t.Fatal("accepted symlink cap")
	}
	s.PIDLimits = nil
	if err := m.verifyPIDLimit(s); err == nil {
		t.Fatal("accepted uncapped legacy state")
	}
}

func TestPIDBudgetLaunchPropertyAndState(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash unavailable")
	}
	root := t.TempDir()
	l, err := openLocation(filepath.Join(root, "state"), "trial", true)
	if err != nil {
		t.Fatal(err)
	}
	defer l.close()
	s := fixtureState(t, "trial")
	s.PIDLimits = &pidLimits{4096, 256, 12}
	s.ServerInvocation = ""
	s.ServerCGroup = ""
	// Fake manager captures the exact property, never invokes a real service.
	active, argsFile := filepath.Join(root, "active"), filepath.Join(root, "args")
	ctl, runner := filepath.Join(root, "ctl"), filepath.Join(root, "run")
	inv := "abcdef0123456789abcdef0123456789"
	cg := "/user.slice/test/" + s.serverUnit()
	put := func(p, body string) {
		t.Helper()
		if err := os.WriteFile(p, []byte("#!"+bash+"\nset -eu\n"+body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	put(ctl, "if [[ -e "+strconv.Quote(active)+" ]]; then printf '%s\\n' 'LoadState=loaded' 'ActiveState=active' "+strconv.Quote("Description="+s.description())+" "+strconv.Quote("InvocationID="+inv)+" "+strconv.Quote("ControlGroup="+cg)+";else printf '%s\\n' 'LoadState=not-found' 'ActiveState=inactive';fi\n")
	put(runner, "printf '%s\\n' \"$@\" > "+strconv.Quote(argsFile)+"\nprintf yes > "+strconv.Quote(active)+"\n")
	m := manager{ctl: ctl, run: runner, cgroupRoot: filepath.Join(root, "cg")}
	s.ServerInvocation, err = m.launch(l, s, serverArgs(l, s, "/tmp/rk-fixture"), "/fixture")
	if err != nil {
		t.Fatal(err)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, literal := range []string{"--property=TasksMax=4096\n", "\n4096\n256\n12\n"} {
		if !strings.Contains(string(args), literal) {
			t.Fatalf("missing argument %q", literal)
		}
	}
	p := filepath.Join(m.cgroupRoot, cg)
	if err := os.MkdirAll(p, 0700); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"memory.swap.max": "0\n", "pids.max": "4096\n"} {
		if err := os.WriteFile(filepath.Join(p, k), []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := recordLaunched(m, l, s); err != nil {
		t.Fatal(err)
	}
	got, err := l.read()
	if err != nil || got.PIDLimits == nil || *got.PIDLimits != *s.PIDLimits {
		t.Fatal(got, err)
	}
	// Missing historical budget does not prevent reading state for scoped down.
	s.PIDLimits = nil
	if err := l.save(s); err != nil {
		t.Fatal(err)
	}
	got, err = l.read()
	if err != nil || got.PIDLimits != nil {
		t.Fatal(got, err)
	}
	if err := m.verifyResourceLimits(got); err == nil {
		t.Fatal("legacy live state accepted")
	}
}

// Learner launch explicitly refuses /tmp and /var. Keep this synthetic
// fixture under an admissible canonical directory; don't weaken the launcher
// or accidentally test an early path refusal instead of the PID/memory gates.
func outerPIDFixtureRoot(t *testing.T) string {
	t.Helper()
	allowed := func(p string) bool {
		for _, denied := range []string{"/tmp", "/var", "/run"} {
			if p == denied || strings.HasPrefix(p, denied+"/") {
				return false
			}
		}
		return filepath.IsAbs(p)
	}
	temporary, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if allowed(temporary) {
		return temporary
	}
	// NixOS may put ordinary temporary test directories under /tmp.
	// Use a disposable directory in the checkout, not a system path.
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	cwd, err = filepath.EvalSymlinks(cwd)
	if err != nil {
		t.Fatal(err)
	}
	if !allowed(cwd) {
		t.Fatal("PID fixture needs a writable canonical checkout or TMPDIR outside /tmp, /var, and /run")
	}
	root, err := os.MkdirTemp(cwd, ".nixnetes-pid-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Error(err)
		}
	})
	return root
}

func TestOuterPIDCapGateBeforeRootlessKit(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash unavailable")
	}
	source, err := os.ReadFile("../../scripts/outer-launch.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, cap, requested          string
		good                          bool
		memoryRequested, memoryActual string
	}{{"valid", "2048", "2048", true, "", ""}, {"wrong", "2049", "2048", false, "", ""}, {"unlimited", "max", "2048", false, "", ""}, {"missing", "", "2048", false, "", ""}, {"arithmetic", "2047", "2047", false, "", ""}, {"missing-cpuset", "2048", "2048", false, "", ""}, {"learner-low", "2048", "2048", true, "1024", "1073741824"}, {"learner-standard", "2048", "2048", true, "2048", "2147483648"}, {"learner-high", "2048", "2048", true, "16384", "17179869184"}, {"learner-memory-mismatch", "2048", "2048", false, "2048", "1073741824"}, {"learner-memory-unlimited", "2048", "2048", false, "2048", "max"}, {"learner-memory-missing", "2048", "2048", false, "2048", ""}, {"learner-memory-invalid", "2048", "2048", false, "99999", "2147483648"}} {
		t.Run(tc.name, func(t *testing.T) {
			root := outerPIDFixtureRoot(t)
			data := filepath.Join(root, "data")
			rk := filepath.Join(data, "rk-test")
			bin := filepath.Join(root, "bin")
			for _, p := range []string{rk, bin} {
				if err := os.MkdirAll(p, 0700); err != nil {
					t.Fatal(err)
				}
			}
			group := "/user.slice/test/nixnetes-fixture-server.service"
			cgroot := filepath.Join(root, "cg")
			cgdir := filepath.Join(cgroot, group)
			if err := os.MkdirAll(cgdir, 0700); err != nil {
				t.Fatal(err)
			}
			proc := filepath.Join(root, "self-cgroup")
			if err := os.WriteFile(proc, []byte("0::"+group+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			controllers := "cpu io memory pids cpuset\n"
			if tc.name == "missing-cpuset" {
				controllers = "cpu io memory pids\n"
			}
			if err := os.WriteFile(filepath.Join(cgdir, "cgroup.controllers"), []byte(controllers), 0600); err != nil {
				t.Fatal(err)
			}
			if tc.cap != "" {
				if err := os.WriteFile(filepath.Join(cgdir, "pids.max"), []byte(tc.cap+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.memoryActual != "" {
				if err := os.WriteFile(filepath.Join(cgdir, "memory.max"), []byte(tc.memoryActual+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			called := filepath.Join(root, "called")
			put := func(path, body string) {
				t.Helper()
				if err := os.WriteFile(path, []byte("#!"+bash+"\nset -eu\n"+body), 0700); err != nil {
					t.Fatal(err)
				}
			}
			put(filepath.Join(bin, "id"), "echo 1000\n")
			rl, _ := exec.LookPath("readlink")
			if rl == "" {
				t.Skip("readlink unavailable")
			}
			put(filepath.Join(bin, "readlink"), `case "$1" in /proc/self/ns/net) echo 'net:[1]';; /proc/self/ns/mnt) echo 'mnt:[2]';; /proc/self/ns/user) echo 'user:[3]';; /proc/self/ns/pid) echo 'pid:[4]';; *) exec "$REAL_READLINK" "$@";; esac`)
			rkbin := filepath.Join(bin, "rootlesskit")
			put(rkbin, "printf '%s\\n' \"$@\" > "+strconv.Quote(called)+"\n")
			script := filepath.Join(root, "outer.sh")
			body := strings.ReplaceAll(string(source), "/proc/self/cgroup", proc)
			body = strings.ReplaceAll(body, "/sys/fs/cgroup", cgroot)
			if err := os.WriteFile(script, []byte(body), 0700); err != nil {
				t.Fatal(err)
			}
			argsForLauncher := []string{script, data, "16443", "18080", "nn-0123456789ab", rk, tc.requested, "128", "10"}
			if tc.memoryRequested != "" {
				argsForLauncher = append(argsForLauncher, "learner", tc.memoryRequested)
			}
			cmd := exec.Command(bash, argsForLauncher...)
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "REAL_READLINK="+rl, "NIXNETES_ROOTLESSKIT="+rkbin, "NIXNETES_INNER=/fixture/inner")
			out, err := cmd.CombinedOutput()
			args, readErr := os.ReadFile(called)
			if tc.good {
				suffix := "\n2048\n128\n10\n"
				if tc.memoryRequested != "" {
					suffix += "learner\n" + tc.memoryRequested + "\n"
				}
				if err != nil || readErr != nil || !strings.HasSuffix(string(args), suffix) {
					t.Fatalf("correct cap refused: %v %v %s", err, readErr, out)
				}
			} else {
				if err == nil || !os.IsNotExist(readErr) {
					t.Fatalf("bad cap reached RootlessKit: %v %v %s", err, readErr, out)
				}
				reason := "finite service PID limit not enforced"
				switch tc.name {
				case "arithmetic":
					reason = "PID budget outside allowed bounds"
				case "missing-cpuset":
					reason = "missing service controller: cpuset"
				case "learner-memory-mismatch", "learner-memory-unlimited", "learner-memory-missing":
					reason = "finite learner service memory limit not enforced"
				case "learner-memory-invalid":
					reason = "learner memory budget outside allowed bounds"
				}
				if !strings.Contains(string(out), reason) {
					t.Fatalf("wrong rejection stage, expected %q: %s", reason, out)
				}
			}
		})
	}
}
