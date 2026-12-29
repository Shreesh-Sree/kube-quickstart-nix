package cluster

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The production script is exercised in a synthetic directory tree; its only
// kernel-facing paths and commands are redirected/mocked. Never run RootlessKit,
// mount, ip or the real K3s binary from this test.
func TestInnerPrivateRancherAndServerHome(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash unavailable")
	}
	readlink, err := exec.LookPath("readlink")
	if err != nil {
		t.Skip("readlink unavailable")
	}
	source, err := os.ReadFile("../../scripts/inner.sh")
	if err != nil {
		t.Fatal(err)
	}
	realStat, err := exec.LookPath("stat")
	if err != nil {
		t.Skip("stat unavailable")
	}
	realHead, err := exec.LookPath("head")
	if err != nil {
		t.Skip("head unavailable")
	}
	for _, mode := range []string{"symlink", "dangling", "absent", "empty", "file", "nonempty", "mounted", "nested-mount", "bad-parent", "mixed-mount", "unowned", "home-nonempty", "home-dangling", "bad-proc", "bad-supervisor", "bad-var-run", "bad-supervisor-root", "ambiguous-mount", "reuse-runtime", "fresh-alias-mismatch", "fresh-options", "resolver-mismatch", "resolver-absolute", "resolver-relative-run", "resolver-dangling", "resolver-absent", "resolver-real-file", "resolver-directory", "resolver-mounted", "resolver-submount", "runtime-hidden", "runtime-visible", "runtime-visible-fresh", "runtime-stacked-fresh", "runtime-escaped-hidden", "runtime-escaped-visible", "runtime-bad-escape", "runtime-cycle", "runtime-missing-parent", "runtime-duplicate", "runtime-missing-active", "runtime-root-mismatch", "runtime-type-mismatch", "runtime-self-root", "runtime-bad-separator", "runtime-inconsistent-path", "runtime-self-cycle", "runtime-nsfs-root", "runtime-root-bad-escape", "runtime-old-copyup", "runtime-opaque-roots", "runtime-ambiguous-attachment", "runtime-no-final-newline", "runtime-read-error", "runtime-overlimit", "learner-policy", "learner-policy-low", "learner-policy-high", "learner-mask-capacity", "learner-mask-inodes", "learner-mask-statfs-error", "learner-mask-statfs-malformed", "learner-mask-mount-error", "learner-invalid-memory", "learner-missing", "learner-symlink", "learner-bad-mode", "learner-mask-reused", "learner-mask-visible", "learner-mask-wrong-mode", "learner-mask-missing-flag", "learner-mask-supervisor", "learner-mask-symlink", "learner-mask-propagation", "learner-mask-state-conflict"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			root, err := filepath.EvalSymlinks(root)
			if err != nil {
				t.Fatal(err)
			}
			host := filepath.Join(root, "outside")
			safe := filepath.Join(root, "sandbox")
			bin := filepath.Join(root, "bin")
			data := filepath.Join(root, "data")
			mutation := filepath.Join(root, "mutation")
			executed := filepath.Join(root, "executed")
			leaf := filepath.Join(safe, "var/lib/rancher")
			home := filepath.Join(safe, "run/nixnetes-home")
			asset := filepath.Join(host, "k3s/data/fallback/bin/k3s")
			foreignHome := filepath.Join(host, "home")
			for _, d := range []string{filepath.Join(safe, "etc"), filepath.Join(safe, "tmp"), filepath.Join(safe, "var/tmp"), filepath.Join(safe, "run"), filepath.Join(safe, "var/lib"), filepath.Join(safe, "var/log"), filepath.Join(safe, "dev"), filepath.Join(safe, "proc/sys/net/ipv4"), filepath.Dir(asset), foreignHome, bin, data} {
				if err := os.MkdirAll(d, 0700); err != nil {
					t.Fatal(err)
				}
			}
			put := func(path, body string, perm os.FileMode) {
				t.Helper()
				if err := os.WriteFile(path, []byte(body), perm); err != nil {
					t.Fatal(err)
				}
			}
			if strings.HasPrefix(mode, "learner-") && mode != "learner-missing" && mode != "learner-symlink" {
				payload, e := learnerAdmission("1.35.10+k3s1")
				if e != nil {
					t.Fatal(e)
				}
				put(filepath.Join(data, "learner-admission.json"), string(payload), 0600)
			}
			if mode == "learner-symlink" {
				if e := os.Symlink(asset, filepath.Join(data, "learner-admission.json")); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "learner-mask-state-conflict" {
				data = filepath.Join(safe, "var", "state")
				if e := os.Mkdir(data, 0700); e != nil {
					t.Fatal(e)
				}
			}
			put(filepath.Join(safe, "tmp/sentinel"), "old tmp\n", 0600)
			put(filepath.Join(safe, "var/tmp/sentinel"), "old var tmp\n", 0600)
			put(filepath.Join(safe, "var/sentinel"), "old var\n", 0600)
			if mode == "learner-mask-symlink" {
				if e := os.Rename(filepath.Join(safe, "tmp"), filepath.Join(safe, "tmp-original")); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(filepath.Join(safe, "tmp-original"), filepath.Join(safe, "tmp")); e != nil {
					t.Fatal(e)
				}
			}
			put(asset, "host asset must remain untouched\n", 0700)
			put(filepath.Join(foreignHome, "sentinel"), "host home must remain untouched\n", 0600)
			put(filepath.Join(safe, "dev/kmsg"), "", 0600)
			resolver := filepath.Join(safe, "etc/resolv.conf")
			copyUpResolver := filepath.Join(safe, "etc/.ro-synthetic/resolv.conf")
			if err := os.MkdirAll(filepath.Dir(copyUpResolver), 0700); err != nil {
				t.Fatal(err)
			}
			put(copyUpResolver, "old resolver\n", 0644)
			put(filepath.Join(safe, "run/foreign-resolver"), "old runtime resolver\n", 0644)
			switch mode {
			case "resolver-absent":
			case "resolver-real-file":
				put(resolver, "untrusted real resolver\n", 0644)
			case "resolver-directory":
				if err := os.Mkdir(resolver, 0700); err != nil {
					t.Fatal(err)
				}
			default:
				target := ".ro-synthetic/resolv.conf"
				switch mode {
				case "resolver-absolute":
					target = filepath.Join(safe, "run/foreign-resolver")
				case "resolver-relative-run":
					target = "../run/foreign-resolver"
				case "resolver-dangling":
					target = filepath.Join(host, "never-existed")
				}
				if err := os.Symlink(target, resolver); err != nil {
					t.Fatal(err)
				}
			}
			put(filepath.Join(safe, "run", "host-socket-sentinel"), "must remain hidden\n", 0600)
			alias := filepath.Join(safe, "var/run")
			aliasTarget := filepath.Join(safe, "run")
			if mode == "bad-var-run" {
				aliasTarget = host
			}
			if err := os.Symlink(aliasTarget, alias); err != nil {
				t.Fatal(err)
			}
			put(filepath.Join(safe, "proc/sys/net/ipv4/ip_forward"), "0\n", 0600)
			if err := os.Symlink(foreignHome, home); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "symlink":
				if err := os.Symlink(host, leaf); err != nil {
					t.Fatal(err)
				}
			case "dangling":
				if err := os.Symlink(filepath.Join(host, "missing"), leaf); err != nil {
					t.Fatal(err)
				}
			case "absent":
			case "empty", "mounted", "nested-mount", "bad-parent", "mixed-mount", "unowned":
				if err := os.Mkdir(leaf, 0700); err != nil {
					t.Fatal(err)
				}
			case "file":
				put(leaf, "foreign file\n", 0600)
			case "nonempty":
				if err := os.Mkdir(leaf, 0700); err != nil {
					t.Fatal(err)
				}
				put(filepath.Join(leaf, "sentinel"), "foreign directory\n", 0600)
			case "home-nonempty":
				if err := os.Symlink(host, leaf); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(home); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(home, 0700); err != nil {
					t.Fatal(err)
				}
				put(filepath.Join(home, "sentinel"), "foreign home directory\n", 0600)
			case "home-dangling":
				if err := os.Remove(home); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(host, "missing-home"), home); err != nil {
					t.Fatal(err)
				}
			}
			mock := func(name, body string) { put(filepath.Join(bin, name), "#!"+bash+"\n"+body+"\n", 0700) }
			mock("id", "printf '0\\n'")
			mock("readlink", `case "$*" in
/proc/self/ns/net) echo 'net:[101]';;
/proc/self/ns/mnt) echo 'mnt:[102]';;
/proc/self/ns/user) echo 'user:[103]';;
/proc/self/ns/pid) echo 'pid:[104]';;
/proc/1/ns/pid) if [[ "$MOCK_MODE" = bad-supervisor ]]; then echo 'pid:[999]'; else echo 'pid:[104]'; fi;;
/proc/1/ns/mnt) echo 'mnt:[102]';;
*) exec "$REAL_READLINK" "$@";;
esac`)
			mock("stat", `case "$2" in
%S:%b:%c)
 target="$("$REAL_READLINK" -f -- "${@: -1}")"
 key="${target#"$SAFE"}"; key="${key//\//_}"
 read -r mib inodes < "$CAPACITY_DIR/$key" || exit 13
 if [[ "$target" = "$SAFE/tmp" ]]; then
  case "$MOCK_MODE" in
   learner-mask-capacity) mib=$((mib+1));;
   learner-mask-inodes) inodes=$((inodes+1));;
   learner-mask-statfs-error) exit 14;;
   learner-mask-statfs-malformed) echo '999999999999999:1:1'; exit;;
  esac
 fi
 printf '4096:%s:%s\n' "$((mib*256))" "$inodes";;
%a:%u) path="${@: -1}"
 if [[ "$path" = "$SAFE/run" ]]; then echo 755:0
 elif [[ "$MOCK_MODE" = learner-* && ( "$path" = "$SAFE/var" || "$path" = "$SAFE/tmp" || "$path" = "$SAFE/var/lib" || "$path" = "$SAFE/var/log" || "$path" = "$SAFE/var/tmp" ) ]]; then
  mode="$("$REAL_STAT" -c %a -- "$path")"
  if [[ "$MOCK_MODE" = learner-mask-wrong-mode && "$path" = "$SAFE/tmp" && -d "$SAFE/tmp-old" ]]; then mode=700; fi
  echo "$mode:0"
 else echo 700:0; fi;;
%a:%u:%h) if [[ "${@: -1}" = "$DATA/learner-admission.json" && "$MOCK_MODE" != learner-bad-mode ]]; then echo 600:0:1; else echo 644:0:1; fi;;
%d:%i)
 path="${@: -1}"
 if [[ "$path" = /proc/1/root"$SAFE"* ]]; then
  path="${path#/proc/1/root}"
  if [[ "$MOCK_MODE" = learner-mask-supervisor && "$path" = "$SAFE/tmp" && -d "$SAFE/tmp-old" ]]; then echo 9:9; exit; fi
 fi
 if [[ "$path" = "/proc/1/root/run" ]]; then
  if [[ "$MOCK_MODE" = bad-supervisor-root || ( "$MOCK_MODE" = fresh-alias-mismatch && -d "$SAFE/run-old" ) ]]; then echo 9:9; exit; fi
  path="$SAFE/run"
 fi
 if [[ "$MOCK_MODE" = resolver-mismatch && "$path" = /proc/*/fd/* ]]; then echo 9:9; exit; fi
 exec "$REAL_STAT" -Lc '%d:%i' -- "$path";;
%u) if [[ "$MOCK_MODE" = unowned && "${@: -1}" = "$LEAF" ]]; then echo 123; else echo 0; fi;;
*) exit 1;;
esac`)
			mock("head", `if [[ "$MOCK_MODE" = runtime-read-error && "${@: -1}" = "$MOUNTINFO" ]]; then
  "$REAL_HEAD" "$@"
  exit 1
fi
exec "$REAL_HEAD" "$@"`)
			mock("findmnt", `arg="${@: -1}"
case "$3" in
PROPAGATION) if [[ "$MOCK_MODE" = learner-mask-propagation && "$arg" = "$SAFE/tmp" ]]; then echo shared; else echo private; fi;;
TARGET)
 printf '%s\n' / "$SAFE/etc" "$SAFE/run" "$SAFE/var/lib" "$SAFE/var/log"
 case "$MOCK_MODE" in mounted) printf '%s\n' "$LEAF";; nested-mount) printf '%s\n' "$LEAF/k3s";; resolver-mounted) printf '%s\n' "$SAFE/etc/resolv.conf";; resolver-submount) printf '%s\n' "$SAFE/etc/resolv.conf/foreign";; runtime-hidden|runtime-escaped-hidden|runtime-visible) printf '%s\n' "$SAFE/run/user/1000";; esac
 ;;
TARGET,FSTYPE,PROPAGATION,ID,OPTIONS)
 mid="$5"
 fs=tmpfs; prop=private; opts=rw,nosuid,nodev,noexec
 if [[ "$arg" = /proc ]]; then
  fs=proc
  if [[ "$MOCK_MODE" = bad-proc ]]; then fs=tmpfs; fi
 elif [[ "$arg" = "$SAFE/etc/resolv.conf" ]]; then
  arg="$SAFE/etc"
 elif [[ "$arg" = "$SAFE/run" && -d "$SAFE/run-old" && "$MOCK_MODE" = fresh-options ]]; then
  opts=rw
 fi
 if [[ "$MOCK_MODE" = learner-mask-missing-flag && "$arg" = "$SAFE/tmp" && -d "$SAFE/tmp-old" ]]; then opts=rw,nosuid,nodev; fi
 printf '%s %s %s %s %s\n' "$arg" "$fs" "$prop" "$mid" "$opts"
 if [[ "$MOCK_MODE" = learner-* && ( "$arg" = "$SAFE/var" || "$arg" = "$SAFE/tmp" || "$arg" = "$SAFE/var/lib" || "$arg" = "$SAFE/var/log" || "$arg" = "$SAFE/var/tmp" ) ]]; then
  r=$((mid+1)); old=$((mid+2)); hidden=$((mid+3)); absent=$((mid+5))
  {
   printf '%s %s 0:1 / / rw - tmpfs tmpfs rw\n' "$r" "$absent"
   printf '%s %s 0:2 / %s rw - tmpfs tmpfs rw\n' "$old" "$r" "$arg"
   printf '%s %s 0:3 / %s rw - tmpfs tmpfs rw\n' "$mid" "$old" "$arg"
   attach=$old
   if [[ "$MOCK_MODE" = learner-mask-visible && "$arg" = "$SAFE/tmp" ]]; then attach=$mid; fi
   printf '%s %s 0:4 / %s/old-hidden rw - tmpfs tmpfs rw\n' "$hidden" "$attach" "$arg"
  } > "$MOUNTINFO"
 fi
 if [[ "$arg" = "$SAFE/run" && "$MOCK_MODE" = ambiguous-mount ]]; then printf '%s %s %s %s %s\n' "$arg" "$fs" "$prop" "$mid" "$opts"; fi
 if [[ "$arg" = "$SAFE/run" ]]; then
  r=$((mid+1)); old=$((mid+2)); hidden=$((mid+3)); nested=$((mid+4)); absent=$((mid+5))
  {
   root_parent=$absent
   [[ "$MOCK_MODE" != runtime-self-root ]] || root_parent=$r
   printf '%s %s 0:1 / / rw - tmpfs tmpfs rw\n' "$r" "$root_parent"
   printf '%s %s 0:2 / %s rw - tmpfs tmpfs rw\n' "$old" "$r" "$SAFE/run"
   active_root=/
   [[ "$MOCK_MODE" != runtime-root-mismatch ]] || active_root=/other
   active_fs=tmpfs
   [[ "$MOCK_MODE" != runtime-type-mismatch ]] || active_fs=ext4
   if [[ "$MOCK_MODE" != runtime-missing-active ]]; then
    printf '%s %s 0:3 %s %s rw - %s tmpfs rw\n' "$mid" "$old" "$active_root" "$SAFE/run" "$active_fs"
   fi
   case "$MOCK_MODE" in
    runtime-hidden|runtime-escaped-hidden)
     leaf="$SAFE/run/user/1000"
     [[ "$MOCK_MODE" != runtime-escaped-hidden ]] || leaf="$SAFE/run/old\\040name"
     printf '%s %s 0:4 / %s rw - tmpfs tmpfs rw\n' "$hidden" "$old" "$leaf"
     printf '%s %s 0:5 / %s/nested rw - tmpfs tmpfs rw\n' "$nested" "$hidden" "$leaf";;
    runtime-visible|runtime-escaped-visible)
     leaf="$SAFE/run/user/1000"
     [[ "$MOCK_MODE" != runtime-escaped-visible ]] || leaf="$SAFE/run/visible\\040name"
     printf '%s %s 0:4 / %s rw - tmpfs tmpfs rw\n' "$hidden" "$mid" "$leaf";;
    runtime-visible-fresh|runtime-stacked-fresh)
     if [[ -d "$SAFE/run-old" ]]; then
      leaf="$SAFE/run/user"
      [[ "$MOCK_MODE" != runtime-stacked-fresh ]] || leaf="$SAFE/run"
      printf '%s %s 0:4 / %s rw - tmpfs tmpfs rw\n' "$hidden" "$mid" "$leaf"
     fi;;
    runtime-bad-escape) printf '%s %s 0:4 / %s/bad\\123path rw - tmpfs tmpfs rw\n' "$hidden" "$old" "$SAFE/run";;
    runtime-cycle)
     printf '%s %s 0:4 / %s/old rw - tmpfs tmpfs rw\n' "$hidden" "$nested" "$SAFE/run"
     printf '%s %s 0:5 / %s/old rw - tmpfs tmpfs rw\n' "$nested" "$hidden" "$SAFE/run";;
    runtime-missing-parent) printf '%s %s 0:4 / %s/old rw - tmpfs tmpfs rw\n' "$hidden" "$absent" "$SAFE/run";;
    runtime-bad-separator) printf '%s %s 0:4 / %s/old rw tmpfs tmpfs rw\n' "$hidden" "$old" "$SAFE/run";;
    runtime-inconsistent-path) printf '%s %s 0:4 / %s/elsewhere rw - tmpfs tmpfs rw\n' "$hidden" "$old" "$SAFE/etc";;
    runtime-self-cycle) printf '%s %s 0:4 / %s/old rw - tmpfs tmpfs rw\n' "$hidden" "$hidden" "$SAFE/run";;
    runtime-nsfs-root) printf '%s %s 0:4 net:[1234] %s/ns rw - nsfs nsfs rw\n' "$hidden" "$old" "$SAFE/run";;
    runtime-root-bad-escape) printf '%s %s 0:4 /bad\\123root %s/ns rw - tmpfs tmpfs rw\n' "$hidden" "$old" "$SAFE/run";;
    runtime-old-copyup)
     # Before fresh mount, RootlessKit's copied old runtime is a visible
     # descendant. After overmount it belongs to the hidden old branch.
     attach=$mid
     [[ ! -d "$SAFE/run-old" ]] || attach=$old
     printf '%s %s 0:4 / %s/.ro-synthetic rw - tmpfs tmpfs rw\n' "$hidden" "$attach" "$SAFE/run"
     printf '%s %s 0:5 / %s/.ro-synthetic/user/1000 rw - tmpfs tmpfs rw\n' "$nested" "$hidden" "$SAFE/run";;
    runtime-opaque-roots)
     printf '%s %s 0:4 /../../../../.. /sys/fs/cgroup rw - cgroup2 cgroup rw\n' "$hidden" "$r"
     printf '%s %s 0:5 /srv/gone//deleted /deleted-fixture rw - ext4 fake rw\n' "$nested" "$r";;
    runtime-ambiguous-attachment) printf '%s %s 0:4 / %s rw - tmpfs tmpfs rw\n' "$hidden" "$old" "$SAFE/run";;
    runtime-duplicate) printf '%s %s 0:4 / %s/old rw - tmpfs tmpfs rw\n' "$mid" "$old" "$SAFE/run";;
    runtime-no-final-newline) printf '%s %s 0:4 / %s/old rw - tmpfs tmpfs rw' "$hidden" "$old" "$SAFE/run";;
    runtime-overlimit) printf '%4194305s\n' '';;
   esac
  } > "$MOUNTINFO"
 fi
 ;;
TARGET,FSTYPE,PROPAGATION)
 for parent in "$SAFE/etc" "$SAFE/run" "$SAFE/var/lib" "$SAFE/var/log"; do
  if [[ "$arg" = "$parent" || "$arg" = "$parent"/* ]]; then
   if [[ "$MOCK_MODE" = bad-parent && "$parent" = "$SAFE/var/lib" ]]; then printf '%s tmpfs shared\n' "$parent"
   else printf '%s tmpfs private\n' "$parent"
    if [[ "$MOCK_MODE" = mixed-mount && "$parent" = "$SAFE/var/lib" ]]; then printf '%s ext4 private\n' "$parent"; fi
   fi
   exit
  fi
 done
 exit 1;;
*) exit 1;;
esac`)
			mock("ip", `if [[ "$*" = "-o link show" ]]; then printf '1: lo: <LOOPBACK>\n'; exit; fi
if [[ "$*" = "-4 route show default" || "$*" = "-6 route show default" ]]; then exit; fi
printf 'ip mutation\n' >> "$MUTATION"`)
			mock("mount", `set -eu
printf 'mount mutation\n' >> "$MUTATION"
if [[ "$1" = -t && "$MOCK_MODE" = learner-* ]]; then
 target="${@: -1}"
 case "$target" in
  "$SAFE/run") case "$MOCK_MEMORY" in 1024) mib=64;; 2048|16384) mib=128;; esac;;
  "$SAFE/tmp") case "$MOCK_MEMORY" in 1024) mib=64;; 2048) mib=128;; 16384) mib=256;; esac;;
  "$SAFE/var/tmp"|"$SAFE/var/lib") case "$MOCK_MEMORY" in 1024) mib=32;; 2048) mib=64;; 16384) mib=128;; esac;;
  "$SAFE/var") case "$MOCK_MEMORY" in 1024) mib=16;; 2048|16384) mib=32;; esac;;
  "$SAFE/var/log") case "$MOCK_MEMORY" in 1024) mib=16;; 2048) mib=32;; 16384) mib=64;; esac;;
  *) exit 15;;
 esac
 mode=0755; [[ "$target" != "$SAFE/tmp" && "$target" != "$SAFE/var/tmp" ]] || mode=1777
 inodes=$((mib*128))
 [[ "$4" = "rw,mode=$mode,nosuid,nodev,noexec,size=${mib}m,nr_inodes=$inodes" ]] || exit 16
 key="${target#"$SAFE"}"; key="${key//\//_}"
 printf '%s %s\n' "$mib" "$inodes" > "$CAPACITY_DIR/$key"
 if [[ "$MOCK_MODE" = learner-mask-mount-error && "$target" = "$SAFE/tmp" ]]; then exit 17; fi
fi
if [[ "$1" = -t && "${@: -1}" = "$SAFE/run" ]]; then
 if [[ "$MOCK_MODE" = reuse-runtime ]]; then exit; fi
 mv "$SAFE/run" "$SAFE/run-old"
 mkdir -m 0755 "$SAFE/run"
elif [[ "$1" = -t && "$MOCK_MODE" = learner-* ]]; then
 target="${@: -1}"
 case "$target" in "$SAFE/var"|"$SAFE/tmp"|"$SAFE/var/lib"|"$SAFE/var/log"|"$SAFE/var/tmp") ;; *) exit 1;; esac
 if [[ "$MOCK_MODE" = learner-mask-reused && "$target" = "$SAFE/tmp" ]]; then exit; fi
 if [[ "$target" = "$SAFE/var" || "$target" = "$SAFE/tmp" ]]; then mv "$target" "$target-old"
 else mv "$target" "$SAFE/${target##*/}-fixture-old"; fi
 mode=0755; [[ "$target" != "$SAFE/tmp" && "$target" != "$SAFE/var/tmp" ]] || mode=1777
 mkdir -m "$mode" "$target"
fi`)
			// The stand-in confirms the child server inherits no host home/cache
			// lookup, and that the host fallback is absent at its normal path.
			mock("k3s", `set -eu
if [[ "$MOCK_MODE" = learner-policy* ]]; then [[ " $* " = *" --kube-apiserver-arg=admission-control-config-file=$DATA/learner-admission.json "* ]]
[[ ! -e "$SAFE/tmp/sentinel" && -f "$SAFE/tmp-old/sentinel" && ! -e "$SAFE/var/sentinel" && -f "$SAFE/var-old/sentinel" && -f "$SAFE/var-old/tmp/sentinel" ]]
[[ "$(readlink -f "$SAFE/var/run")" = "$SAFE/run" && "$TMPDIR" = "$SAFE/tmp" && "$TMP" = "$SAFE/tmp" && "$TEMP" = "$SAFE/tmp" ]]
else [[ " $* " != *"admission-control-config-file="* ]]; fi
[[ " $* " = *" --disable-network-policy "* && " $* " = *" --kube-apiserver-arg=runtime-config=networking.k8s.io/v1/networkpolicies=false "* ]]
[[ " $* " = *" --kubelet-arg=cgroups-per-qos=true "* && " $* " = *" --kubelet-arg=pod-max-pids=128 "* && " $* " = *" --kubelet-arg=max-pods=10 "* ]]
[[ ! -L "$LEAF" && -d "$LEAF" && ! -e "$LEAF/k3s" ]]
[[ "$HOME" = "$SAFE/run/nixnetes-home" && -d "$HOME" && ! -L "$HOME" ]]
[[ "$XDG_CONFIG_HOME" = "$HOME/config" && "$XDG_CACHE_HOME" = "$HOME/cache" && "$XDG_STATE_HOME" = "$HOME/state" && "$XDG_DATA_HOME" = "$HOME/data" ]]
[[ "$XDG_CONFIG_DIRS" = "$HOME/config" && "$XDG_DATA_DIRS" = "$HOME/data" && ! -v XDG_RUNTIME_DIR ]]
[[ ! -e "$SAFE/run/host-socket-sentinel" && -e "$SAFE/run-old/host-socket-sentinel" ]]
[[ -d "$SAFE/run/nscd" && "$GODEBUG" = netdns=go ]]
[[ ! -v LISTEN_FDS && ! -v NOTIFY_SOCKET && ! -v SSH_AUTH_SOCK ]]
[[ "$*" = *"--resolv-conf $SAFE/etc/resolv.conf"* ]]
[[ ! -L "$SAFE/etc/resolv.conf" && "$(cat "$SAFE/etc/resolv.conf")" = $'nameserver 192.0.2.1\noptions timeout:1 attempts:1' ]]
mkdir -p "$HOME/.kube"
ln -s "$DATA/kubeconfig" "$HOME/.kube/config"
printf 'server invoked\n' > "$EXECUTED"`)
			// Rewrite only kernel/host path literals, preserving production
			// guards and ordering. All writes are confined to the fixture.
			script := string(source)
			script = strings.NewReplacer(
				"/proc/1/root/run", "/proc/1/root/run",
				"/var/run", safe+"/var/run", "/var/lib", safe+"/var/lib", "/var/log", safe+"/var/log", "/var/tmp", safe+"/var/tmp", "/var", safe+"/var", "/tmp", safe+"/tmp",
				"/etc", safe+"/etc", "/run", safe+"/run", "/dev/kmsg", safe+"/dev/kmsg",
				"/proc/sys/net/ipv4/ip_forward", safe+"/proc/sys/net/ipv4/ip_forward",
				"/proc/self/mountinfo", filepath.Join(root, "mountinfo"),
			).Replace(script)
			testScript := filepath.Join(root, "inner.sh")
			put(testScript, script, 0700)
			args := []string{testScript, data, "nn-0123456789ab", "net:[1]", "mnt:[2]", "user:[3]", "pid:[4]", "2048", "128", "10"}
			memory := "2048"
			switch mode {
			case "learner-policy-low":
				memory = "1024"
			case "learner-policy-high":
				memory = "16384"
			case "learner-invalid-memory":
				memory = "99999"
			}
			if strings.HasPrefix(mode, "learner-") {
				args = append(args, "learner", memory)
			}
			capacityDir := filepath.Join(root, "capacities")
			if err := os.Mkdir(capacityDir, 0700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(bash, args...)
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "REAL_READLINK="+readlink, "REAL_STAT="+realStat, "REAL_HEAD="+realHead, "MOCK_MODE="+mode, "MOCK_MEMORY="+memory, "CAPACITY_DIR="+capacityDir, "LEAF="+leaf, "SAFE="+safe, "DATA="+data, "MUTATION="+mutation, "MOUNTINFO="+filepath.Join(root, "mountinfo"), "EXECUTED="+executed, "NIXNETES_K3S="+filepath.Join(bin, "k3s"), "HOME="+foreignHome, "XDG_RUNTIME_DIR="+foreignHome, "XDG_CONFIG_HOME="+foreignHome, "XDG_CACHE_HOME="+foreignHome, "XDG_STATE_HOME="+foreignHome, "XDG_DATA_HOME="+foreignHome, "XDG_CONFIG_DIRS="+foreignHome, "XDG_DATA_DIRS="+foreignHome, "LISTEN_FDS=2", "NOTIFY_SOCKET="+foreignHome, "SSH_AUTH_SOCK="+foreignHome)
			out, err := cmd.CombinedOutput()
			success := mode == "symlink" || mode == "dangling" || mode == "absent" || mode == "empty" || mode == "home-dangling" || mode == "resolver-absolute" || mode == "resolver-relative-run" || mode == "resolver-dangling" || mode == "resolver-absent" || mode == "runtime-hidden" || mode == "runtime-escaped-hidden" || mode == "runtime-self-root" || mode == "runtime-nsfs-root" || mode == "runtime-old-copyup" || mode == "runtime-opaque-roots" || mode == "home-nonempty" || strings.HasPrefix(mode, "learner-policy")
			if success {
				if err != nil {
					t.Fatalf("private replacement failed: %v %s", err, out)
				}
				if _, err := os.Stat(executed); err != nil {
					t.Fatal(err)
				}
				if mode == "home-nonempty" {
					if got, err := os.ReadFile(filepath.Join(safe, "run-old/nixnetes-home/sentinel")); err != nil || string(got) != "foreign home directory\n" {
						t.Fatalf("masked old runtime home modified: %q %v", got, err)
					}
				}
				if got, err := os.ReadFile(copyUpResolver); err != nil || string(got) != "old resolver\n" {
					t.Fatalf("original resolver changed: %q %v", got, err)
				}
				if target, err := os.Readlink(filepath.Join(home, ".kube/config")); err != nil || target != filepath.Join(data, "kubeconfig") {
					t.Fatalf("compatibility symlink not private: %q %v", target, err)
				}
			} else {
				if err == nil || !strings.Contains(string(out), "nixnetes inner:") {
					t.Fatalf("unexpected guard result: %v %s", err, out)
				}
				diagnostics := map[string]string{"learner-mask-capacity": "capacity or inode limit mismatch", "learner-mask-inodes": "capacity or inode limit mismatch", "learner-mask-statfs-error": "capacity unreadable", "learner-mask-statfs-malformed": "capacity invalid", "learner-mask-mount-error": "private mount refused", "learner-invalid-memory": "memory budget outside allowed bounds"}
				if want := diagnostics[mode]; want != "" && !strings.Contains(string(out), want) {
					t.Fatalf("incorrect capacity failure diagnostic: %s", out)
				}
				postMask := mode == "learner-mask-capacity" || mode == "learner-mask-inodes" || mode == "learner-mask-statfs-error" || mode == "learner-mask-statfs-malformed" || mode == "learner-mask-mount-error" || mode == "learner-mask-reused" || mode == "learner-mask-visible" || mode == "learner-mask-wrong-mode" || mode == "learner-mask-missing-flag" || mode == "learner-mask-supervisor"
				postMutation := postMask || mode == "reuse-runtime" || mode == "fresh-alias-mismatch" || mode == "fresh-options" || mode == "resolver-mismatch" || strings.HasPrefix(mode, "runtime-")
				paths := []string{executed}
				if !postMutation {
					paths = append(paths, mutation)
				}
				for _, f := range paths {
					if _, err := os.Lstat(f); !os.IsNotExist(err) {
						t.Fatalf("mutation before rejection: %s %v", f, err)
					}
				}
				if got, err := os.ReadFile(filepath.Join(safe, "proc/sys/net/ipv4/ip_forward")); !postMutation && (err != nil || string(got) != "0\n") {
					t.Fatalf("sysctl fixture changed: %q %v", got, err)
				}
				if mode == "resolver-real-file" {
					if got, err := os.ReadFile(resolver); err != nil || string(got) != "untrusted real resolver\n" {
						t.Fatalf("unexpected resolver modified: %q %v", got, err)
					}
				}
				if mode == "resolver-directory" {
					if got, err := os.Stat(resolver); err != nil || !got.IsDir() {
						t.Fatalf("unexpected resolver directory modified: %v", err)
					}
				}
				if mode == "file" {
					if got, err := os.ReadFile(leaf); err != nil || string(got) != "foreign file\n" {
						t.Fatalf("unexpected file changed: %q %v", got, err)
					}
				}
				if postMask {
					got, readErr := os.ReadFile(mutation)
					if readErr != nil || strings.Contains(string(got), "ip mutation") {
						t.Fatalf("learner mask guard reached network mutation: %q %v", got, readErr)
					}
				}
				if strings.HasPrefix(mode, "runtime-") {
					got, readErr := os.ReadFile(mutation)
					if readErr != nil || string(got) != "mount mutation\n" {
						t.Fatalf("runtime mount guard failed after unrelated mutation: %q %v", got, readErr)
					}
					if got, err := os.ReadFile(filepath.Join(safe, "proc/sys/net/ipv4/ip_forward")); err != nil || string(got) != "0\n" {
						t.Fatalf("runtime guard failed after sysctl mutation: %q %v", got, err)
					}
				}
				if mode == "nonempty" {
					if got, err := os.ReadFile(filepath.Join(leaf, "sentinel")); err != nil || string(got) != "foreign directory\n" {
						t.Fatalf("unexpected directory changed: %q %v", got, err)
					}
				}
			}
			for filename, expected := range map[string]string{asset: "host asset must remain untouched\n", filepath.Join(foreignHome, "sentinel"): "host home must remain untouched\n"} {
				got, err := os.ReadFile(filename)
				if err != nil || !bytes.Equal(got, []byte(expected)) {
					t.Fatalf("outside sentinel changed: %s %q %v", filename, got, err)
				}
			}
			oldRun := filepath.Join(safe, "run-old")
			if _, err := os.Stat(oldRun); os.IsNotExist(err) {
				oldRun = filepath.Join(safe, "run")
			}
			if got, err := os.ReadFile(copyUpResolver); err != nil || string(got) != "old resolver\n" {
				t.Fatalf("copy-up resolver target changed: %q %v", got, err)
			}
			if got, err := os.ReadFile(filepath.Join(oldRun, "foreign-resolver")); err != nil || string(got) != "old runtime resolver\n" {
				t.Fatalf("runtime resolver target changed: %q %v", got, err)
			}
			if got, err := os.ReadFile(filepath.Join(oldRun, "host-socket-sentinel")); err != nil || string(got) != "must remain hidden\n" {
				t.Fatalf("original runtime sentinel changed: %q %v", got, err)
			}
			if _, err := os.Lstat(filepath.Join(foreignHome, ".kube")); !os.IsNotExist(err) {
				t.Fatalf("outside home mutated: %v", err)
			}
		})
	}
}

// The outer wrapper must not ask RootlessKit to forward unrelated service
// activation descriptors or inherited pathname-socket selectors.
func TestOuterSanitizesActivationAndSocketSelectors(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash unavailable")
	}
	realReadlink, err := exec.LookPath("readlink")
	if err != nil {
		t.Skip("readlink unavailable")
	}
	root := t.TempDir()
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	data, bin := filepath.Join(root, "data"), filepath.Join(root, "bin")
	rkstate := filepath.Join(data, "rk-synthetic")
	for _, d := range []string{rkstate, bin} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	mock := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!"+bash+"\n"+body+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	mock("id", "echo 1000")
	mock("readlink", `case "$*" in
/proc/self/ns/net) echo 'net:[1]';;
/proc/self/ns/mnt) echo 'mnt:[2]';;
/proc/self/ns/user) echo 'user:[3]';;
/proc/self/ns/pid) echo 'pid:[4]';;
*) exec "$REAL_READLINK" "$@";;
esac`)
	mock("rk", `set -eu
for key in LISTEN_FDS LISTEN_PID LISTEN_FDNAMES NOTIFY_SOCKET WATCHDOG_PID WATCHDOG_USEC SSH_AUTH_SOCK GPG_AGENT_INFO DBUS_SESSION_BUS_ADDRESS DBUS_SYSTEM_BUS_ADDRESS KUBECONFIG HTTP_PROXY; do
 [[ ! -v "$key" ]] || exit 91
done
[[ "$*" = *"--net=none"* && "$*" = *"--state-dir=$RKSTATE"* ]] || exit 92
printf 'mock wrapper passed\n'`)
	// Preserve the IPC sanitation fixture and satisfy the newly reviewed
	// PID gate using synthetic kernel control files, never the host cgroup.
	source, err := os.ReadFile("../../scripts/outer-launch.sh")
	if err != nil {
		t.Fatal(err)
	}
	cgroup := "/user.slice/test/nixnetes-fixture-server.service"
	cgRoot := filepath.Join(root, "cg")
	cgDir := filepath.Join(cgRoot, cgroup)
	if err := os.MkdirAll(cgDir, 0700); err != nil {
		t.Fatal(err)
	}
	proc := filepath.Join(root, "self-cgroup")
	for file, body := range map[string]string{proc: "0::" + cgroup + "\n", filepath.Join(cgDir, "pids.max"): "2048\n", filepath.Join(cgDir, "cgroup.controllers"): "cpu memory pids cpuset\n"} {
		if err := os.WriteFile(file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	script := filepath.Join(root, "outer.sh")
	body := strings.ReplaceAll(string(source), "/proc/self/cgroup", proc)
	body = strings.ReplaceAll(body, "/sys/fs/cgroup", cgRoot)
	if err := os.WriteFile(script, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, script, data, "16443", "18080", "nn-0123456789ab", rkstate, "2048", "128", "10")
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "REAL_READLINK="+realReadlink,
		"NIXNETES_ROOTLESSKIT="+filepath.Join(bin, "rk"), "NIXNETES_INNER=/synthetic-inner", "RKSTATE="+rkstate,
		"LISTEN_FDS=2", "LISTEN_PID=123", "LISTEN_FDNAMES=synthetic", "NOTIFY_SOCKET=/unused",
		"WATCHDOG_PID=123", "WATCHDOG_USEC=1", "SSH_AUTH_SOCK=/unused", "GPG_AGENT_INFO=/unused",
		"DBUS_SESSION_BUS_ADDRESS=unused", "DBUS_SYSTEM_BUS_ADDRESS=unused", "KUBECONFIG=unused", "HTTP_PROXY=unused")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "mock wrapper passed") {
		t.Fatalf("outer guard: %v %s", err, out)
	}
}
