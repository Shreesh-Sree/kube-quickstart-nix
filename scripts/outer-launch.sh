# Sourced into a Nix-pinned shell executable; invoked only by owned user unit.
set -euo pipefail
fail(){ printf 'nixnetes outer: %s\n' "$*" >&2; exit 1; }
[[ "$#" -eq 8 || ( "$#" -eq 10 && "${9}" = learner ) || ( "$#" -eq 12 && "${9}" = persistent ) ]] || fail 'invalid launcher arguments'
mode_args=()
if [[ "$#" -eq 10 ]]; then
  [[ "${10}" =~ ^[1-9][0-9]{3,4}$ ]] || fail 'invalid learner memory budget'
  (( ${10} >= 1024 && ${10} <= 16384 )) || fail 'learner memory budget outside allowed bounds'
  mode_args=(learner "${10}")
fi
if [[ "$#" -eq 12 ]]; then
  [[ "${10}" =~ ^[0-9]+$ && "${11}" =~ ^[1-9][0-9]*$ && "${12}" =~ ^[0-9a-f]{64}$ ]] || fail 'invalid persistent volume identity'
  mode_args=(persistent "${10}" "${11}" "${12}")
fi
data=$1; api=$2; demo=$3; node=$4; rkstate=$5; tasks=$6; podpids=$7; maxpods=$8
[[ "$data" = /* && "$(readlink -f -- "$data")" = "$data" && -d "$data" && ! -L "$data" ]] || fail 'noncanonical managed data'
[[ "$data" != /run && "$data" != /run/* ]] || fail 'managed data must be outside the isolated runtime mount'
if [[ "$#" -eq 12 ]]; then
  case "$data" in /etc|/etc/*|/var/lib|/var/lib/*|/var/log|/var/log/*|/tmp|/tmp/*|/var/tmp|/var/tmp/*|/dev/shm|/dev/shm/*) fail 'managed data must be outside private or temporary mount paths';; esac
fi
if [[ "$#" -eq 10 ]]; then
  case "$data" in /tmp|/tmp/*|/var|/var/*) fail 'managed data must be outside learner private tmp/var mounts';; esac
fi
[[ "$rkstate" = "$data"/rk-* && "$(readlink -f -- "$rkstate")" = "$rkstate" && -d "$rkstate" && ! -L "$rkstate" ]] || fail 'invalid private RootlessKit state'
uid="$(id -u)" || fail 'unable to identify host user'
[[ "$uid" =~ ^[0-9]+$ && "$uid" != 0 ]] || fail 'outer launcher refuses host root'
[[ "$api" =~ ^[0-9]+$ && "$demo" =~ ^[0-9]+$ && "$node" =~ ^nn-[0-9a-f]{12}$ ]] || fail 'invalid profile arguments'
(( api >= 1024 && api <= 65535 && demo >= 1024 && demo <= 65535 && api != demo )) || fail 'invalid ports'
[[ "$tasks" =~ ^[1-9][0-9]{0,3}$ && "$podpids" =~ ^[1-9][0-9]{0,2}$ && "$maxpods" =~ ^[1-9][0-9]?$ ]] || fail 'invalid finite PID budget'
(( tasks >= 1024 && tasks <= 8192 && podpids >= 64 && podpids <= 512 && maxpods >= 4 && maxpods <= 30 && podpids*maxpods+768 <= tasks )) || fail 'PID budget outside allowed bounds'
# Check the unit cap before creating the inner namespace or running K3s.
# The host CLI verifies the same exact recorded owned cgroup after launch.
IFS=: read -r hierarchy controllers cg < /proc/self/cgroup
[[ "$hierarchy" = 0 && -z "$controllers" && "$cg" = /user.slice/*/nixnetes-*-server.service ]] || fail 'unexpected service cgroup'
[[ "$(cat -- "/sys/fs/cgroup$cg/pids.max")" = "$tasks" ]] || fail 'finite service PID limit not enforced'
if [[ "$#" -eq 10 ]]; then
  # Use the finite, exact owned service memory cap rather than host RAM.
  [[ "$(cat -- "/sys/fs/cgroup$cg/memory.max")" = "$(( ${10} * 1048576 ))" ]] || fail 'finite learner service memory limit not enforced'
fi
actual_controllers="$(cat -- "/sys/fs/cgroup$cg/cgroup.controllers")" || fail 'service controllers unreadable'
for controller in cpu memory pids cpuset; do
  [[ " $actual_controllers " = *" $controller "* ]] || fail "missing service controller: $controller"
done
hostnet="$(readlink /proc/self/ns/net)"
hostmnt="$(readlink /proc/self/ns/mnt)"
hostuser="$(readlink /proc/self/ns/user)"
hostpid="$(readlink /proc/self/ns/pid)"
[[ "$hostnet" =~ ^net:\[[0-9]+\]$ && "$hostmnt" =~ ^mnt:\[[0-9]+\]$ && "$hostuser" =~ ^user:\[[0-9]+\]$ && "$hostpid" =~ ^pid:\[[0-9]+\]$ ]] || fail 'unable to identify parent namespaces'
# Do not inherit unrelated cluster credentials/config or proxy variables
# from the user's systemd manager. Nix's noninteractive Bash may omit
# compgen; shell prefix expansion works without that optional builtin.
for var in "${!K3S_@}" "${!CONTAINERD_@}" "${!ROOTLESSKIT_@}" "${!_ROOTLESSKIT_@}" \
  KUBECONFIG LISTEN_FDS LISTEN_PID LISTEN_FDNAMES NOTIFY_SOCKET WATCHDOG_PID WATCHDOG_USEC \
  SSH_AUTH_SOCK GPG_AGENT_INFO DBUS_SESSION_BUS_ADDRESS DBUS_SYSTEM_BUS_ADDRESS \
  HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy; do
  unset -v -- "$var" || fail 'cannot clear inherited cluster or proxy variable'
done
# Verify the actual exported environment without printing its values.
# Shell prefix expansion cannot see non-identifier names that Bash may
# pass through unchanged. Refuse them (and any enumeration failure); never
# let an incomplete scrub fall through into RootlessKit.
if ! command env -0 | while IFS= read -r -d '' entry; do
  case "${entry%%=*}" in
    K3S_*|CONTAINERD_*|ROOTLESSKIT_*|_ROOTLESSKIT_*|KUBECONFIG|LISTEN_FDS|LISTEN_PID|LISTEN_FDNAMES|NOTIFY_SOCKET|WATCHDOG_PID|WATCHDOG_USEC|SSH_AUTH_SOCK|GPG_AGENT_INFO|DBUS_SESSION_BUS_ADDRESS|DBUS_SYSTEM_BUS_ADDRESS|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY|http_proxy|https_proxy|all_proxy|no_proxy) exit 1;;
  esac
done; then
  fail 'inherited cluster or proxy environment not cleared'
fi
# RootlessKit owns networking only inside its user/service namespaces. No
# external veth/TAP or SLiRP route; builtin localhost port mappings.
exec "$NIXNETES_ROOTLESSKIT" --state-dir="$rkstate" --net=none --port-driver=builtin \
  --subid-source=static --propagation=rprivate \
  -p "127.0.0.1:$api:6443/tcp" -p "127.0.0.1:$demo:30080/tcp" \
  --copy-up=/etc --copy-up=/run --copy-up=/var/lib --copy-up=/var/log \
  --pidns --cgroupns --utsns --ipcns --evacuate-cgroup2=evac \
  -- "$NIXNETES_INNER" "$data" "$node" "$hostnet" "$hostmnt" "$hostuser" "$hostpid" "$tasks" "$podpids" "$maxpods" "${mode_args[@]}"
