# Runs as namespace root only after independently establishing isolation.
set -euo pipefail
fail(){ printf 'nixnetes inner: %s\n' "$*" >&2; exit 1; }
[[ "$#" -eq 9 || ( "$#" -eq 11 && "${10}" = learner ) || ( "$#" -eq 13 && "${10}" = persistent ) ]] || fail 'invalid inner arguments'
learner_args=()
learner_layout=false
[[ "$#" -ne 11 ]] || learner_layout=true
if "$learner_layout"; then
  [[ "${11}" =~ ^[1-9][0-9]{3,4}$ ]] || fail 'invalid learner memory budget'
  (( ${11} >= 1024 && ${11} <= 16384 )) || fail 'learner memory budget outside allowed bounds'
  learner_memory_mib=${11}
fi
persistent_layout=false
[[ "$#" -ne 13 ]] || persistent_layout=true
data=$1; node=$2; hostnet=$3; hostmnt=$4; hostuser=$5; hostpid=$6; tasks=$7; podpids=$8; maxpods=$9
[[ "$data" = /* && "$(readlink -f -- "$data")" = "$data" && -d "$data" && ! -L "$data" ]] || fail 'noncanonical managed data'
[[ "$data" != /run && "$data" != /run/* ]] || fail 'managed data must be outside the isolated runtime mount'
if "$persistent_layout"; then
  [[ "${11}" =~ ^[0-9]+$ && "${12}" =~ ^[1-9][0-9]*$ && "${13}" =~ ^[0-9a-f]{64}$ ]] || fail 'invalid persistent volume identity'
  case "$data" in /etc|/etc/*|/var/lib|/var/lib/*|/var/log|/var/log/*|/tmp|/tmp/*|/var/tmp|/var/tmp/*|/dev/shm|/dev/shm/*) fail 'managed data must be outside private or temporary mount paths';; esac
fi
if "$learner_layout"; then
  case "$data" in /tmp|/tmp/*|/var|/var/*) fail 'managed data must be outside learner private tmp/var mounts';; esac
fi
[[ "$(stat -c '%a:%u' -- "$data")" = 700:0 ]] || fail 'managed data must be namespace-root-owned mode 0700'
[[ "$node" =~ ^nn-[0-9a-f]{12}$ ]] || fail 'invalid node name'
[[ "$hostnet" =~ ^net:\[[0-9]+\]$ && "$hostmnt" =~ ^mnt:\[[0-9]+\]$ && "$hostuser" =~ ^user:\[[0-9]+\]$ && "$hostpid" =~ ^pid:\[[0-9]+\]$ ]] || fail 'invalid parent identifiers'
[[ "$tasks" =~ ^[1-9][0-9]{0,3}$ && "$podpids" =~ ^[1-9][0-9]{0,2}$ && "$maxpods" =~ ^[1-9][0-9]?$ ]] || fail 'invalid finite PID budget'
(( tasks >= 1024 && tasks <= 8192 && podpids >= 64 && podpids <= 512 && maxpods >= 4 && maxpods <= 30 && podpids*maxpods+768 <= tasks )) || fail 'PID budget outside allowed bounds'
uid="$(id -u)" || fail 'unable to identify child user'
[[ "$uid" = 0 ]] || fail 'not namespace root'
childnet="$(readlink /proc/self/ns/net)" || fail 'net namespace unreadable'
childmnt="$(readlink /proc/self/ns/mnt)" || fail 'mount namespace unreadable'
childuser="$(readlink /proc/self/ns/user)" || fail 'user namespace unreadable'
childpid="$(readlink /proc/self/ns/pid)" || fail 'PID namespace unreadable'
[[ "$childnet" =~ ^net:\[[0-9]+\]$ && "$childmnt" =~ ^mnt:\[[0-9]+\]$ && "$childuser" =~ ^user:\[[0-9]+\]$ && "$childpid" =~ ^pid:\[[0-9]+\]$ ]] || fail 'invalid child namespace identifiers'
[[ "$childnet" != "$hostnet" && "$childmnt" != "$hostmnt" && "$childuser" != "$hostuser" && "$childpid" != "$hostpid" ]] || fail 'namespace separation absent'
[[ "$(findmnt -n -o PROPAGATION --target /)" = private ]] || fail 'mount propagation not private'
# These checks must not follow a copy-up entry into the host. RootlessKit
# may leave leaf symlinks pointing back to the original filesystem.
private_tmpfs(){
  local expected="$1" path="$2" mounts line target fstype propagation extra
  mounts="$(findmnt -rn -o TARGET,FSTYPE,PROPAGATION --target "$path")" || fail "copy-up verification failed for $path"
  [[ -n "$mounts" ]] || fail "copy-up target $path absent"
  # RootlessKit can stack multiple valid private tmpfs mounts at /run. Reject
  # any mismatched record; never select one record and ignore another.
  while IFS= read -r line; do
    read -r target fstype propagation extra <<< "$line"
    [[ "$target" = "$expected" && "$fstype" = tmpfs && "$propagation" = private && -z "$extra" ]] || fail "copy-up target $path not on expected private tmpfs $expected"
  done <<< "$mounts"
}
private_parent(){
  local parent="$1"
  [[ -d "$parent" && ! -L "$parent" && "$(readlink -f -- "$parent")" = "$parent" ]] || fail "noncanonical private copy-up $parent"
  private_tmpfs "$parent" "$parent"
}
for d in /etc /run /var/lib /var/log; do private_parent "$d"; done
# Resolve the active mount via the kernel mount ID on an opened file/directory,
# not the first matching textual row in a stacked mount table.
active_mount(){
  local path="$1" target="$2" fs="$3" fd key value rest mid="" row mt typ prop id options extra
  exec {fd}< "$path" || fail "cannot open mount probe $target"
  while read -r key value rest; do
    if [[ "$key" = mnt_id: ]]; then
      [[ -z "$mid" && "$value" =~ ^[0-9]+$ && -z "$rest" ]] || fail "ambiguous mount ID for $target"
      mid="$value"
    fi
  done < "/proc/self/fdinfo/$fd"
  [[ -n "$mid" ]] || fail "missing mount ID for $target"
  row="$(findmnt -rn -o TARGET,FSTYPE,PROPAGATION,ID,OPTIONS --id "$mid" --target "$path")" || fail "active mount unavailable for $target"
  [[ -n "$row" && "$row" != *$'\n'* ]] || fail "ambiguous active mount for $target"
  read -r mt typ prop id options extra <<< "$row"
  [[ "$mt" = "$target" && "$prop" = private && "$id" = "$mid" && -n "$options" && -z "$extra" ]] || fail "unexpected active mount for $target"
  [[ -z "$fs" || "$typ" = "$fs" ]] || fail "unexpected filesystem for $target"
  if [[ "$fs" = tmpfs && "${4:-}" = fresh ]]; then
    if "$learner_layout"; then
      [[ ",$options," = *",rw,"* && ",$options," != *",ro,"* ]] || fail "new learner mount not writable"
    fi
    for opt in nosuid nodev noexec; do
      [[ ",$options," = *",$opt,"* ]] || fail "new private mount missing $opt"
    done
    if "$learner_layout"; then
      # statfs on the same open mount descriptor, not a second path lookup.
      # Restrict number lengths before arithmetic; sizes are MiB aligned.
      local capacity block_size block_count inode_count
      capacity="$(stat -fLc '%S:%b:%c' -- "/proc/self/fd/$fd")" || fail "learner tmpfs capacity unreadable $target"
      [[ "$capacity" =~ ^([1-9][0-9]{0,5}):([1-9][0-9]{0,7}):([1-9][0-9]{0,6})$ ]] || fail "learner tmpfs capacity invalid $target"
      block_size=${BASH_REMATCH[1]}; block_count=${BASH_REMATCH[2]}; inode_count=${BASH_REMATCH[3]}
      (( block_size * block_count == $5 * 1048576 && inode_count == $6 )) || fail "learner tmpfs capacity or inode limit mismatch $target"
    fi
  fi
  exec {fd}<&-
  active_mount_id="$mid"
}
# mountinfo includes mounts hidden by later overmounts. Resolve visibility
# using IDs, not textual path prefixes. Never unmount a hidden branch.
valid_mountinfo_token(){
  local value="$1" rest
  [[ -n "$value" && ! "$value" =~ [[:cntrl:][:space:]] ]] || return 1
  # Kernel mountinfo escapes these four characters, none a slash or dot.
  rest="${value//\\040/}"
  rest="${rest//\\011/}"
  rest="${rest//\\012/}"
  rest="${rest//\\134/}"
  [[ "$rest" != *\\* ]]
}
valid_mountinfo_path(){
  local path="$1"
  [[ "$path" = /* && "$path" != *//* && "$path" != */./* && "$path" != */../* && "$path" != */. && "$path" != */.. ]] || return 1
  [[ "$path" = / || "$path" != */ ]] || return 1
  valid_mountinfo_token "$path"
}
runtime_no_child_mounts(){
  local runtime="$1" active="$2" table="$3" line id parent point root attachment sep i cur steps external_roots=0
  local -a fields
  local -A parents=() points=() roots=() types=() attachments=()
  # Read a complete bounded snapshot before parsing. The trusted proc
  # source escapes line breaks in paths and never emits NUL bytes. One
  # extra byte detects truncation; a sentinel retains the final newline
  # through command substitution. A read failure must not yield a partial
  # mount graph that happens to look structurally complete.
  local LC_ALL=C table_text max_bytes=4194304
  table_text="$(head -c "$((max_bytes+1))" -- "$table" && printf x)" || fail 'unable to read runtime mountinfo'
  [[ "$table_text" = *x ]] || fail 'incomplete runtime mountinfo capture'
  table_text="${table_text%x}"
  (( ${#table_text} <= max_bytes )) || fail 'runtime mountinfo exceeds size limit'
  [[ "$table_text" = *$'\n' ]] || fail 'incomplete runtime mountinfo row'
  while IFS= read -r line; do
    read -r -a fields <<< "$line"
    (( ${#fields[@]} >= 10 )) || fail 'malformed runtime mountinfo row'
    id=${fields[0]}; parent=${fields[1]}; root=${fields[3]}; point=${fields[4]}
    [[ "$id" =~ ^[1-9][0-9]*$ && "$parent" =~ ^[1-9][0-9]*$ && ! -v "parents[$id]" && "${fields[2]}" =~ ^[0-9]+:[0-9]+$ ]] || fail 'invalid runtime mountinfo identity'
    valid_mountinfo_path "$point" || fail 'invalid runtime mountinfo target'
    sep=-1
    for ((i=6;i<${#fields[@]};i++)); do
      if [[ "${fields[i]}" = - ]]; then sep=$i; break; fi
    done
    (( sep >= 6 && ${#fields[@]} == sep+4 )) || fail 'malformed runtime mountinfo separator'
    # Unlike the mountpoint, the filesystem root is an opaque kernel
    # field (e.g. a cgroup-relative /../.., a detached //deleted root, or
    # an nsfs descriptor). It does not determine namespace path ancestry.
    # Only the selected active runtime mount must have filesystem root /.
    valid_mountinfo_token "$root" || fail 'invalid runtime mountinfo root'
    attachment="$parent:$point"
    [[ -z "${attachments[$attachment]+x}" ]] || fail 'ambiguous runtime mountinfo attachment'
    attachments[$attachment]=1
    parents[$id]=$parent; points[$id]=$point; roots[$id]=$root; types[$id]=${fields[sep+1]}
  done <<< "${table_text%$'\n'}" || fail 'unable to parse runtime mountinfo'
  [[ "$active" =~ ^[1-9][0-9]*$ && -v "parents[$active]" ]] || fail 'active runtime mount missing from mountinfo'
  [[ "${points[$active]}" = "$runtime" && "${roots[$active]}" = / && "${types[$active]}" = tmpfs ]] || fail 'active runtime mountinfo root/target/filesystem mismatch'
  for id in "${!parents[@]}"; do
    parent=${parents[$id]}
    if [[ "$id" = "$parent" || ! -v "parents[$parent]" ]]; then
      [[ "${points[$id]}" = / ]] || fail 'missing runtime mountinfo parent'
      ((external_roots+=1))
    else
      point=${points[$parent]}
      [[ "$point" = / || "${points[$id]}" = "$point" || "${points[$id]}" = "$point/"* ]] || fail 'inconsistent runtime mountinfo path ancestry'
    fi
  done
  (( external_roots == 1 )) || fail 'ambiguous runtime mountinfo root'
  for id in "${!parents[@]}"; do
    cur=$id; steps=0
    while [[ -v "parents[$cur]" ]]; do
      ((steps+=1))
      (( steps <= ${#parents[@]} )) || fail 'cyclic runtime mountinfo graph'
      if [[ "$cur" = "$active" && "$id" != "$active" ]]; then
        fail 'unexpected mount on active runtime subtree'
      fi
      parent=${parents[$cur]}
      [[ "$parent" != "$cur" ]] || break
      cur=$parent
    done
  done
}
# The supervisor must see the same runtime mount; a mount-only nested
# namespace would leave its older /proc/1/root/run reachable.
runtime_aliases(){
  local inode="$1"
  [[ "$(readlink -f -- /var/run)" = /run ]] || fail 'unsupported /var/run alias'
  [[ "$(stat -Lc '%d:%i' -- /var/run)" = "$inode" && "$(stat -Lc '%d:%i' -- /proc/1/root/run)" = "$inode" ]] || fail 'runtime alias identity mismatch'
}
# RootlessKit --net=none preserves copied /etc symlinks (there is no
# generated resolver bind in that path). Inspect only the leaf and its
# enclosing private tmpfs; never dereference a copied/dangling resolver.
resolver_preflight(){
  local mounts target
  private_parent /etc
  active_mount /etc /etc tmpfs
  mounts="$(findmnt -rn -o TARGET)" || fail 'unable to inspect resolver mount entries'
  [[ -n "$mounts" ]] || fail 'empty mount table for resolver'
  while IFS= read -r target; do
    case "$target" in /etc/resolv.conf|/etc/resolv.conf/*) fail 'unexpected mounted resolver entry';; esac
  done <<< "$mounts"
  [[ -L /etc/resolv.conf || ! -e /etc/resolv.conf ]] || fail 'unexpected non-symlink resolver entry'
}
install_offline_resolver(){
  local resolver=/etc/resolv.conf fd inode descriptor_inode
  resolver_preflight
  if [[ -L "$resolver" ]]; then rm -- "$resolver"; fi
  [[ ! -e "$resolver" && ! -L "$resolver" ]] || fail 'resolver replacement entry not absent'
  # Noclobber, never modify an old backing file. The enclosing /etc is
  # verified private and only trusted namespace processes exist here.
  ( set -C; printf 'nameserver 192.0.2.1\noptions timeout:1 attempts:1\n' > "$resolver" ) || fail 'cannot create private resolver'
  [[ -f "$resolver" && ! -L "$resolver" && "$(stat -c '%a:%u:%h' -- "$resolver")" = 644:0:1 ]] || fail 'unsafe new resolver'
  active_mount "$resolver" /etc tmpfs
  exec {fd}< "$resolver" || fail 'cannot open private resolver'
  inode="$(stat -Lc '%d:%i' -- "$resolver")" || fail 'resolver identity unreadable'
  descriptor_inode="$(stat -Lc '%d:%i' -- "/proc/$$/fd/$fd")" || fail 'resolver descriptor identity unreadable'
  exec {fd}<&-
  [[ "$inode" =~ ^[0-9]+:[0-9]+$ && "$inode" = "$descriptor_inode" ]] || fail 'offline resolver identity mismatch'
}
runtime_preflight(){
  [[ -d /proc && ! -L /proc && "$(readlink -f -- /proc)" = /proc ]] || fail 'noncanonical procfs'
  active_mount /proc /proc proc
  [[ "$(readlink /proc/1/ns/pid)" = "$childpid" && "$(readlink /proc/1/ns/mnt)" = "$childmnt" ]] || fail 'supervisor namespace mismatch'
  active_mount /run /run tmpfs
  old_runtime="$(stat -Lc '%d:%i' -- /run)" || fail 'runtime identity unreadable'
  [[ "$old_runtime" =~ ^[0-9]+:[0-9]+$ ]] || fail 'invalid runtime identity'
  runtime_aliases "$old_runtime"
  resolver_preflight
}
# A new learner tmpfs is limited by its fraction of the owned service's
# advertised memory cap, with an absolute ceiling and finite inode count.
# This is a filesystem limit, not a reserved memory or an OOM guarantee.
learner_tmpfs_limits(){
  local divisor="$1" ceiling="$2"
  tmpfs_mib=$(( learner_memory_mib / divisor ))
  if (( tmpfs_mib > ceiling )); then tmpfs_mib=$ceiling; fi
  tmpfs_inodes=$(( tmpfs_mib * 128 ))
}
fresh_runtime(){
  local new_runtime entries
  # Only after preflight, inside the already private child mount namespace.
  # RootlessKit state and port-driver sockets live in managed data, not
  # here. Never recreate the copy-up links to the old /run.
  if "$learner_layout"; then
    learner_tmpfs_limits 16 128
    mount -t tmpfs -o "rw,mode=0755,nosuid,nodev,noexec,size=${tmpfs_mib}m,nr_inodes=$tmpfs_inodes" tmpfs /run || fail 'learner private runtime mount refused'
    active_mount /run /run tmpfs fresh "$tmpfs_mib" "$tmpfs_inodes"
  else
    mount -t tmpfs -o mode=0755,nosuid,nodev,noexec tmpfs /run
    active_mount /run /run tmpfs fresh
  fi
  runtime_no_child_mounts /run "$active_mount_id" /proc/self/mountinfo
  new_runtime="$(stat -Lc '%d:%i' -- /run)" || fail 'new runtime identity unreadable'
  [[ "$new_runtime" =~ ^[0-9]+:[0-9]+$ && "$new_runtime" != "$old_runtime" ]] || fail 'runtime mount not replaced'
  entries="$(ls -A -- /run)" || fail 'new runtime mount unreadable'
  [[ "$(stat -c '%a:%u' -- /run)" = 755:0 && -z "$entries" ]] || fail 'new runtime mount not empty/owned'
  runtime_aliases "$new_runtime"
}
# Learner-only canonical masks. Old host paths are not modified, copied,
# unmounted or traversed. The already private RootlessKit mount/PID
# namespace is shared with its supervisor, not a nested mount namespace.
learner_mask_preflight(){
  local target="$1" propagation
  [[ -d "$target" && ! -L "$target" && "$(readlink -f -- "$target")" = "$target" ]] || fail "noncanonical learner mount target $target"
  propagation="$(findmnt -n -o PROPAGATION --target "$target")" || fail "learner mount propagation unreadable"
  [[ "$propagation" = private ]] || fail "learner mount propagation not private"
}
learner_supervisor_identity(){
  local target="$1" inode="$2"
  [[ "$(stat -Lc '%d:%i' -- "/proc/1/root$target")" = "$inode" ]] || fail "learner supervisor mount mismatch $target"
}
learner_fresh_mask(){
  local target="$1" mode="$2" old="$3" divisor="$4" ceiling="$5" inode entries
  learner_tmpfs_limits "$divisor" "$ceiling"
  learner_mask_preflight "$target"
  [[ "$(stat -Lc '%d:%i' -- "$target")" = "$old" ]] || fail "learner mountpoint changed before masking"
  learner_supervisor_identity "$target" "$old"
  mount -t tmpfs -o "rw,mode=$mode,nosuid,nodev,noexec,size=${tmpfs_mib}m,nr_inodes=$tmpfs_inodes" tmpfs "$target" || fail "learner private mount refused $target"
  active_mount "$target" "$target" tmpfs fresh "$tmpfs_mib" "$tmpfs_inodes"
  runtime_no_child_mounts "$target" "$active_mount_id" /proc/self/mountinfo
  inode="$(stat -Lc '%d:%i' -- "$target")" || fail "learner mount identity unreadable"
  [[ "$inode" =~ ^[0-9]+:[0-9]+$ && "$inode" != "$old" ]] || fail "learner mount was not replaced"
  entries="$(ls -A -- "$target")" || fail "learner mount unreadable"
  [[ -z "$entries" && "$(stat -c '%a:%u' -- "$target")" = "${mode#0}:0" ]] || fail "learner mount not empty/owned/mode"
  learner_supervisor_identity "$target" "$inode"
}
learner_private_layout(){
  local target mode old
  local original_data
  original_data="$(stat -Lc '%d:%i' -- "$data")" || fail 'managed data identity unreadable'
  # Remove any inherited cwd reference to a hidden mount before masking.
  cd /
  learner_fresh_mask /var 0755 "$learner_old_var" 64 32
  learner_fresh_mask /tmp 1777 "$learner_old_tmp" 16 256
  # Rebuild only required ephemeral layout. /var/lib/kubelet and pod logs
  # are subsequently bound from the exact existing managed data sources.
  for target in /var/lib /var/log /var/tmp; do
    [[ ! -e "$target" && ! -L "$target" ]] || fail "unexpected learner mount entry $target"
    mode=0755
    [[ "$target" != /var/tmp ]] || mode=1777
    mkdir -m "$mode" -- "$target"
    old="$(stat -Lc '%d:%i' -- "$target")" || fail "learner mountpoint identity unreadable"
    case "$target" in
      /var/lib) learner_fresh_mask "$target" "$mode" "$old" 32 128;;
      /var/log) learner_fresh_mask "$target" "$mode" "$old" 64 64;;
      /var/tmp) learner_fresh_mask "$target" "$mode" "$old" 32 128;;
      *) fail 'unexpected learner mount target';;
    esac
  done
  [[ ! -e /var/run && ! -L /var/run ]] || fail 'unexpected learner runtime alias'
  ln -s /run /var/run
  runtime_aliases "$old_runtime"
  [[ "$(readlink -f -- "$data")" = "$data" && "$(stat -Lc '%d:%i' -- "$data")" = "$original_data" ]] || fail 'managed data identity changed while masking learner paths'
}
# Start private-child helpers. Preflight non-runtime leaves before any
# mutation, and runtime leaves only after the old tree is hidden by the
# fresh verified mount. All leaves are checked before network changes. A leaf symlink may be unlinked,
# but never inspect or modify the directory it points to. Read the mount table
# by literal target rather than resolving the leaf symlink.
private_child_preflight(){
  local target="$1" parent="${1%/*}" mounts mount_target entries
  private_parent "$parent"
  if [[ "$parent" = /run ]] || { "$learner_layout" && [[ "$parent" = /var/lib || "$parent" = /var/log ]]; }; then
    active_mount "$parent" "$parent" tmpfs
    runtime_no_child_mounts "$parent" "$active_mount_id" /proc/self/mountinfo
  else
    mounts="$(findmnt -rn -o TARGET)" || fail "unable to inspect mounts for $target"
    [[ -n "$mounts" ]] || fail "empty mount table for $target"
    while IFS= read -r mount_target; do
      case "$mount_target" in "$target"|"$target"/*) fail "unexpected child mount $mount_target";; esac
    done <<< "$mounts"
  fi
  if [[ -L "$target" ]]; then
    return
  fi
  if [[ -e "$target" ]]; then
    [[ -d "$target" && "$(readlink -f -- "$target")" = "$target" ]] || fail "unexpected child mount entry $target"
    private_tmpfs "$parent" "$target"
    [[ "$(stat -c '%u' -- "$target")" = 0 ]] || fail "unowned child mount entry $target"
    entries="$(ls -A -- "$target")" || fail "unreadable child mount entry $target"
    [[ -z "$entries" ]] || fail "nonempty child mount entry $target"
  fi
}
private_child(){
  local target="$1" parent="${1%/*}"
  private_child_preflight "$target"
  if [[ -L "$target" ]]; then rm -- "$target"; fi
  if [[ ! -e "$target" ]]; then mkdir -m 0700 -- "$target"; fi
  # Verify the resulting non-symlink directory before any caller may use it.
  [[ -d "$target" && ! -L "$target" && "$(readlink -f -- "$target")" = "$target" ]] || fail "private child replacement failed for $target"
  private_tmpfs "$parent" "$target"
  [[ "$(stat -c '%u' -- "$target")" = 0 ]] || fail "unowned private child $target"
}
# End private-child helpers.
# K3s's asset extraction can fall back to /var/lib/rancher/k3s even with
# --data-dir. Never let that fallback reach the host's original rancher tree.
private_children=(/var/lib/kubelet /var/lib/rancher /var/log/pods /var/log/containers
  /run/k3s /run/containerd /run/flannel /run/cni /run/systemd /run/user
  /etc/rancher /etc/cni /run/nixnetes-home /run/nscd)
if "$persistent_layout"; then private_children+=(/var/lib/nixnetes-postgres); fi
links="$(ip -o link show)"
[[ "$(printf '%s\n' "$links" | cut -d: -f2 | tr -d ' ')" = lo ]] || fail 'unexpected interface in initial isolated network'
r4="$(ip -4 route show default)" || fail 'IPv4 route probe failed'
r6="$(ip -6 route show default)" || fail 'IPv6 route probe failed'
[[ -z "$r4" && -z "$r6" ]] || fail 'unexpected initial default route'
[[ -e /dev/kmsg && ! -L /dev/kmsg ]] || fail 'isolated bind target /dev/kmsg missing'
# RootlessKit copy-up mounts old runtime data under /run/.ro*; the old
# tree is deliberately masked, never traversed for leaf replacement.
for d in "${private_children[@]}"; do
  [[ "${d%/*}" = /run ]] || { "$learner_layout" && [[ "${d%/*}" = /var/lib || "${d%/*}" = /var/log ]]; } || private_child_preflight "$d"
done
runtime_preflight
if "$learner_layout"; then
  learner_mask_preflight /var
  learner_mask_preflight /tmp
  learner_old_var="$(stat -Lc '%d:%i' -- /var)" || fail 'old var identity unreadable'
  learner_old_tmp="$(stat -Lc '%d:%i' -- /tmp)" || fail 'old tmp identity unreadable'
  [[ "$learner_old_var" =~ ^[0-9]+:[0-9]+$ && "$learner_old_tmp" =~ ^[0-9]+:[0-9]+$ ]] || fail 'invalid learner old mount identity'
  learner_supervisor_identity /var "$learner_old_var"
  learner_supervisor_identity /tmp "$learner_old_tmp"
fi
# The host state root stays 0700. K3s extracts files used by non-root
# pods (notably CoreDNS), so use normal permissions inside the isolated
# child instead of inheriting the CLI/service's restrictive umask.
# API credentials remain explicitly 0600 below.
umask 022
if "$learner_layout"; then
  policy="$data/learner-admission.json"
  [[ -f "$policy" && ! -L "$policy" && "$(readlink -f -- "$policy")" = "$policy" && "$(stat -c '%a:%u:%h' -- "$policy")" = 600:0:1 ]] || fail 'invalid learner admission file'
  learner_args=("--kube-apiserver-arg=admission-control-config-file=$policy")
fi
# The opt-in guard may set ownership/mode only on the recorded empty volume root.
# No helper or API access is available outside the verified child namespace.
if "$persistent_layout"; then
  [[ -x "${NIXNETES_VOLUME_GUARD:-}" && "$NIXNETES_VOLUME_GUARD" = /nix/store/* ]] || fail 'pinned volume guard unavailable'
  "$NIXNETES_VOLUME_GUARD" "$data" "$hostuser" "${11}" "${12}" "${13}" || fail 'persistent volume preflight refused; data retained'
fi
# This is the first topology-changing point inside the child namespaces.
if "$learner_layout"; then learner_private_layout; fi
fresh_runtime
for d in "${private_children[@]}"; do
  if [[ "${d%/*}" = /run ]] || { "$learner_layout" && [[ "${d%/*}" = /var/lib || "${d%/*}" = /var/log ]]; }; then private_child_preflight "$d"; fi
done
ip link set lo up
ip link add dummy0 type veth peer name dummy1
ip link set dummy1 up
ip addr add 10.0.2.100/24 dev dummy0
ip link set dummy0 up
ip route add default via 10.0.2.2 dev dummy0
mount --bind /dev/null /dev/kmsg
printf '1\n' > /proc/sys/net/ipv4/ip_forward
# Perform only the preflighted leaf replacements inside the private mounts.
for d in "${private_children[@]}"; do private_child "$d"; done
# Pure option predicate; both read/write and safety flags are required.
# BEGIN persistent-mount-options
persistent_mount_options(){
  local opts="$1" opt
  [[ ",$opts," = *",rw,"* && ",$opts," != *",ro,"* ]] || return 1
  for opt in nosuid nodev noexec; do [[ ",$opts," = *",$opt,"* ]] || return 1; done
}
# END persistent-mount-options
if "$persistent_layout"; then
  source="$data/persistent/postgres"; target=/var/lib/nixnetes-postgres
  [[ "$(readlink -f -- "$source")" = "$source" && "$(stat -Lc '%d:%i' -- "$source")" = "${11}:${12}" ]] || fail 'persistent volume source changed'
  mount --bind "$source" "$target" || fail 'persistent local mount refused'
  mount -o remount,bind,nosuid,nodev,noexec "$target" || fail 'persistent local mount flags refused'
  active_mount "$target" "$target" ""
  [[ "$(stat -Lc '%d:%i' -- "$target")" = "${11}:${12}" ]] || fail 'persistent mount source identity mismatch'
  opts="$(findmnt -rn -o OPTIONS --id "$active_mount_id" --target "$target")" || fail 'persistent mount options unreadable'
  persistent_mount_options "$opts" || fail 'persistent mount not writable or safety options missing'
fi
mkdir -p -- "$data/kl" "$data/logs/pods" "$data/logs/containers"
for d in "$data/kl" "$data/logs/pods" "$data/logs/containers"; do [[ "$(readlink -f -- "$d")" = "$d" && ! -L "$d" ]] || fail 'unsafe managed mount source'; done
mount --bind "$data/kl" /var/lib/kubelet
mount --bind "$data/logs/pods" /var/log/pods
mount --bind "$data/logs/containers" /var/log/containers
# Offline cluster: only preloaded image archives, no external network route.
unset DBUS_SESSION_BUS_ADDRESS DBUS_SYSTEM_BUS_ADDRESS XDG_RUNTIME_DIR SSH_AUTH_SOCK GPG_AGENT_INFO LISTEN_FDS LISTEN_PID LISTEN_FDNAMES NOTIFY_SOCKET WATCHDOG_PID WATCHDOG_USEC || true
# The embedded K3s server also creates a compatibility kubeconfig symlink
# via os.UserHomeDir. An explicit --write-kubeconfig is not enough; keep
# HOME and XDG lookup/write paths on the verified, ephemeral /run tmpfs.
export HOME=/run/nixnetes-home
export XDG_CACHE_HOME="$HOME/cache" XDG_CONFIG_HOME="$HOME/config" XDG_STATE_HOME="$HOME/state" XDG_DATA_HOME="$HOME/data"
export XDG_CONFIG_DIRS="$XDG_CONFIG_HOME" XDG_DATA_DIRS="$XDG_DATA_HOME"
# Explicit offline upstream avoids the stock K3s public DNS fallback. The
# TEST-NET address has no real gateway in this isolated network. CoreDNS
# may still serve cluster-local records; external lookup is intentionally
# unavailable. Replace only the copied leaf in verified private /etc,
# never its original target. Go DNS avoids optional host NSS IPC.
install_offline_resolver
resolver=/etc/resolv.conf
if "$learner_layout"; then export TMPDIR=/tmp TMP=/tmp TEMP=/tmp; fi
export GODEBUG=netdns=go
exec "$NIXNETES_K3S" server --config "$data/config.yaml" --data-dir "$data/k3s" \
  --write-kubeconfig "$data/kubeconfig" --write-kubeconfig-mode 0600 --resolv-conf "$resolver" \
  --disable traefik,servicelb,metrics-server --disable-network-policy --disable-helm-controller \
  --kube-apiserver-arg=runtime-config=networking.k8s.io/v1/networkpolicies=false \
  --node-name "$node" --node-ip 10.0.2.100 --flannel-iface dummy0 --flannel-backend host-gw \
  --snapshotter overlayfs --tls-san 127.0.0.1 \
  --kubelet-arg=cgroups-per-qos=true --kubelet-arg="pod-max-pids=$podpids" --kubelet-arg="max-pods=$maxpods" \
  --kubelet-arg=feature-gates=KubeletInUserNamespace=true --kube-proxy-arg=conntrack-max-per-core=0 \
  --kube-proxy-arg=masquerade-all=true "${learner_args[@]}"
