# ADR 0002 (experiment): stock K3s inside outer RootlessKit

Implementation wired locally; exact pinned build/boot and independent review pending. Do not publish/merge yet. The direct-rootless K3s candidate needs a source
patch to force parent loopback binding, adds a cold compile cost, and the
upstream rootless entrypoint currently requires host IPv4 forwarding. An
outer RootlessKit namespace with explicit port mapping can theoretically avoid
all three while retaining embedded containerd and not using a VM/engine.

## Verified evidence (not K3s startup)

Pinned RootlessKit 2.3.6 + slirp4netns 1.3.3/libslirp 4.9.7 were already cached.
A short-lived user unit with Delegate=yes, MemoryMax=128M and CPUQuota=25%
started the RootlessKit parent with a PID, cgroup, UTS, IPC and SLiRP
network namespace, host loopback disabled, copy-up=/etc, builtin port driver,
and explicit 127.0.0.1:34343 -> child 18080. A harmless Python HTTP server
returned nonce nn-9ef4ca0ef880f527 exactly. Kernel ss showed only
127.0.0.1:34343. Actual cgroup limits were 134217728 bytes and 25000/100000.
Scoped stop collected the unit, removed the listener and temp state.
Second probe denied a child TCP access attempt to one controlled host
loopback fixture via SLiRP gateway 10.0.2.2; this is not complete LAN or
DNS isolation and no external network reachability was tested.

A matching subordinate-ID user namespace cleanup removed a disposable
subuid-owned mode700 directory which ordinary unprivileged deletion could
not remove. No sudo, global configuration, actual K3s or long-lived workloads.

Stock pinned K3s v1.36.6 dry run: 11 fetch paths, 169.8 MiB download,
435.0 MiB unpacked, no build derivations on existing store. Patched direct
profile: 18 build derivations, 30 fetch paths, 78.0 MiB download/689.3 MiB
unpacked. Podman 5.8.11: 15 fetch paths, 39.4 MiB/122.2 MiB incremental,
excluding node image. These are incremental dry-run estimates, not
measured total footprints or timing.

## Remaining tests and decisions

The independent stock-K3s invocation informs the current candidate; further review
rootlesskit copy-up/mount semantics, cgroup evacuation and kubelet prerequisites.
Laptop user service does not receive cpuset, so no actual Kubernetes launch.
Do not modify system-wide delegation or substitute unsupported controllers.

Protect managed data with inode/device identity, private marker, root lock,
no mount/symlink paths and exact owned-unit teardown before entering a matched
user namespace to purge subordinate-owned data. Never invoke global killall or
broad deletion. Use explicit loopback bindings, private kubeconfig and confirm
actual assigned socket addresses. Keep direct patched draft branch unchanged.

## YAML kubeconfig compatibility

The original draft read guest-kubeconfig as JSON, but K3s writes YAML.
The isolated successor supports the actual certificate-based K3s YAML shape
and cleaned JSON. The maintained YAML organization's v3.0.6 parser is pinned
by Go checksums and Nix recursive vendor hash. A strict bounded single-document
schema rejects unknown/plugin/auth-provider/token/path fields, proxies,
custom tags, anchors/aliases, duplicate keys, unsafe servers, and unexpected
documents. Only required embedded certificates and exact loopback endpoints
are reconstructed into private JSON, with an explicitly selected guest/host
port mapping. Tests use generated synthetic certs, not real credentials.

## Stock outer invocation candidate

Duet independently reported a real stock 1.36.7 K3s startup inside
RootlessKit 2.3.6 on a disposable cpuset-delegated host, using net=none and
builtin explicit IPv4 loopback parent forwards for child 6443 and 30080.
Inner dummy veth route supports K3s without external connectivity. The
candidate now wires that approach to the pinned 1.35.10/1.36.6 profiles,
with fail-closed actual service-parent namespace identity checks and private
copy-up mount verification before inner network/mount/sysctl operations.
Explicit private config, archive import wiring, no host kubeconfig changes,
single owned resource cgroup and safe teardown. Exact pinned-version boot,
image archive import and low-memory numbers remain unverified. No claim
that the disposable runtime observation validates the product.

## Upstream context and alternatives

- [K3s issue 13667](https://github.com/k3s-io/k3s/issues/13667): maintainers
  point to full node execution in rootless Docker/Podman/nerdctl and note direct
  rootless delegation is not broadly tested. This outer no-engine variant is
  a distinct integration choice, not an assertion direct rootless is mature.
- [Kubelet in user namespace KEP](https://github.com/kubernetes/enhancements/blob/master/keps/sig-node/2033-kubelet-in-userns-aka-rootless/README.md):
  source of rootless node caveats and feature-gate/cgroup assumptions.
- [kind node entrypoint](https://github.com/kubernetes-sigs/kind/blob/main/images/base/files/usr/local/bin/entrypoint):
  compare actual required controllers/cgroup isolation, not just CLI docs.
- [K3s airgap](https://docs.k3s.io/installation/airgap): stock version-specific
  archive, default route via dummy interface allowed; initial acquisition distinct
  from runtime networking.

## Independent pinned stock result and local guard probe

A separately operated disposable host reproduced stock k3s 1.36.6 Hello using
outer RootlessKit. Reported host IPv4 forwarding stayed 0 before/during/after
while inner was 1; cgroup peak ~1.43 GB including cache and process memory
~442 MB near end. Host sysctls, mount, link, route and nftables checks matched,
but ten kernel modules remained loaded. This is separate stock-invocation
evidence, not integrated CLI proof, not a complete zero-host-change claim,
and not a cross-platform or resource benchmark. The independent operator later supplied the exact stock 1.36.6 official
airgap archive SHA-256:
`b3029b1a682b8597587e89f5b1c48493e579a6ea1d0ec6a9aac718a8c356e5be`.
Our built demo image differs. Neither this hash nor their successful
manual import proves the integrated CLI's import.

The same independent lab also observed that inherited umask 077 broke
CoreDNS and that kube-proxy's masquerade-all setting was needed for its
cluster DNS. The candidate therefore checks namespace-root ownership and
0700 on the outer state directory, changes the inner umask to 022 only
after isolation guards, and retains explicit 0600 for the kubeconfig.
A separate experimental patched 1.36.6 run without cpuset served Hello;
the corrected isolation fixture confirmed host reachability to a LAN
service while the pod could not reach it. CPU/memory limit and forced-kill
recovery observations apply to that disposable experiment. They do not
establish stock support without cpuset, which remains fail-closed.
The lab's rootless kind/Podman 1.35 comparison worked without cpuset and
could reach another LAN machine; an image store remained. Different
versions, environment and workload prohibit a performance ranking.

A harmless read-only net=none RootlessKit 2.3.6 probe on the user's laptop
verified distinct actual service-parent net/mnt/user/PID IDs, namespace root,
private root mount and four private tmpfs copy-ups. /run had two stacked
valid private tmpfs records, so the guard checks every record rather than
requiring one. Initial interfaces contained only lo, no IPv4/IPv6 default
route, /dev/kmsg exists. Host forwarding unchanged; unit collected. Child
controllers were CPU/io/memory/pids, not cpuset; no K3s or inner sysctl/mount
was executed. Laptop remains fail-closed.
