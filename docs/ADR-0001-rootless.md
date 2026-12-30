# ADR 0001: Container-first rootless Kubernetes

Status: proposed, requires real boot, teardown, isolation and performance evidence.

Issue #24 asks for reproducible bootstrap, version selection, few commands,
localhost Hello World and no disruption to existing clusters.

| Alternative | Advantage | Tradeoff |
|---|---|---|
| Rootless k3s | Embedded containerd/runc; no external engine | Experimental, wildcard port patch, expensive uncached build, existing userns/cgroup prerequisites |
| Nix-managed rootless kind/Podman | Proven upstream node/container approach | Separate engine/storage configuration, nested runtime, image pulls |
| Usernetes | Established rootless Kubernetes, many engines | Docker/Podman/nerdctl prerequisite, broader kubeadm/CNI setup |
| KuberNix | Direct rootless Nix pinning/version overlays | Similar existing project; not a new category |
| NixOS VM | Separate guest kernel | KVM dependency and additional guest overhead |
| nix-snapshotter | Nix-native shared image dependencies | containerd snapshotter/CRI configuration increases scope |

Hypothesis: immutable built-in k3s versions, private cluster data, explicit
loopback and identity-checked transient user services can make a focused local
bootstrap. Measure before calling it lighter. No runtime reimplementation,
no unrelated engine installation, no fallback VM. Preserve the VM prototype
separately for comparison, not as mandatory backend.

Primary sources:
- [K3s rootless](https://docs.k3s.io/advanced)
- [K3s requirements](https://docs.k3s.io/installation/requirements)
- [RootlessKit ports](https://github.com/rootless-containers/rootlesskit/blob/master/docs/port.md)
- [Pinned port controller](https://github.com/k3s-io/k3s/blob/v1.36.6%2Bk3s1/pkg/rootlessports/controller.go)
- [kind rootless](https://kind.sigs.k8s.io/docs/user/rootless/)
- [Usernetes](https://github.com/rootless-containers/usernetes)
- [KuberNix](https://github.com/saschagrunert/kubernix)
- [nix-snapshotter](https://github.com/pdtpartners/nix-snapshotter)

Laptop verified cgroup v2, existing 65,536 subordinate ID mappings, root-owned
setuid helpers, IPv4 forwarding, tiny unshare and delegated scope probes.
FUSE unavailable. This proves prerequisites only, not runtime boot.

A follow-up actual transient-service probe confirmed writable delegated cgroups,
enforced 64 MiB/25% CPU limits and automatic collection, but exposed only
cpu/io/memory/pids. Explicit cpuset delegation did not add cpuset. Hence this
laptop fails the stricter service-level cpuset preflight. No system-wide
delegation was changed. The rootless design remains a conditional prototype.
