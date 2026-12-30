# Feasibility: Rootless K3s via Nix + Outer RootlessKit vs k0s

## Decision Summary
- **Chosen runtime:** Pinned K3s (`v1.35.10+k3s1` and `v1.36.6+k3s1`) inside outer `RootlessKit` (`--net=none`, `--port-driver=builtin`).
- **Why K3s over k0s:**
  - `nixpkgs` already packages pinned `k3s_1_35`, `k3s_1_36`, and version-matched `airgap-images-amd64-tar-zst` on `cache.nixos.org`.
  - Embedded `containerd`/`runc` + official airgap archives allow `--net=none` offline startup with no external Docker/Podman daemon.
  - Built-in `flannel` (`host-gw`) and `local-path` storage work out of the box while `--disable` strips heavy add-ons (`traefik`, `servicelb`, `metrics-server`, `helm-controller`, `network-policy`).

## Supported Platform Prerequisites
- `x86_64` Linux with Nix (flakes enabled)
- `systemd --user` manager with `cpu`, `memory`, `pids`, and `cpuset` cgroup v2 delegation
- Unprivileged user namespaces (`kernel.unprivileged_userns_clone=1`)
- `newuidmap` / `newgidmap` (`uidmap`) with `/etc/subuid` and `/etc/subgid` ranges
- `overlayfs` support
