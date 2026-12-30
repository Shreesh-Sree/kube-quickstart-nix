# Choosing the Kubernetes Version (#4)

- `nix run .#v1-35 -- up` (default): K3s `v1.35.10+k3s1`
- `nix run .#v1-36 -- up`: K3s `v1.36.6+k3s1`
- Both profiles use pinned `kubectl` (`1.36.3`) and version-matched airgap archives from `flake.nix`.
