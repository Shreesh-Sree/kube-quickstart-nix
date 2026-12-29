# Start, Status, and Stop Lifecycle (#3)

- `nix run .#v1-36 -- up`: starts the owned `systemd --user` RootlessKit + K3s unit, waits for `/readyz`, node `Ready`, and Hello World HTTP `200 OK`.
- `nix run .#v1-36 -- status`: verifies unit ownership, loopback API/demo listeners, and readiness.
- `nix run .#v1-36 -- down`: stops only the owned user unit and retains cluster state/PVs.
