# Clean Teardown and Purge (#6)

- `nix run .#v1-36 -- down --purge` stops the owned systemd user unit, verifies loopback ports are closed, enters a matched user namespace via `nixnetes-volume-guard` to remove subuid-owned data, and deletes all cluster state.
- `systemctl --user list-units 'nixnetes*'` reports `0 loaded units listed` after purge.
