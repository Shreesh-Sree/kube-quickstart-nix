# Localhost Hello World Service (#5)

- `nix/demo.yaml` deploys `nixnetes-hello` (`cmd/hello`) exposed via NodePort `30080` and forwarded to `http://127.0.0.1:18080/` by RootlessKit's builtin port driver.
- `nixnetes up` verifies `Hello from Nixnetes!` (`200 OK`) before reporting readiness.
