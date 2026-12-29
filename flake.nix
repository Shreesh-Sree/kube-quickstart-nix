{
  description = "Nixnetes: isolated rootless Kubernetes";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/90465a9eff07498f9617c2a97f2a048a421ea0e7";
  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      lib = nixpkgs.lib;
      src = lib.cleanSource self;
      build = name: sub: pkgs.buildGoModule {
        pname = name;
        version = "0.1.0";
        inherit src;
        vendorHash = "sha256-i9/7BGDMvMIbVBaYM4cMUtLzK7m7ZEdsYuvOKlLzSAo=";
        subPackages = [ sub ];
        env.CGO_ENABLED = "0";
      };
      cli = build "nixnetes" "cmd/nixnetes";
      hello = build "nixnetes-hello" "cmd/hello";
      volumeGuard = build "nixnetes-volume-guard" "cmd/nixnetes-volume-guard";
      pgLock = build "nixnetes-pg-lock" "cmd/nixnetes-pg-lock";
      pgImage = pkgs.dockerTools.buildLayeredImage {
        name = "nixnetes-postgres";
        tag = "16";
        contents = [ pkgs.postgresql_16 pkgs.bashInteractive pkgs.coreutils pgLock ];
        extraCommands = ''
          mkdir -p etc tmp
          chmod 1777 tmp
          printf 'root:x:0:0:root:/root:/bin/sh\npostgres:x:999:999:postgres:/var/lib/nixnetes-postgres:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n' > etc/passwd
          printf 'root:x:0:\npostgres:x:999:\nnogroup:x:65534:\n' > etc/group
        '';
        config = {
          User = "999:999";
          ExposedPorts."5432/tcp" = {};
        };
      };
      image = pkgs.dockerTools.buildLayeredImage {
        name = "nixnetes-hello";
        tag = "0.1.0";
        contents = [ hello ];
        config = {
          Cmd = [ "/bin/hello" ];
          User = "65532:65532";
          ExposedPorts."8080/tcp" = {};
        };
      };
      delegationProbe = pkgs.writeShellScript "nixnetes-delegation-probe" ''
        set -eu
        cg="$(${pkgs.coreutils}/bin/cut -d: -f3 /proc/self/cgroup)"
        test -w "/sys/fs/cgroup$cg/cgroup.subtree_control"
        for controller in cpu memory pids cpuset; do
          if ! ${pkgs.gnugrep}/bin/grep -qw "$controller" "/sys/fs/cgroup$cg/cgroup.controllers"; then
            echo "missing delegated controller: $controller" >&2
            exit 1
          fi
        done
        if ! test -r "/sys/fs/cgroup$cg/memory.swap.max" || ! test "$(${pkgs.coreutils}/bin/cat "/sys/fs/cgroup$cg/memory.swap.max")" = 0; then
          echo "delegated memory.swap.max=0 not verified" >&2
          exit 1
        fi
        if ! test -r "/sys/fs/cgroup$cg/pids.max" || ! test "$(${pkgs.coreutils}/bin/cat "/sys/fs/cgroup$cg/pids.max")" = 64; then
          echo "delegated pids.max=64 not verified" >&2
          exit 1
        fi
      '';
      mkProfile = runtime: let
        inner = pkgs.writeShellScript "nixnetes-inner" ''
          export PATH=${lib.makeBinPath [ pkgs.coreutils pkgs.util-linux pkgs.iproute2 pkgs.gnugrep ]}:$PATH
          export NIXNETES_K3S=${runtime}/bin/k3s
          export NIXNETES_VOLUME_GUARD=${volumeGuard}/bin/nixnetes-volume-guard
          ${builtins.readFile ./scripts/inner.sh}
        '';
        launcher = pkgs.writeShellScript "nixnetes-outer" ''
          export PATH=${lib.makeBinPath [ pkgs.coreutils pkgs.util-linux pkgs.iproute2 ]}:$PATH
          export NIXNETES_ROOTLESSKIT=${pkgs.rootlesskit}/bin/rootlesskit
          export NIXNETES_INNER=${inner}
          ${builtins.readFile ./scripts/outer-launch.sh}
        '';
      in pkgs.symlinkJoin {
          name = "nixnetes-${runtime.version}";
          paths = [ cli ];
          nativeBuildInputs = [ pkgs.makeWrapper ];
          postBuild = ''
            wrapProgram $out/bin/nixnetes \
              --set NIXNETES_BACKEND outer-stock-experimental \
              --set NIXNETES_OUTER_LAUNCHER ${launcher} \
              --set NIXNETES_UNSHARE ${pkgs.util-linux}/bin/unshare \
              --set NIXNETES_NSENTER ${pkgs.util-linux}/bin/nsenter \
              --set NIXNETES_RM ${pkgs.coreutils}/bin/rm \
              --set NIXNETES_VOLUME_GUARD ${volumeGuard}/bin/nixnetes-volume-guard \
              --set NIXNETES_TRUE ${pkgs.coreutils}/bin/true \
              --set NIXNETES_CLIENT ${pkgs.kubectl}/bin/kubectl \
              --set NIXNETES_K3S ${runtime}/bin/k3s \
              --set NIXNETES_RUNTIME ${runtime.version} \
              --set NIXNETES_AIRGAP_IMAGES ${runtime."airgap-images-amd64-tar-zst"} \
              --set NIXNETES_HELLO_IMAGE ${image} \
              --set NIXNETES_MANIFEST ${./nix/demo.yaml} \
              --set NIXNETES_SYSTEMCTL ${pkgs.systemdMinimal}/bin/systemctl \
              --set NIXNETES_SYSTEMD_RUN ${pkgs.systemdMinimal}/bin/systemd-run \
              --set NIXNETES_DELEGATION_PROBE ${delegationProbe}
          '';
          meta.mainProgram = "nixnetes";
        };
    in {
      packages.${system} = rec {
        v1-35 = mkProfile pkgs.k3s_1_35;
        v1-36 = mkProfile pkgs.k3s_1_36;
        pg-image = pgImage;
        default = v1-35;
      };
      checks.${system} = { go-unit = cli; };
      devShells.${system}.default = pkgs.mkShell { packages = [ pkgs.go pkgs.git ]; };
    };
}
