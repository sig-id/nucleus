{ pkgs, nucleus, rustPlatform ? pkgs.rustPlatform }:

let
  # Keep the host's CNI installation and other users of nerdctl unchanged.
  plugins = pkgs.cni-plugins.overrideAttrs (old: {
    preBuild = (old.preBuild or "") + ''
      patch -p1 < ${./cni/restore.patch}
      cp ${./cni/restore.go} pkg/utils/nucleus.go
      cp ${./cni/restore_test.go} pkg/utils/nucleus_test.go
      go test pkg/utils/nucleus{,_test}.go
    '';
  });
  # nerdctl 2.4.2 start -a can exit with unread stdout/stderr when the
  # container exits first. Wait for both FIFO readers, as exec already does.
  # Attached start takes exactly one ID. Preserve its typed exit code so
  # the CLI doesn't wrap it in an aggregate error and print it to stderr.
  nerdctl = (pkgs.nerdctl.override { cni-plugins = plugins; }).overrideAttrs (old: {
    subPackages = [ "cmd/nerdctl" ];
    # Build against the pinned go-cni implementation after vendoring.
    preBuild = (old.preBuild or "") + ''
      patch -p1 < ${./nerdctl/hooks.patch}
      patch -p1 < ${./nerdctl/images.patch}
      patch -p1 < ${./nerdctl/exec.patch}
      patch -p1 < ${./nerdctl/health.patch}
      patch -p1 < ${./nerdctl/tasks.patch}
      cp ${./nerdctl/command.go} cmd/nerdctl/network/nucleus.go
      cp ${./nerdctl/query.go} cmd/nerdctl/container/nucleus.go
      cp ${./nerdctl/lifecycle.go} cmd/nerdctl/container/nucleus_lifecycle.go
      substituteInPlace cmd/nerdctl/container/container.go \
        --replace-fail 'inspectCommand(),' 'inspectCommand(), queryCommand(), lifecycleCommand(),'
      # Cobra retains shell completion callbacks in a global map keyed
      # by flag pointer. Never register the per-request create flags.
      substituteInPlace cmd/nerdctl/container/container_run.go \
        --replace-fail 'cmd.RegisterFlagCompletionFunc(' 'register(' \
        --replace-fail 'func setCreateFlags(cmd *cobra.Command) {' 'func setCreateFlags(cmd *cobra.Command) {
          register := cmd.RegisterFlagCompletionFunc
          if cmd.Name() == "nucleus-create" {
              register = func(string, cobra.CompletionFunc) error { return nil }
          }'
      cp ${./nerdctl/release.go} pkg/cmd/container/nucleus.go
      substitute ${./nerdctl/dns.go} pkg/dnsutil/hostsstore/nucleus.go \
        --replace-fail '@systemd@' '${pkgs.systemd}' \
        --replace-fail '@nft@' '${pkgs.nftables}' \
        --replace-fail '@util@' '${pkgs.util-linux}' \
        --replace-fail '@iptables@' '${pkgs.iptables}' \
        --replace-fail '@dnsmasq@' '${pkgs.dnsmasq}'
      cp ${./nerdctl/change.go} pkg/ocihook/nucleus.go
      cp ${./nerdctl/aliases.go} pkg/ocihook/state/aliases.go
      cp ${./nerdctl/addresses.go} pkg/ocihook/state/addresses.go
      cp ${./nerdctl/slots.go} pkg/ocihook/state/nucleus.go
      cp ${./nerdctl/endpoint.go} pkg/netutil/nucleus.go
      chmod u+w vendor/github.com/containerd/go-cni
      cp ${./nerdctl/interface.go} vendor/github.com/containerd/go-cni/nucleus.go
    '';
    postPatch = (old.postPatch or "") + ''
      substituteInPlace pkg/containerutil/containerutil.go \
        --replace-fail 'case status := <-statusC:' 'case status := <-statusC:
          if streams := task.IO(); streams != nil { streams.Wait() }'
      substituteInPlace pkg/cmd/container/start.go \
        --replace-fail 'walker.WalkAll(ctx, reqs, true)' 'walker.WalkAll(ctx, reqs, !options.Attach)'
      # Keep logrus diagnostics on fd 2 even when the logging helper exits
      # before the last output bytes. Only the attached stream uses this fd.
      substituteInPlace pkg/taskutil/taskutil.go \
        --replace-fail 'stdErr := os.Stderr' 'stdErr := os.Stderr
          if value, ok := os.LookupEnv("NUCLEUS_STDERR_FD"); ok {
              os.Unsetenv("NUCLEUS_STDERR_FD")
              var fd int
              if _, err := fmt.Sscan(value, &fd); err == nil && fd > 2 {
                  syscall.CloseOnExec(fd)
                  stdErr = os.NewFile(uintptr(fd), "workload-stderr")
              }
          }'
      # Use the same durable marker as anonymous "volume create". Without
      # it an implicit mount loses its identity when its container is gone.
      substituteInPlace pkg/mountutil/mountutil.go \
        --replace-fail 'CreateWithoutLock(res.AnonymousVolume, []string{})' \
                       'CreateWithoutLock(res.AnonymousVolume, []string{"nerdctl/anonymous-volumes="})'
      substituteInPlace pkg/cmd/container/run_mount.go \
        --replace-fail 'CreateWithoutLock(anonVolName, []string{})' \
                       'CreateWithoutLock(anonVolName, []string{"nerdctl/anonymous-volumes="})'
    '';
  });
in
rustPlatform.buildRustPackage {
  pname = "nucleusd";
  version = (builtins.fromTOML (builtins.readFile ../engine/Cargo.toml)).package.version;
  src = pkgs.lib.cleanSourceWith {
    src = ../engine;
    filter = path: type: baseNameOf path != "target";
  };
  cargoLock.lockFile = ../engine/Cargo.lock;
  passthru.runtime = nucleus;
  passthru.nerdctl = nerdctl;
  passthru.cni = plugins;
  nativeBuildInputs = [ pkgs.makeWrapper pkgs.pkg-config ];
  buildInputs = [ pkgs.sqlite ];
  postInstall = ''
    wrapProgram $out/bin/nucleusd \
      --set NUCLEUS_QUERY_NERDCTL "${nerdctl}/bin/nerdctl" \
      --prefix PATH : ${pkgs.lib.makeBinPath [ nerdctl pkgs.containerd pkgs.iptables pkgs.systemd pkgs.util-linux pkgs.coreutils pkgs.buildkit pkgs.gnutar pkgs.procps nucleus ]}
  '';
}
