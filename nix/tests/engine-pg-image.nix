{ pkgs }:
pkgs.dockerTools.buildImage {
  name = "engine-pg";
  tag = "latest";
  copyToRoot = pkgs.buildEnv {
    name = "engine-pg-root";
    paths = [
      pkgs.postgresql_18
      pkgs.pkgsStatic.busybox
      (pkgs.writeTextDir "etc/passwd" "postgres:x:1000:1000:PostgreSQL:/data:/bin/sh\n")
      (pkgs.writeTextDir "etc/group" "postgres:x:1000:\n")
    ];
    pathsToLink = [ "/bin" "/etc" ];
  };
  config.Env = [ "PATH=/bin" "LC_ALL=C" "HOME=/data" ];
}
