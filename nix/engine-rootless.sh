# Run by the selected account's systemd user manager.
set -euo pipefail
umask 077
export PATH="/run/wrappers/bin:$PATH"
run=${XDG_RUNTIME_DIR:?}/nucleusd
data=${XDG_DATA_HOME:-${HOME:?}/.local/share}/nucleusd
kit=$run/rootlesskit
case $1 in
  backend)
    test "$EUID" != 0
    mkdir -p "$run" "$data"
    chmod 0700 "$run" "$data"
    exec rootlesskit --state-dir="$kit" --net=slirp4netns --mtu=65520 \
      --disable-host-loopback --port-driver=builtin --copy-up=/etc --copy-up=/run \
      --copy-up=/var/lib --propagation=rslave "$0" child "$2"
    ;;
  child)
    read -r inside outside _ </proc/self/uid_map
    [[ "$EUID" = 0 && "$inside" = 0 && "$outside" -gt 0 && "$outside" = "${ROOTLESSKIT_PARENT_EUID:?}" ]] || exit 1
    # These entries are symlinks in RootlessKit's private copy-up mounts.
    for entry in /run/xtables.lock /run/netns /run/containerd /run/nri /var/lib/cni; do
      if test -L "$entry"; then unlink "$entry"; fi
    done
    mkdir -p /var/lib/cni "$data/cni"
    mount --bind "$data/cni" /var/lib/cni
    # Keep the enclosing state directories private, but allow image users
    # other than UID 0 to traverse containerd's snapshot root directories.
    umask 022
    exec containerd --config "$2" --address "$run/containerd.sock" \
      --state "$run/state" --root "$data/containerd"
    ;;
  engine|builder)
    mode=$1
    shift
    test "$EUID" != 0
    export ROOTLESSKIT_STATE_DIR="$kit" ROOTLESSKIT_PARENT_EUID="$EUID"
    ROOTLESSKIT_PARENT_EGID=$(id -g)
    export ROOTLESSKIT_PARENT_EGID
    for _ in {1..300}; do
      if test -s "$kit/child_pid" && ctr --address "$run/containerd.sock" version >/dev/null 2>&1; then
        enter=(nsenter --preserve-credentials -U -m -n -t "$(cat "$kit/child_pid")" -F)
        if [[ "$mode" = builder ]]; then
          exec "${enter[@]}" buildkitd --config "$1" --oci-worker=false --containerd-worker=true \
            --containerd-worker-addr="$run/containerd.sock" --containerd-worker-namespace=nucleus \
            --root="$data/buildkit" --addr="unix://$run/buildkit.sock"
        fi
        exec "${enter[@]}" nucleusd --rootless --socket "$run/docker.sock" --data-root "$data/engine" \
          --containerd "$run/containerd.sock" --buildkit "$run/buildkit.sock" "$@"
      fi
      sleep .1
    done
    echo "Rootless containerd is unavailable" >&2
    exit 1
    ;;
  *) exit 2 ;;
esac
