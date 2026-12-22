#!/usr/bin/env bash
# Sync this working tree to a build host and run one bazel command there, in a container.
#
#   PJ_HOST=my-server tools/prove.sh NAME bazel build //:provenjwt
#   PJ_HOST=my-server tools/prove.sh NAME bazel run //:provenjwt.dev -- --only base64url
#
# NAME picks the remote workspace /work/ws/NAME, so parallel worktrees don't mix.
# Needs the pj-rattle volume and the pj-rattle-builder:1 image of tools/rattle-build.
set -euo pipefail

host=${PJ_HOST:?set PJ_HOST to the build host}
name=${1:?usage: tools/prove.sh NAME COMMAND...}
shift
[[ $name =~ ^[a-z0-9-]+$ && $# -gt 0 ]] || { echo "usage: tools/prove.sh NAME COMMAND..." >&2; exit 2; }
cd "$(dirname "$0")/.."

run="docker run --rm -i --cpus ${PJ_CPUS:-8} --cpu-shares 2 --memory ${PJ_MEM:-16g} --memory-swap ${PJ_MEM:-16g} \
  -v pj-rattle:/work -e RUSTUP_HOME=/work/rustup -e XDG_CACHE_HOME=/work/cache \
  -e PATH=/home/builder/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
ws=/work/ws/$name

# Replace the sources but keep MODULE.bazel.lock and bazel's own links.
COPYFILE_DISABLE=1 tar --no-xattrs -czf - .bazelrc .bazelversion BUILD.bazel MODULE.bazel src specs proofs crates examples tests third_party attacks |
  ssh "$host" "$run --name pj-prove-$name-sync pj-rattle-builder:1 bash -c 'mkdir -p $ws && cd $ws && rm -rf src specs proofs crates examples tests third_party attacks && tar -xzf -'"

printf -v cmd '%q ' "$@"
printf -v inner '%q' "echo common --disk_cache=/work/cache/disk > ~/.bazelrc && cd $ws && timeout ${PJ_TIMEOUT:-3600} $cmd"
ssh "$host" "$run --name pj-prove-$name pj-rattle-builder:1 bash -c $inner" 2>&1
