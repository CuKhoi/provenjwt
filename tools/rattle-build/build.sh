#!/bin/bash
# Runs inside the container: clone Rattle at a pinned commit and bootstrap the compiler.
# Everything lands in /work (a dedicated Docker volume), including Bazel's and Cargo's caches.
set -euo pipefail

RATTLE_COMMIT=${RATTLE_COMMIT:-3237c1496bb7566637d2bacf51c67d8c984d4e56}
export RUSTUP_HOME=/work/rustup
export PATH=/home/builder/.cargo/bin:$PATH
export XDG_CACHE_HOME=/work/cache

cd /work
if [ ! -d rattle ]; then
  git clone https://github.com/anthropics/rattle.git rattle
fi
cd rattle
git fetch --quiet origin "$RATTLE_COMMIT" || true
git checkout --quiet "$RATTLE_COMMIT"
git log -1 --format='rattle at %H (%cd)'

(cd antt && rustup toolchain install && rustup target add x86_64-unknown-linux-musl)

cd rattle
date -u +'bootstrap start %FT%TZ'
./bootstrap.sh
date -u +'bootstrap end %FT%TZ'
ls -l build/rattle
