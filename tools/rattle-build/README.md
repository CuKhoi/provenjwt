# Rattle build container

Rattle runs only on x86-64 Linux and needs GNU coreutils, so we build it and provenjwt inside a
container on the build server, not on the host.

**UNBUILT:** nobody has run the provenjwt build below yet. The Rattle bootstrap is still running.
The image tag `pj-rattle-builder:1` is our name for it. Change it if the image was tagged
differently.

## 1. Toolchain (once)

- `Dockerfile` makes an Ubuntu 24.04 image. It has build tools, Bazelisk installed as `bazel`,
  rustup with no toolchain, and the user `builder` (uid 10001). Its working folder is `/work`.
- `build.sh` runs inside the container. It clones anthropics/rattle into `/work/rattle` and checks
  out `RATTLE_COMMIT` (default `3237c1496bb7566637d2bacf51c67d8c984d4e56`). It installs the Rust
  toolchain from `antt/rust-toolchain.toml`, then runs `rattle/bootstrap.sh`. That gives
  `/work/rattle/rattle/build/rattle`. The rustup files go in `/work/rustup` and the caches go in
  `/work/cache`, so everything stays in the volume.

```sh
docker build -t pj-rattle-builder:1 tools/rattle-build
docker volume create pj-rattle
docker run --rm --name pj-rattle-bootstrap \
  --cap-drop ALL --security-opt no-new-privileges \
  --cpus 24 --memory 40g --memory-swap 40g --pids-limit 4096 \
  -v pj-rattle:/work \
  pj-rattle-builder:1 build.sh
```

The bootstrap takes hours, so ask before you start it.

## 2. Build provenjwt

`MODULE.bazel` points at Rattle in `/work/rattle/rattle`, which is the `rattle/` folder of the
checkout in the volume. `.bazelrc` also takes `/work/rattle/rattle/user.bazelrc`, as
`rattle/tests/outside` does.

The repo is mounted read-only. Bazel's output, caches and Bazelisk's download all go in the
volume. Set `REPO` to the provenjwt checkout on the server.

```sh
REPO=/path/to/provenjwt
docker run --rm --name pj-bazel \
  --cap-drop ALL --security-opt no-new-privileges \
  --cpus 24 --memory 40g --memory-swap 40g --pids-limit 4096 \
  -v pj-rattle:/work \
  -v "$REPO":/src/provenjwt:ro \
  -w /src/provenjwt \
  -e XDG_CACHE_HOME=/work/cache \
  pj-rattle-builder:1 \
  bazel --output_user_root=/work/bazel-provenjwt build \
    --lockfile_mode=off \
    --experimental_convenience_symlinks=ignore \
    --repository_cache=/work/cache/bazel-repos \
    --local_resources=cpu=24 --local_resources=memory=36000 \
    //...
```

Why these flags:

- `--lockfile_mode=off` and `--experimental_convenience_symlinks=ignore`: Bazel can't write
  `MODULE.bazel.lock` or the `bazel-*` links into a read-only repo.
- `--local_resources`: keeps Bazel within the container's limits. Without it, Bazel sizes its
  jobs to the host. Proof steps reserve a lot of memory.
- `XDG_CACHE_HOME=/work/cache`: the same cache as `build.sh`, so Bazelisk reuses its download of
  Bazel 9.3.1 (`.bazelversion`).
- The first run fetches Bazel modules, so it needs the network.

If Bazel fails to start its sandbox under `--cap-drop ALL`, add
`--spawn_strategy=processwrapper-sandbox`.

## Rattle in another folder

Put this in `user.bazelrc` at the repo root. Git ignores that file.

```
common --override_module=rattle=/path/to/rattle/rattle
```

That flag replaces the path in `MODULE.bazel`. (Not yet tried.) With a read-only mount, add the
flag to the `bazel build` line instead.

## Afterwards

List what is left with `docker ps -a`, `docker volume ls` and `docker images`. Keep `pj-rattle`
while we still need the toolchain.
