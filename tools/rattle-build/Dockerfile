# Toolchain image for building Rattle from source (anthropics/rattle).
# Ubuntu 24.04 gives GNU coreutils and bash >= 4.4, which bootstrap.sh needs.
FROM ubuntu:24.04

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      build-essential ca-certificates curl git musl-tools python3 unzip zip \
 && rm -rf /var/lib/apt/lists/*

# Bazelisk from the official bazelbuild release, installed as `bazel`.
ARG BAZELISK_VERSION=v1.25.0
RUN curl -fsSL -o /usr/local/bin/bazel \
      "https://github.com/bazelbuild/bazelisk/releases/download/${BAZELISK_VERSION}/bazelisk-linux-amd64" \
 && chmod 0755 /usr/local/bin/bazel

RUN useradd --create-home --uid 10001 builder && mkdir /work && chown builder /work
COPY --chmod=0755 build.sh /usr/local/bin/build.sh
USER builder
ENV HOME=/home/builder PATH=/home/builder/.cargo/bin:$PATH
# The Rust toolchain itself comes from antt/rust-toolchain.toml at build time.
RUN curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
WORKDIR /work
