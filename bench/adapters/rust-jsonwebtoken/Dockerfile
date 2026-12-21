# Build context: bench/adapters. Network is used only here, at build time.
FROM rust:1.88-slim-bookworm AS build
ARG VERSION
WORKDIR /src
# The build host is shared: keep cargo to a few cores.
ENV CARGO_BUILD_JOBS=4
COPY rust-jsonwebtoken/Cargo.toml /src/Cargo.toml.in
COPY rust-jsonwebtoken/src /src/src
RUN test -n "$VERSION" \
 && sed "s/@VERSION@/${VERSION}/" Cargo.toml.in > Cargo.toml \
 && cargo build --release \
 && cargo pkgid jsonwebtoken | grep -q "@${VERSION}$"

FROM debian:bookworm-slim
COPY --from=build /src/target/release/adapter /usr/local/bin/adapter
ENV TZ=UTC
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/adapter"]
