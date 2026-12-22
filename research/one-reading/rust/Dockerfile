# Build context: research/one-reading. Network is used only here, at build time.
FROM rust:1-slim-bookworm AS build
ARG VERSION
WORKDIR /src
ENV CARGO_BUILD_JOBS=4
COPY rust/Cargo.toml /src/Cargo.toml.in
COPY rust/src /src/src
RUN test -n "$VERSION" \
 && sed "s/@VERSION@/${VERSION}/" Cargo.toml.in > Cargo.toml \
 && cargo build --release \
 && cargo pkgid jsonwebtoken && cargo pkgid serde_json && rustc --version

FROM debian:bookworm-slim
COPY --from=build /src/target/release/pj-read /read
ENV TZ=UTC
USER 10001:10001
ENTRYPOINT ["/read"]
