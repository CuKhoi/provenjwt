# Build context: bench/adapters. The binary isn't built here, since that needs the Rattle toolchain:
#   bazel build //tests/corpus && cp bazel-bin/tests/corpus/corpus bench/adapters/provenjwt/verify-one
FROM python:3.12-slim-bookworm
ARG VERSION
COPY _common/pycommon.py provenjwt/adapter.py /app/
COPY --chmod=755 provenjwt/verify-one /app/verify-one
RUN test -n "$VERSION"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app TZ=UTC
USER 10001:10001
ENTRYPOINT ["python", "/app/adapter.py"]
