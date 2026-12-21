# Build context: bench/adapters. Network is used only here, at build time.
FROM python:3.12-slim-bookworm
ARG VERSION
WORKDIR /app
COPY python-jose/requirements.txt /app/requirements.in
RUN test -n "$VERSION" \
 && sed "s/@VERSION@/${VERSION}/" requirements.in > requirements.txt \
 && pip install --no-cache-dir --no-compile -r requirements.txt \
 && python -c "import importlib.metadata as m, sys; v = m.version('python-jose'); print('python-jose', v); sys.exit(v != '${VERSION}')"
COPY _common/pycommon.py python-jose/adapter.py /app/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app TZ=UTC
USER 10001:10001
ENTRYPOINT ["python", "/app/adapter.py"]
