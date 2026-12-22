# Build context: research/one-reading. Network is used only here, at build time.
FROM python:3.13-slim-bookworm
ARG PYJWT
ARG JOSE
ARG AUTHLIB
RUN pip install --no-cache-dir --no-compile "PyJWT==${PYJWT}" "python-jose==${JOSE}" "Authlib==${AUTHLIB}" \
 && pip freeze | grep -iE '^(pyjwt|python-jose|authlib|ecdsa|rsa|cryptography)=='
COPY python/read.py /app/read.py
ENV PYTHONDONTWRITEBYTECODE=1 TZ=UTC
USER 10001:10001
ENTRYPOINT ["python", "/app/read.py"]
