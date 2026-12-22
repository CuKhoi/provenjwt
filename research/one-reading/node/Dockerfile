# Build context: research/one-reading. Network is used only here, at build time.
FROM node:22-bookworm-slim
ARG JSONWEBTOKEN
ARG JOSE
WORKDIR /app
RUN echo '{"private":true}' > package.json \
 && npm install --omit=dev --ignore-scripts --no-audit --no-fund "jsonwebtoken@${JSONWEBTOKEN}" "jose@${JOSE}" \
 && npm ls --depth=0
COPY node/read.mjs /app/read.mjs
ENV TZ=UTC
USER 10001:10001
ENTRYPOINT ["node", "/app/read.mjs"]
