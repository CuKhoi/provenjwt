# Build context: bench/adapters. Network is used only here, at build time.
FROM node:22-bookworm-slim
ARG VERSION
WORKDIR /app
COPY node-jsonwebtoken/package.json /app/package.json.in
RUN test -n "$VERSION" \
 && sed "s/@VERSION@/${VERSION}/" package.json.in > package.json \
 && npm install --omit=dev --ignore-scripts --no-audit --no-fund \
 && node -e "const v = require('/app/node_modules/jsonwebtoken/package.json').version; console.log('jsonwebtoken', v); process.exit(v === '${VERSION}' ? 0 : 1)"
COPY _common/common.mjs node-jsonwebtoken/adapter.mjs /app/
ENV TZ=UTC
USER 10001:10001
ENTRYPOINT ["node", "/app/adapter.mjs"]
