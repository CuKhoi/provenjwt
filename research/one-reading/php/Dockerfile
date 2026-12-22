# Build context: research/one-reading. Network is used only here, at build time.
FROM composer:2 AS build
ARG VERSION
WORKDIR /app
RUN composer require --no-interaction --no-progress "firebase/php-jwt:${VERSION}" && composer show

FROM php:8-cli-bookworm
COPY --from=build /app/vendor /app/vendor
COPY php/read.php /app/read.php
ENV TZ=UTC
USER 10001:10001
ENTRYPOINT ["php", "/app/read.php"]
