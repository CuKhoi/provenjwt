# Build context: research/one-reading. Network is used only here, at build time.
FROM ruby:3-slim-bookworm
ARG VERSION
RUN gem install --no-document jwt -v "${VERSION}" && gem list | grep -E '^(jwt|json|base64) ' && ruby -v
COPY ruby/read.rb /app/read.rb
ENV TZ=UTC
USER 10001:10001
ENTRYPOINT ["ruby", "/app/read.rb"]
