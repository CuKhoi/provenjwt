# Build context: research/one-reading. Network is used only here, at build time.
FROM golang:1-bookworm AS build
ARG VERSION
WORKDIR /src
COPY go/main.go .
RUN go mod init pjread && go get "github.com/golang-jwt/jwt/v5@v${VERSION}" \
 && go list -m all && go version \
 && CGO_ENABLED=0 GOFLAGS=-p=4 go build -o /read .

FROM debian:bookworm-slim
COPY --from=build /read /read
ENV TZ=UTC
USER 10001:10001
ENTRYPOINT ["/read"]
