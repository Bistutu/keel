# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.23-alpine AS builder
WORKDIR /src

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG TARGETARM=
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY web ./web

RUN CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" GOARM="${TARGETARM}" \
    go build -trimpath -buildvcs=false \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE}" \
    -o /out/keel ./cmd/keel

# Optional ultra-minimal target: docker build --target runtime-minimal .
FROM scratch AS runtime-minimal
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/keel /keel
VOLUME ["/data"]
EXPOSE 8090
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD ["/keel", "healthcheck", "--addr", "http://127.0.0.1:8090"]
ENTRYPOINT ["/keel", "serve", "--data", "/data", "--addr", "0.0.0.0:8090"]

# Default runtime target (Alpine with ca-certificates, tzdata, and git for Config-as-Source sync).
FROM alpine:3.21 AS runtime-alpine
RUN apk add --no-cache ca-certificates tzdata git \
    && adduser -D -H -u 10001 -s /sbin/nologin keel \
    && mkdir -p /data \
    && chown 10001:10001 /data

COPY --from=builder /out/keel /usr/local/bin/keel

USER 10001:10001
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8090
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD ["/usr/local/bin/keel", "healthcheck", "--addr", "http://127.0.0.1:8090"]
ENTRYPOINT ["/usr/local/bin/keel", "serve", "--data", "/data", "--addr", "0.0.0.0:8090"]
