# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder
WORKDIR /src

RUN apk add --no-cache ca-certificates tzdata

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG TARGETVARIANT=
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY web ./web

RUN --mount=type=cache,target=/root/.cache/go-build \
    set -eu; \
    GOARM_VAL=""; \
    if [ "${TARGETARCH}" = "arm" ] && [ -n "${TARGETVARIANT}" ]; then \
      GOARM_VAL="${TARGETVARIANT#v}"; \
    fi; \
    CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" GOARM="${GOARM_VAL}" \
      go build -trimpath -buildvcs=false \
      -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE}" \
      -o /out/keel ./cmd/keel; \
    mkdir -p /out/etc /out/data; \
    printf 'keel:x:10001:10001:Keel:/data:/sbin/nologin\n' > /out/etc/passwd; \
    printf 'keel:x:10001:\n' > /out/etc/group; \
    chown 10001:10001 /out/data; \
    chmod 0750 /out/data

# Optional ultra-minimal target: docker build --target runtime-minimal .
FROM scratch AS runtime-minimal

ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

LABEL org.opencontainers.image.title="Keel (minimal)" \
      org.opencontainers.image.description="Transparent, reversible, agent-ready server control plane — minimal scratch image" \
      org.opencontainers.image.url="https://bistutu.github.io/keel/" \
      org.opencontainers.image.documentation="https://bistutu.github.io/keel/docs.html" \
      org.opencontainers.image.source="https://github.com/Bistutu/keel" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${BUILD_DATE}"

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=builder /out/etc/passwd /etc/passwd
COPY --from=builder /out/etc/group /etc/group
COPY --from=builder --chown=10001:10001 /out/data /data
COPY --from=builder /out/keel /usr/local/bin/keel

ENV KEEL_DATA_DIR=/data \
    KEEL_BIND_ADDR=0.0.0.0:8090 \
    HOME=/data

USER 10001:10001
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8090
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/keel", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/keel"]
CMD ["serve"]

# Default runtime target (Alpine with ca-certificates, tzdata, and git for Config-as-Source sync).
FROM alpine:3.25 AS runtime-alpine

ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

LABEL org.opencontainers.image.title="Keel" \
      org.opencontainers.image.description="Transparent, reversible, agent-ready server control plane — single static Go binary, Config-as-Source, MCP approval flow" \
      org.opencontainers.image.url="https://bistutu.github.io/keel/" \
      org.opencontainers.image.documentation="https://bistutu.github.io/keel/docs.html" \
      org.opencontainers.image.source="https://github.com/Bistutu/keel" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${BUILD_DATE}"

RUN apk add --no-cache ca-certificates tzdata git \
    && addgroup -g 10001 -S keel \
    && adduser -D -H -h /data -u 10001 -G keel -s /sbin/nologin keel \
    && mkdir -p /data \
    && chown 10001:10001 /data \
    && chmod 0750 /data

COPY --from=builder /out/keel /usr/local/bin/keel

ENV KEEL_DATA_DIR=/data \
    KEEL_BIND_ADDR=0.0.0.0:8090 \
    HOME=/data

USER 10001:10001
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8090
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/keel", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/keel"]
CMD ["serve"]
