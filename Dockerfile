FROM golang:1.23-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY web ./web
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/keel ./cmd/keel

FROM alpine:3.21
RUN adduser -D -u 10001 keel && mkdir -p /data && chown keel:keel /data
COPY --from=builder /out/keel /usr/local/bin/keel
USER keel
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8090/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/keel", "serve", "--data", "/data", "--addr", "0.0.0.0:8090"]
