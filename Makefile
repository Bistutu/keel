.PHONY: build build-linux build-all vet test test-web regression bench doctor run mcp clean

BIN        := dist/keel
VERSION    ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 1.1.2)
COMMIT     ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS    := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildDate=$(BUILD_DATE)

build:
	@mkdir -p dist
	CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="$(LDFLAGS)" -o $(BIN) ./cmd/keel

build-linux:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="$(LDFLAGS)" -o dist/keel-linux-amd64 ./cmd/keel

build-all:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=linux  GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="$(LDFLAGS)" -o dist/keel-linux-amd64 ./cmd/keel
	CGO_ENABLED=0 GOOS=linux  GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags="$(LDFLAGS)" -o dist/keel-linux-arm64 ./cmd/keel
	CGO_ENABLED=0 GOOS=linux  GOARCH=arm GOARM=7 go build -trimpath -buildvcs=false -ldflags="$(LDFLAGS)" -o dist/keel-linux-armv7 ./cmd/keel
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="$(LDFLAGS)" -o dist/keel-darwin-amd64 ./cmd/keel
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags="$(LDFLAGS)" -o dist/keel-darwin-arm64 ./cmd/keel

vet:
	go vet ./...

test:
	go test -race -count=1 ./...

test-web:
	node --test --test-concurrency=1 web/tests/*.test.mjs

regression:
	./scripts/regression.sh

bench:
	go test -run='^$$' -bench=. -benchmem -count=3 ./internal/server/...

doctor: build
	./$(BIN) doctor --data ./data

run: build
	./$(BIN) serve --data ./data --addr 127.0.0.1:8090

mcp: build
	./$(BIN) mcp --data ./data --scope propose_only

clean:
	rm -rf dist
