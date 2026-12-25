.PHONY: build build-linux build-all dist-release vet lint vulncheck test test-web test-sim test-e2e cover regression bench bench-smoke docs-sync docs-check docker-build release-check doctor run mcp clean

BIN               := dist/keel
VERSION           ?= $(shell (git describe --tags --always --dirty 2>/dev/null || echo 1.3.0) | sed 's/^v//')
COMMIT            ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
SOURCE_DATE_EPOCH ?= $(shell git show -s --format=%ct HEAD 2>/dev/null || date -u +%s)
BUILD_DATE        ?= $(shell date -u -d "@$(SOURCE_DATE_EPOCH)" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -r "$(SOURCE_DATE_EPOCH)" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS           := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildDate=$(BUILD_DATE)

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

dist-release:
	@set -eu; \
	rm -rf release-dist; \
	mkdir -p release-dist release-dist/.stage; \
	for target in "linux/amd64/" "linux/arm64/" "linux/arm/7" "darwin/amd64/" "darwin/arm64/"; do \
	  GOOS=$$(printf '%s' "$$target" | cut -d/ -f1); \
	  GOARCH=$$(printf '%s' "$$target" | cut -d/ -f2); \
	  GOARM=$$(printf '%s' "$$target" | cut -d/ -f3); \
	  SUFFIX="$${GOOS}-$${GOARCH}"; \
	  if [ "$$GOARCH" = "arm" ] && [ -n "$$GOARM" ]; then SUFFIX="$${GOOS}-armv$${GOARM}"; fi; \
	  BIN_OUT="release-dist/keel-$${SUFFIX}"; \
	  echo "Building $${BIN_OUT} ($(VERSION), $(COMMIT), $(BUILD_DATE))..."; \
	  CGO_ENABLED=0 GOOS="$$GOOS" GOARCH="$$GOARCH" GOARM="$$GOARM" \
	    go build -trimpath -buildvcs=false -ldflags="$(LDFLAGS)" -o "$$BIN_OUT" ./cmd/keel; \
	  PKG_DIR="release-dist/.stage/keel_$(VERSION)_$${SUFFIX}"; \
	  mkdir -p "$$PKG_DIR"; \
	  cp "$$BIN_OUT" "$$PKG_DIR/keel"; \
	  cp LICENSE README.md "$$PKG_DIR/"; \
	  if tar --version 2>/dev/null | grep -qi gnu; then \
	    tar -C release-dist/.stage --sort=name --mtime="@$(SOURCE_DATE_EPOCH)" --owner=0 --group=0 --numeric-owner -cf - "keel_$(VERSION)_$${SUFFIX}" | gzip -n -9 > "release-dist/keel_$(VERSION)_$${SUFFIX}.tar.gz"; \
	  else \
	    tar -C release-dist/.stage -cf - "keel_$(VERSION)_$${SUFFIX}" | gzip -n -9 > "release-dist/keel_$(VERSION)_$${SUFFIX}.tar.gz"; \
	  fi; \
	done; \
	rm -rf release-dist/.stage; \
	(cd release-dist && LC_ALL=C sha256sum keel-* keel_* | LC_ALL=C sort -k2 > SHA256SUMS.txt); \
	ls -lh release-dist/

vet:
	go vet ./...

lint: vet docs-check
	@UNFMT="$$(gofmt -l .)"; \
	if [ -n "$$UNFMT" ]; then echo "Unformatted Go files:"; echo "$$UNFMT"; exit 1; fi
	@MODULES="$$(go list -m all)"; \
	if [ "$$MODULES" != "github.com/Bistutu/keel" ]; then echo "Unexpected Go modules: $$MODULES"; exit 1; fi
	sh -n scripts/install.sh
	bash -n scripts/regression.sh
	@if command -v shellcheck >/dev/null 2>&1; then \
	  shellcheck -S warning scripts/install.sh scripts/regression.sh; \
	else \
	  echo "NOTE: shellcheck not installed; skipping shellcheck"; \
	fi

vulncheck:
	@if command -v govulncheck >/dev/null 2>&1; then \
	  govulncheck ./...; \
	else \
	  echo "govulncheck not installed. Install with: go install golang.org/x/vuln/cmd/govulncheck@v1.1.4" >&2; \
	  exit 1; \
	fi

test:
	go test -race -count=1 ./...

test-web:
	node --test --test-concurrency=1 web/tests/*.test.mjs

test-sim:
	@if [ -d internal/testsim ]; then \
	  go test -race -count=1 ./internal/testsim/...; \
	else \
	  echo "internal/testsim not present yet; running full Go test suite"; \
	  go test -race -count=1 ./...; \
	fi

test-e2e: regression
	@if [ -x scripts/e2e.sh ]; then ./scripts/e2e.sh; fi

cover:
	@mkdir -p dist
	go test -race -count=1 -coverprofile=dist/coverage.out ./...
	go tool cover -func=dist/coverage.out | tail -n 25

regression:
	./scripts/regression.sh

bench:
	go test -run='^$$' -bench=. -benchmem -count=3 ./internal/...

bench-smoke:
	go test -run='^$$' -bench=. -benchtime=1x ./...

docs-sync:
	python3 scripts/sync-site-docs.py --strict

docs-check:
	python3 scripts/sync-site-docs.py --check --strict

docker-build:
	docker build --target runtime-alpine \
	  --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg BUILD_DATE=$(BUILD_DATE) \
	  -t keel:$(VERSION) .
	docker build --target runtime-minimal \
	  --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg BUILD_DATE=$(BUILD_DATE) \
	  -t keel:$(VERSION)-minimal .

release-check: lint regression bench-smoke
	@set -eu; \
	CLEAN_VER="$(VERSION)"; \
	MAIN_VER=$$(sed -n 's/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' cmd/keel/main.go | head -n 1); \
	echo "Checking release readiness (VERSION=$${CLEAN_VER}, cmd/keel/main.go=$${MAIN_VER})..."; \
	if [ "$${CLEAN_VER}" != "$${MAIN_VER}" ]; then \
	  echo "FAIL: VERSION ($${CLEAN_VER}) != cmd/keel/main.go version ($${MAIN_VER})" >&2; \
	  exit 1; \
	fi; \
	if ! grep -Eq "^## \[?$${CLEAN_VER}\]?([[:space:]]|$$)" CHANGELOG.md; then \
	  echo "FAIL: CHANGELOG.md missing section header for $${CLEAN_VER}" >&2; \
	  exit 1; \
	fi; \
	echo "OK: release-check passed for v$${CLEAN_VER}"

doctor: build
	./$(BIN) doctor --data ./data

run: build
	./$(BIN) serve --data ./data --addr 127.0.0.1:8090

mcp: build
	./$(BIN) mcp --data ./data --scope propose_only

clean:
	rm -rf dist release-dist
