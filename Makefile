.PHONY: build build-linux test test-web vet run mcp clean

BIN := dist/keel

build:
	@mkdir -p dist
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BIN) ./cmd/keel

build-linux:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/keel-linux-amd64 ./cmd/keel

vet:
	go vet ./...

test:
	go test -race -count=1 ./...

test-web:
	node --test web/tests/*.test.mjs

run: build
	./$(BIN) serve --data ./data --addr 127.0.0.1:8090

mcp: build
	./$(BIN) mcp --data ./data --scope propose_only

clean:
	rm -rf dist
