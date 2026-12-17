GO ?= go
NPM ?= npm
BIN_DIR := bin
BINARY := $(BIN_DIR)/pocketd

.PHONY: all build build-web build-server test test-go test-web fuzz install-plugin doctor pair clean

all: build

build-web:
	cd web && $(NPM) ci && $(NPM) run build

build-server:
	mkdir -p $(BIN_DIR)
	cd server && CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o ../$(BINARY) ./cmd/pocketd

build: build-web build-server

test-go:
	cd server && $(GO) test -race -count=1 -cover ./...

test-web:
	cd web && $(NPM) run build && $(NPM) test

test: test-web test-go

fuzz:
	cd server && $(GO) test -fuzz=FuzzParseTranscriptLine -fuzztime=5s ./internal/adapter/app
	cd server && $(GO) test -fuzz=FuzzArtifactPath -fuzztime=5s ./internal/adapter/app

install-plugin: build
	./$(BINARY) install

doctor:
	./$(BINARY) doctor

pair:
	./$(BINARY) pair

clean:
	rm -rf $(BIN_DIR) dist web/dist server/internal/web/dist
