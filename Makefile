# Qiis Makefile
BINDIR := bin
BINARY := $(BINDIR)/qiis
PKG    := ./cmd/qiis

# Arguments passed to `make run`, e.g.: make run ARGS="--mode deep example.com"
ARGS ?=
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0-dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u +%Y-%m-%d)
LDFLAGS := -s -w \
  -X github.com/rom/qiis/internal/version.Version=$(VERSION) \
  -X github.com/rom/qiis/internal/version.Commit=$(COMMIT) \
  -X github.com/rom/qiis/internal/version.Date=$(DATE)

.PHONY: all build run install test vet fmt cover clean release

all: build

build:
	@mkdir -p $(BINDIR)
	go build -ldflags "$(LDFLAGS)" -o $(BINARY) $(PKG)

# Build then run the binary with ARGS, e.g. make run ARGS="--web"
run: build
	./$(BINARY) $(ARGS)

install:
	go install -ldflags "$(LDFLAGS)" $(PKG)

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

cover:
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

clean:
	rm -rf $(BINDIR) dist/
	rm -f coverage.out

# Cross-compiled release binaries.
release: clean
	mkdir -p dist
	GOOS=linux   GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o dist/qiis-linux-amd64   $(PKG)
	GOOS=linux   GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o dist/qiis-linux-arm64   $(PKG)
	GOOS=darwin  GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o dist/qiis-darwin-amd64  $(PKG)
	GOOS=darwin  GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o dist/qiis-darwin-arm64  $(PKG)
	GOOS=windows GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o dist/qiis-windows-amd64.exe $(PKG)
