# Phase 1 skeleton. Targets mirror docs/development.md.
GO ?= go
BIN := bin
EXE := $(if $(filter windows,$(shell $(GO) env GOOS)),.exe,)

.PHONY: build generate test itest kat fuzz lint vuln sbom clean

# These targets compile or analyze the templ-generated sources, so generate
# must run first (it is cheap and idempotent).
build test lint vuln: generate

# GNU make on Windows uses cmd.exe, so inline VAR=cmd does not work.
# A target-specific export sets CGO_ENABLED in the recipe environment on all shells.
build: export CGO_ENABLED = 0
build:
	$(GO) build -trimpath -o $(BIN)/katya-controller$(EXE) ./cmd/controller
	$(GO) build -trimpath -o $(BIN)/katya-node$(EXE) ./cmd/node

generate:
	templ generate
	$(GO) generate ./...

test:
	$(GO) test -race -count=1 ./...

itest:
	$(GO) test -tags=integration -count=1 ./...

kat:
	$(GO) test -run 'KAT|KnownAnswer' -count=1 ./internal/pqcrypto

fuzz:
	$(GO) test -fuzz=Fuzz -fuzztime=10s ./internal/pqcrypto

lint:
	golangci-lint run

vuln:
	govulncheck ./...

# Module-level SBOM. The cryptographic inventory (CBOM) is docs/post-quantum-cryptography.md.
# Depends on build so bin/ exists (Windows cmd has no `mkdir -p`).
sbom: build
	$(GO) version > $(BIN)/sbom.txt
	$(GO) list -m all >> $(BIN)/sbom.txt
	@echo "SBOM written to $(BIN)/sbom.txt"

clean:
	$(GO) clean ./...
