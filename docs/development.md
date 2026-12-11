# Development Guide

## Toolchain

- Go 1.27+ (`crypto/mldsa`, `crypto/mlkem`, hybrid TLS in stdlib)
- `templ` (`go install github.com/a-h/templ/cmd/templ@latest`)
- `golangci-lint`, `govulncheck`, `goose` (or chosen migrator)
- Docker/Podman for integration tests (systemd-enabled target image)
- Optional: `air` for hot reload, OpenSSH 10+ client/server for KEX interop tests

Windows notes: GNU make uses `cmd.exe`, so the Makefile sets `CGO_ENABLED` via a target-specific `export` for `build` instead of inline `VAR=cmd`. `make test` uses `-race`, which needs `CGO_ENABLED=1` and a MinGW-w64 GCC on PATH. The `templ` version is pinned in `go.mod` via `tools/tools.go` (`//go:build tools`).

## Makefile targets

| Target | Action |
|---|---|
| `make build` | Build both binaries into `bin/` (static, `CGO_ENABLED=0`, `-trimpath`; `.exe` suffix on Windows) |
| `make generate` | `templ generate`, `go generate ./...` |
| `make test` | `go test -race -count=1 ./...` |
| `make itest` | Integration tests with containers |
| `make kat` | NIST known-answer tests for `internal/pqcrypto` |
| `make fuzz` | Short fuzz run for parsers |
| `make lint` | `golangci-lint run` |
| `make vuln` | `govulncheck ./...` |
| `make sbom` | Generate the module SBOM (`bin/sbom.txt`); the CBOM lives in `docs/post-quantum-cryptography.md` |
| `make release` | Cross-compile, sign (composite), checksum |

## Running locally

```bash
make build
printf 'dev-passphrase\n' > .dev-pass && chmod 0600 .dev-pass
./bin/katya-controller vault init --data ./.dev-data --pass-file .dev-pass --recovery-out .dev-recovery.key
./bin/katya-controller genkey --data ./.dev-data --public-out .dev-controller.pub
./bin/katya-controller serve --data ./.dev-data --listen 127.0.0.1:8443 --pass-file .dev-pass \
  --node-listen 127.0.0.1:8444 --node-pin .dev-node.pub --dev
./bin/katya-node init --identity .dev-node.id --public-out .dev-node.pub
./bin/katya-node run --controller 127.0.0.1:8444 --identity .dev-node.id --controller-pin .dev-controller.pub
docker compose -f deploy/dev/compose.yaml up -d target    # fake server with systemd + sshd
```

`cmd/controller` only parses flags; `internal/controller` holds the `serve` / `vault init` wiring. The passphrase is read from a file, never from a flag or the environment.

`--dev` relaxes TLS cert requirements for localhost only and prints a loud warning. It never disables policy or crypto checks.

## Testing strategy

| Layer | Approach |
|---|---|
| `policy` | Table-driven allow/deny, fuzz, property tests (T3 never allowed) |
| `pqcrypto` | KAT vectors, round-trip, negative tests (wrong ctx, one-of-two signature, unknown alg), interop |
| `planner` | Schema validation, hash determinism, tamper detection |
| `executor` | Fake SSH backend: backup, verify failure → rollback, out-of-plan halt |
| `agent` | Fake LLM with scripted tool calls; injection corpus |
| `proto` | Replay, bad sig, seq regression, size limits |
| `web` | Handler tests, CSRF, authz, CSP headers |
| E2E | Containers: break nginx → detect → plan → approve (fake Telegram) → fix → verify |

## Coding standards

See [AGENTS.md](../AGENTS.md). Highlights: no CGO, no custom crypto, context everywhere, parameterized SQL, redaction on every outbound text, errors wrapped with `%w`.

## Release process

1. Update `CHANGELOG.md`, bump version.
2. CI: lint, tests, KAT, vuln, SBOM/CBOM.
3. Reproducible build (`-trimpath`, pinned toolchain); publish checksums.
4. Sign artifacts with composite release key (offline); attach signatures and public key fingerprint to the release.
5. Tag, publish GitHub release and advisory notes if security-related.

## Dependency policy

Prefer stdlib. Pin versions; review changelogs; run `govulncheck` and license check. No dependency with CGO. Crypto dependencies limited to stdlib, `golang.org/x/crypto`, and (if needed for older toolchains) `filippo.io/mldsa`.

## Documentation

Docs are part of the change. Architecture decisions go in `docs/adr/NNNN-title.md` (context, decision, consequences).
