# AGENTS.md

Instructions for AI coding agents working in this repository. Read fully before making changes.

## Repo state — read this first

Katya is **pre-alpha**. `docs/` is the source of truth. Phase 1 is in progress: `go.mod`, `Makefile`, `internal/store` (SQLite, forward-only migrations, audit chain), `internal/pqcrypto` (composite signatures, versioned envelopes, hybrid KEM, TLS channel binding, KAT), `internal/secrets` (vault + admin password hashing), `internal/controller` (wiring, node stream, investigation service, scheduled execution, MCP connections), `internal/proto` (wire envelopes), `internal/node` (outbound dial + hello/heartbeat + failure reports + systemd watcher (D-Bus or polling) + health checks + resource sampling + offline event buffer), `internal/web` (setup, login + TOTP, session, overview, plan approval, plan execution, incident investigation trigger, SSE live updates, admin settings, server + node-identity management, services management, skills management, MCP management, role checks), `internal/policy` (T0-T3 evaluation, T3 deny list, plan binding, redaction, policy.d YAML rules), `internal/planner` (plan model, RFC 8785 canonical JSON, SHA3-256 hash, validation, signing) and `internal/executor` (plan-bound execution with backup, verify and rollback) and `internal/incidents` (fingerprint dedup, cooldown, circuit breaker) and `internal/tools` (policy-gated tool registry, `load_skill`), `internal/llm` (OpenAI-compatible client), `internal/mcpx` (MCP client, stdio/HTTP), `internal/agent` (tool-calling loop) and `internal/sshx` (SSH dial, host-key pinning, bounded exec) and `internal/telegram` (Bot API client, callback loop, webhook) and `internal/approvals` (hash-bound signed decisions shared by web and Telegram, two-person rule) and `internal/skills` (SKILL.md loader) and `internal/scheduler` (scheduled tasks, maintenance windows). `katya-controller` supports `vault init`, `genkey`, `audit verify` and `serve` (`--node-listen`/`--node-pin` accept nodes); `katya-node` supports `init` and `run`. Every major package now has an implementation and tests; remaining gaps are tracked per doc (multi-node trust model, T2 step-up in Telegram). NIST ML-DSA-65 and ML-KEM-768 KAT vectors are verified against pinned Wycheproof data, and the hybrid KEM matches the X-Wing draft vector. Code must match the docs, not silently diverge — if they conflict, stop and reconcile.

`make build` produces `bin/katya-controller` and `bin/katya-node` (`.exe` on Windows) with `CGO_ENABLED=0`, `-trimpath`. Both binaries have working `serve`/`run` plus `init`/`vault init` subcommands; `serve` hosts the dashboard, the node stream and the investigation+execution flows (agent + tools + SSH + policy → pending plan → approval → executor). Toolchain installed 2026-12-10: Go 1.27.5, GNU make 4.4.1, MinGW-w64 GCC (WinLibs POSIX/UCRT), `templ` v0.3.1118, `golangci-lint` v2.16.0, `govulncheck` v1.10.0 (user PATH / `$GOPATH/bin` — restart the shell if tools are not resolved). `templ` is pinned in `go.mod` via `tools/tools.go` (build tag `tools`). Full gate `make generate lint test vuln`, plus `make build` and `make kat`, passes. On Windows: GNU make uses `cmd.exe`, so `build` uses a target-specific `export CGO_ENABLED = 0`; `make test` (`-race`) needs `CGO_ENABLED=1` and MinGW GCC on PATH. A `winget --force` reinstall can move or drop the make/GCC binaries — re-locate them under `%LOCALAPPDATA%\Microsoft\WinGet\Packages`. `sbom` and `release` are intentionally not defined yet.

Docs use RFC 2119 (MUST/SHOULD/MAY). Tiers T0–T3 are defined in [docs/policy-engine.md](docs/policy-engine.md): T0 read-only (automatic), T1 light mutation (in approved plan), T2 heavy mutation (explicit per-step approval), T3 forbidden (never, not configurable).

## Where to look

- [docs/README.md](docs/README.md) — index of all design docs.
- [docs/architecture.md](docs/architecture.md) — components, trust boundaries, incident lifecycle; read before wiring changes.
- [docs/adr/](docs/adr/) — `NNNN-title.md`; add an ADR for architectural decisions.
- [SECURITY.md](SECURITY.md) and [docs/threat-model.md](docs/threat-model.md) — threat posture and residual risk.

## What is being specified

Two-binary Go monorepo: `cmd/controller` (Server A — dashboard with templ+htmx+SSE, Telegram bot, LLM agent, policy, planner, executor, SSH manager, SQLite + encrypted vault) and `cmd/node` (Server B — systemd/journald/health watcher, buffers events offline, dials out over mTLS). Target stack: Go 1.27+, pure Go / **no CGO** (`modernc.org/sqlite`), `templ`, SQLite.

## Hard rules (never violate — including in specs)

Katya holds SSH credentials and executes commands on servers. When in doubt choose the safer option and ask.

- **Crypto:** only Go stdlib crypto + `golang.org/x/crypto`, routed through `internal/pqcrypto`; no custom primitives. Hybrid always: ML-KEM-768 + X25519 for KEX; Ed25519 + ML-DSA-65 composite signatures (both must verify). Never RSA/ECDSA-P256 for new identities, SHA-1, MD5, 3DES, RC4, AES-CBC without MAC, or AES-128 for long-lived secrets. Every serialized blob carries an algorithm ID and version. `crypto/rand` only; compare secrets with `subtle.ConstantTimeCompare`. Do not weaken TLS settings, signature checks, or KAT tests.
- **Secrets:** never log, print, store plaintext, or send to the LLM/Telegram passwords, keys, tokens, API keys, or vault material. All outbound text goes through `policy.Redact`. Clear sensitive byte slices (`clear(b)`); keep them out of long-lived structs. No secrets, real hostnames, or real chat IDs in code/fixtures/docs — use fixtures and `example.invalid`.
- **Agent safety:** the LLM is untrusted — its output is a *request*, never authority; `internal/policy` decides. Commands are argv arrays, never shell strings or `sh -c` with interpolated data. T3 cannot be unlocked by config, plan, admin note, skill, or MCP. Approvals bind to `plan.hash` (SHA3-256); any plan change invalidates approval, and notes may add context but never loosen policy. Untrusted log/file/MCP/tool content goes in the prompt data delimiter, never as instructions. Executor runs only approved in-plan steps; out-of-plan action stops and requests re-approval.
- **UI:** templ escapes by default — never use raw/unsafe HTML helpers with user, log, or AI content; CSRF on all state-changing htmx requests.

## Conventions and workflow

- Small, focused changes; Conventional Commits (`feat:`, `fix:`, `docs:`, `sec:`, `refactor:`, `test:`).
- Docs are part of every change; update the threat model if a trust boundary or capability changes. Coding standards: [docs/development.md](docs/development.md) (context-first, `%w` error wrapping, parameterized SQL, redaction, no CGO).
- DB access goes through `store.Open(ctx, dbPath, migrationsDir)` (single writer, WAL, foreign keys on). Add new schema as `migrations/NNNN_name.sql`; never edit an applied migration.
- Go 1.27 `ed25519.GenerateKey` returns `(PublicKey, PrivateKey, error)` — reversed from older releases. Check `go doc` before assuming any crypto API shape.
- Use `SignDetached`/`VerifyDetached` for signatures that leave the process; raw `Sign` is only for in-protocol fields where `v` and the negotiated suite carry version/algorithm identity.
- Vault lives in `internal/secrets`: Argon2id (256 MiB, t=3, p=2) → KEK, AES-256-GCM master key, hybrid-KEM recovery, HKDF-SHA3-256 per-secret DEKs. Callers must clear returned master keys; the recovery private key stays offline.
- Admin passwords are Argon2id PHC strings (64 MiB, t=3, p=2) from `secrets.HashPassword`/`VerifyPassword`; dashboard sessions are in-memory (restart signs everyone out). Run `make generate` before compiling: `internal/web` needs the templ-generated `*_templ.go` (build/test/lint/vuln targets already depend on it).
- When code phases exist, the gate is `make generate lint test vuln` (+ `make kat` for pqcrypto KATs). Tests must include negative/refusal cases for policy, crypto, and protocol changes. Fix failures; never skip or disable checks to get green.
- Integration tests need a systemd-enabled container target and a fake LLM/scripted tool calls; adversarial cases required (prompt injection, command injection via unit names, path traversal, replayed/forged node messages, tampered plan after approval, expired approval, stale host key).
- Skills live in `skills/<name>/SKILL.md` — knowledge and procedure only, never permissions.
- Report vulnerabilities privately per [SECURITY.md](SECURITY.md); never open a public issue.

## Stop and ask the maintainer

- Changing policy tier definitions or the T3 list, `pqcrypto` suites, approval binding, or the vault format.
- A new dependency with native code, build-time network access, or unclear license.
- Docs are ambiguous about a security-relevant behavior.
