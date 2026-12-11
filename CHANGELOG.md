# Changelog

All notable changes are documented here. Format: [Keep a Changelog](https://keepachangelog.com/), versioning: SemVer.

## [Unreleased]

### Added
- Initial specification and documentation set (architecture, post-quantum cryptography, threat model, policy engine, SSH access, protocol, database, agent/skills/MCP, Telegram, dashboard, deployment, roadmap).
- `README.md`, `AGENTS.md`, `SECURITY.md`, `CONTRIBUTING.md`.
- Phase 1 scaffolding: `go.mod`, `Makefile`, placeholder `cmd/controller` and `cmd/node` binaries, and stub packages under `internal/`.
- `templ` v0.3.1118 pinned in `go.mod` via `tools/tools.go`; Makefile made Windows-compatible (`cmd.exe` cannot parse inline `VAR=cmd`).
- `internal/store`: SQLite open (WAL, single writer, foreign keys on) plus forward-only idempotent migrations in `migrations/`, with unit tests.
- `internal/pqcrypto`: composite Ed25519 + ML-DSA-65 signatures with domain separation, versioned algorithm-tagged AES-256-GCM envelopes, detached signature serialization, hybrid ML-KEM-768 + X25519 KEM, RFC 8032 KAT and negative tests.
- `internal/secrets`: vault with Argon2id (256 MiB, t=3, p=2), AES-256-GCM master key, hybrid-KEM recovery and HKDF-SHA3-256 per-secret DEKs; `golang.org/x/crypto` v0.61.0 pinned.
- `internal/pqcrypto`: TLS 1.3 `X25519MLKEM768` transport config and application-layer composite channel binding over the TLS exporter value.
- `make kat` now runs pinned Wycheproof/NIST vectors (80 ML-DSA-65 sign, 206 verify, 100 ML-KEM-768 keygen) plus the RFC 8032 Ed25519 vector; `github.com/c2sp/wycheproof` pinned in `tools/tools.go`.
- `internal/proto` wire envelopes and `internal/node`: `katya-node init` generates identity, `katya-node run` dials out with TLS channel binding and sends hello/heartbeat frames.
- Controller node stream: `katya-controller genkey` creates the controller identity and `serve --node-listen --node-pin` accepts authenticated nodes; `/healthz` reports `nodes_seen` and `heartbeat_fresh`.
- `internal/web`: setup wizard, Argon2id admin login, session cookies, CSRF and Origin checks, login rate limiting, overview page; `secrets.HashPassword`/`VerifyPassword`.
- `internal/policy`: T0-T3 evaluation with hard-coded T3 deny list, default deny, argv-only validation, unit-name regex, investigate/build mode checks, plan hash/expiry binding, T2 step approval, kill switch and dry-run, plus adversarial and property tests.
- `internal/planner`: Plan model, RFC 8785 canonical JSON, SHA3-256 plan hash, validation re-classified through policy, and `katya/plan/v1` composite signing.
- `internal/executor`: runs approved plans step by step (policy re-check, backup, run, verify), halts outside the plan, and rolls back completed steps in reverse on failure.
- `internal/incidents`: SHA3-256 fingerprinting with NUL-separated fields, cooldown-based dedup/merge, and a per-unit circuit breaker with admin reset.
- `internal/tools`: policy-gated tool registry (strict argument decoding, flag-injection rejection, control tools that never execute) with a fake executor in tests.
- `internal/llm` OpenAI-compatible Chat Completions client with tool calling, timeouts and response size limits; `internal/agent` loop that routes tool calls through policy, feeds refusals back to the model, and stops on plan/question/report or the step budget.
- `policy.Redact`: fail-closed redaction of private-key blocks, credential assignments, auth headers, JWTs, cloud keys, URL credentials, env-style secrets, high-entropy tokens and known vault values; the agent redacts tool output before sending it back to the model.
- `internal/sshx`: SSH dialing with host-key pinning and TOFU confirmation, PQ KEX preference, AEAD-only ciphers, keepalive, context-bounded command execution with output caps, and POSIX argv quoting; tested against an in-process SSH server.
- Dashboard plan approval: pending list, plan detail, approve/reject with note. Approvals re-verify the SHA3-256 body hash, refuse expired or tampered plans, and store a controller-signed `katya/approval/v1` record.
- Investigation flow wired end to end: the incidents page triggers the agent over SSH (vault-decrypted LLM and SSH credentials), and a validated, signed plan is stored as pending. `sshx.RunAction` maps policy actions to target argv.
- Execution flow: approved plans can be executed from the dashboard. The executor is driven by an SSH runner with in-memory file backups and rollback, and each run is recorded in `executions`. File content is part of `planner.Command`, while `policy.Action.Content` stays out of the canonical action.
- Detection pipeline: the node sends `incident` messages from a pluggable watcher; the controller resolves the node identity, ignores unmonitored units, merges within a 10-minute cooldown and stores redacted events. `pqcrypto.IdentityFingerprint` is shared by node and controller.
- TOTP second factor for admin login and enrollment, using HMAC-SHA256 (SHA-1 is forbidden by project policy) with a ±1 step window; the secret is sealed with the vault key and is never stored in plaintext.
- `internal/telegram`: minimal Bot API client (sendMessage with inline keyboards, answerCallbackQuery, getUpdates long polling), callback parsing and an allowlisted dispatch loop, tested against a fake Bot API server.
- `internal/approvals`: shared hash-bound approval/decision recording with a signed `katya/approval/v1` record; web and Telegram now use the same code path, and `serve` starts Telegram polling when a token and chat IDs are configured.
- Pending plans are pushed to every allowlisted Telegram chat with Approve/Reject/Ask buttons; notification failures are logged and never fail the investigation.
- `internal/skills`: strict SKILL.md loader (frontmatter subset, name/directory match, symlink-escape and size checks) with progressive-disclosure listing and reference files.
- `internal/scheduler`: DB-backed scheduled tasks (claim-before-run so nothing executes twice, failure marking) and daily maintenance windows including overnight ranges.
- Admin policy rules from `policy.d/*.yaml` (`gopkg.in/yaml.v3` v3.0.1, pure Go): strict schema, T3 forbidden, argv `{unit}` placeholders, tool path globs and byte caps; loaded by `serve --policy-dir` into the shared policy engine.
- Systemd watcher: `katya-node run --watch [--units ...]` polls failed services with `systemctl` and reads their journal, normalizing signatures (timestamps, hex, numbers) before reporting; the command runner is injectable for tests.
- Dashboard SSE live updates: `GET /events` streams allowlisted topics with in-memory buffering and `Last-Event-ID` resume; plan changes publish updates and `static/live.js` reloads the page.
- `internal/mcpx`: MCP client over stdio and streamable HTTP (JSON/SSE, session IDs, bearer auth); MCP tools are exposed as `mcp.<server>.<tool>` through the tool registry with policy tier mapping (default T1, never T3) and a 64 KiB argument cap.
- htmx 2.0.11 (0BSD, vendored with a recorded SHA-256): the plans table refreshes through `GET /fragments/plans` with `hx-trigger`, and SSE updates swap the fragment instead of reloading. `allowEval` is off for CSP compatibility.
- Dashboard theme ported to plain CSS from the maintainer's Tailwind v4 source: design tokens, dark variant (auto from `prefers-color-scheme`) and keyframes preserved, with component styles for the existing pages and no Node build step.
- Responsive dashboard layout: app shell with top navigation, centred auth cards, statistic grid, scrollable tables, button variants and a 640 px mobile breakpoint.
- Admin settings page: saves the LLM base URL/model/API key and Telegram bot token encrypted with the vault key, and the admin chat ID. Secrets are write-only (only a configured hint is shown) and empty fields keep stored values. `secrets.SettingID`/`SettingAAD`/`SecretID`/`SecretAAD` are now shared by web and controller.
- Servers page: list, add (validated host/port/auth/sudo/access mode and pinned `SHA256:` host key) and delete. SSH credentials are sealed in the vault; deletion removes the server and its secret.
- Skills page: lists runbooks from `--skills-dir` and toggles them in the database (enabled by default); the nav gains Skills.
- `load_skill` tool: the agent can load an enabled skill's body and reference files; disabled skills are refused and local tool results are fed back to the model without touching the executor.
- Audit chain: `store.AppendAudit`/`VerifyAudit` with NUL-separated SHA3-256 hashes, append-only triggers (migration 0002) and `katya-controller audit verify`. Admin creation, web logins, plan creation, approvals and executions write audit entries.
- Circuit breaker wired into execution: a rolled-back or failed run records a failure for the unit, later executions are refused while it is open, and a reset resumes them.
- `deploy/`: hardened systemd units for controller and node plus `install.sh` (build, user, directories, unit installation).
- Scheduler loop in `serve`: due `schedules` rows run their plan in the background and are marked done/failed.
- Role enforcement in the dashboard: `viewer` read-only, `operator` may investigate/approve/execute, `owner` may change configuration.
- MCP management page: list, add (stdio/http target plus optional sealed bearer token), toggle and delete MCP servers.
- T2 step-up at execution: a plan with T2 steps needs an authenticator code (when TOTP is enabled) or an explicit checkbox, and the confirmed step numbers are passed to the executor.
- MCP servers are connected at `serve` startup: enabled rows are initialized, their tools registered for investigations, per-tool tiers read from `tool_tiers_json`, and connections closed on shutdown. stdio servers get an allowlisted environment.
- Node health checks (HTTP status, TCP dial, command) with a `health_fail` failure conversion, and a resource sampler (root disk, memory, load) with threshold-based failures.
- `make sbom` writes the Go toolchain version and full module list to `bin/sbom.txt`.
- Disk-backed offline event buffer for the node (bounded by count/bytes, oldest dropped, drain-only-after-send).
- Telegram webhook mode: `SetWebhook`/`DeleteWebhook`, update parsing and `POST /telegram/webhook` with constant-time secret-token verification (used when `telegram.webhook_secret` is configured instead of polling).
- Live node status via SSE: the node stream publishes connected/heartbeat/disconnected events on the `server:<id>` topic that the dashboard already streams.
- Two-person rule for T2 approvals (`approval.two_person` in Settings): the plan stays pending until two distinct admins approve, enforced in the shared approvals code for web and Telegram. The settings page gains the toggle.
- Node resilience: `katya-node run` reconnects with exponential backoff, buffers unsent incidents to disk when `--buffer-dir` is set, and replays them in order after reconnecting.
- Services page (add unit per server, toggle monitoring, delete when incident-free) and node-identity linking on the servers page. The controller records a connecting node's pinned identity so an admin can link it to a server.
- Hybrid KEM combiner now matches X-Wing exactly (`ss_M || ss_X || ct_X || pk_X || label`) and is verified against the draft's test vector; health checks and the resource sampler are wired into `katya-node run` via `--health-file`, `--disk-limit`, `--mem-limit` and `--load-limit`.
- D-Bus systemd watcher (`github.com/godbus/dbus/v5` v5.2.4) with unit-path decoding and PropertiesChanged parsing, selectable as the watcher source with the `systemctl` poller as fallback. An opt-in live test (`KATYA_DBUS_LIVE=1`) connects to a real system bus.
- Live SSH terminal: `sshx` streams stdout/stderr while commands run, the executor forwards chunks through `Observe`, and the plan page appends them over SSE (multi-line SSE data is now preserved).
- `katya-controller vault init` creates the vault and an offline recovery key; `katya-controller serve` opens the store, unlocks the vault and serves `/healthz` with graceful shutdown. `internal/controller` holds this wiring. Makefile appends `.exe` on Windows so the binaries are directly runnable.
- ADR 0005 reconciling transport, canonical JSON, fingerprint hash and envelope/AAD decisions.
