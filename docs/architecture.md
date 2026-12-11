# Architecture

## 1. Components

**Controller** (`cmd/controller`, Server A)

- Web dashboard: templ + htmx + SSE
- Telegram bot (long polling or webhook)
- Agent runtime: LLM client, tool registry, skills, MCP client
- Policy engine, planner, executor
- SSH manager (key or password), bootstrap
- SQLite store and encrypted vault
- Scheduler (restart windows)

**Node** (`cmd/node`, Server B)

- Unit discovery and watcher (systemd D-Bus; fallback to `systemctl`)
- journald tail with pattern matchers
- Health checks (HTTP, TCP, command)
- Resource sampler (CPU, RAM, disk, inodes)
- Local event buffer (survives controller outage)
- Outbound mTLS stream to controller

The two binaries may run on one host; the node then connects to `127.0.0.1`.

Implementation status (2026-12-11): the node dials out, authenticates the channel, sends hello/heartbeat and incident reports; `katya-node run --watch` polls failed units via `systemctl` and reads their journal. The node reconnects with exponential backoff; incidents that cannot be sent are buffered to disk when `--buffer-dir` is set and replayed on reconnect. Health checks and the resource sampler are wired into `run` (`--health-file`, `--disk-limit`, `--mem-limit`, `--load-limit`). The systemd watcher can consume D-Bus unit signals (`DBusSource`) or fall back to polling `systemctl`; the live bus path is verified on systemd 257 (Debian, WSL) with `KATYA_DBUS_LIVE=1 go test ./internal/node`.

## 2. Channels

| Channel | Direction | Purpose | Protection |
|---|---|---|---|
| Node stream | Node → Controller (outbound) | Telemetry, incidents, heartbeats; controller commands back on same stream | TLS 1.3 X25519MLKEM768 + composite channel binding |
| SSH | Controller → Server B | AI investigation and execution, bootstrap | SSH with PQ KEX, host-key pinning |
| Telegram | Controller → Telegram | Plans, approvals, reports | Bot token in vault, chat-ID allowlist, hash-bound approvals |
| LLM API | Controller → provider | Chat completions with tools | TLS (PQ if supported), redaction |
| MCP | Controller → MCP servers | Extra tools | stdio or HTTPS, policy tiers |
| Dashboard | Admin → Controller | UI | HTTPS, session cookies, TOTP, CSRF |

## 3. Trust boundaries

```
[Admin device] ─ B1 ─ [Controller] ─ B2 ─ [Server B]
                         │  │  │
                        B3 B4 B5
                    Telegram LLM  MCP
```

- B1: admin to controller (authenticated, MFA)
- B2: controller to target (pinned identities, policy-gated)
- B3–B5: third-party services; everything crossing is redacted and treated as untrusted on return.
- Inside the controller, the **LLM is untrusted code-like input**; only the policy engine and executor hold authority.

## 4. Access modes per server

| Mode | Node | SSH | Behavior |
|---|---|---|---|
| `full` (default) | yes | yes | Real-time detection plus AI hands |
| `ssh_only` | no | yes | Controller polls over SSH; for hosts where no agent may be installed |
| `node_only` | yes | no | Monitoring and notifications only |

## 5. Incident lifecycle

```
DETECTED → TRIAGE → INVESTIGATING → PLAN_READY → AWAITING_APPROVAL
   → APPROVED → EXECUTING → VERIFYING → RESOLVED
   EXECUTING/VERIFYING failure → ROLLED_BACK → ESCALATED
   Other terminals: REJECTED, EXPIRED, FAILED, SUPPRESSED (dedup/cooldown)
```

State changes are transactional in SQLite and each writes an audit record.

## 6. End-to-end sequence

1. Node detects `nginx.service` failed; sends `incident{fingerprint, unit, logs[], first_seen}`. Implementation status: the node sends reports from a pluggable `Watcher` (the systemd watcher itself is not implemented yet); the controller stores them in `incidents`/`events` with cooldown merging.
2. Controller dedups by fingerprint; checks cooldown and circuit breaker.
3. Agent (investigate mode) opens an SSH session via `sshx`; runs T0 tools; evidence is stored and streamed to the dashboard live view.
4. Agent calls `submit_plan`. Planner validates against policy (every step classified), computes `hash = SHA3-256(canonical_json)`, signs with controller identity, stores, expires in N hours.
5. Telegram message with inline buttons is sent. Callback data contains `plan_id` and the first 8 hex of hash.
6. On approve, `approvals` row is written; controller signs an approval record.
7. Executor (build mode) runs steps: backup → run → verify → next. Out-of-plan action halts execution.
8. Restart now or schedule; final health verification for the stability window.
9. Report is sent; incident closes; metrics updated.

## 7. Concurrency and limits

- One active execution per server; one active investigation per incident.
- Global and per-service limits: max attempts per hour, max concurrent LLM calls, max tool calls per session, command timeout and output cap.
- SSH pool per server with keepalive; sessions are separate per incident for audit clarity.

## 8. Failure modes

| Failure | Behavior |
|---|---|
| Controller down | Node keeps monitoring; buffers events; replays on reconnect |
| Node down | Controller marks stale after missed heartbeats; may probe via SSH (`ssh_only` fallback) |
| LLM unavailable | Incident escalates to admin with raw evidence; retry with backoff |
| Telegram unavailable | Plans queue; dashboard approval still works |
| SSH fails mid-execution | Stop, attempt rollback on reconnect, escalate |
| Verification fails | Automatic rollback of completed steps in reverse order, escalate |
| Circuit breaker open | Agent stops for that service; admin must reset (a rolled-back execution records a failure; reset is not exposed in the UI yet) |

## 9. Deployment topologies

- **Split:** Controller on A, nodes on B, C, ...
- **Single host:** both binaries on one machine (self-healing mode).
- **Controller HA:** out of scope for v1; SQLite single-writer. Backups and fast restore are the supported resilience story.
