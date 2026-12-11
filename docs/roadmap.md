# Roadmap

| Phase | Scope | Exit criteria |
|---|---|---|
| **0. Spec** | Docs, ADRs, threat model | Reviewed and agreed |
| **1. Foundation** | Monorepo, SQLite + migrations, `pqcrypto` (KAT), vault, admin auth, setup wizard | Install controller; vault unlock/recovery works; KAT green |
| **2. Access** | `sshx` (key/password, host pin, PQ KEX), bootstrap, node enrollment, hybrid-TLS channel with composite binding | Add server; node connected; Wireshark shows `X25519MLKEM768` |
| **3. Detection** | Discovery, service selection, node watchers, incidents, dedup/cooldown, dashboard lists | Failure on target appears as an incident |
| **4. Investigation** | LLM client, tools T0, policy engine, live view, redaction | AI produces evidence for scripted failures |
| **5. Plan and approval** | Planner, hash/signature, Telegram bot, approvals, dashboard approval | Approve/reject/note flow end to end (dry-run) |
| **6. Execution** | Executor, backups, verification, rollback, scheduled restart, reports | Fix scripted failures automatically after approval |
| **7. Extensibility** | Skills, MCP client, tier mapping, policy.d rules | Skill and MCP tool used in a plan safely |
| **8. Hardening** | Auto-approve runbooks, circuit breaker, audit chain checkpoints, two-person rule, kill switch, fuzzing, external review | Security review passed; docs complete |
| **1.0** | Release with signed artifacts, SBOM/CBOM | Production-ready |

## MVP

Phases 1–5 in **dry-run**, then phase 6 for T1 steps.

## Later ideas

- Multi-controller HA (Postgres option), RBAC per server
- Kubernetes/Docker service support beyond systemd
- PQ SSH host/user authentication when OpenSSH and Go support it
- ML-KEM-1024 / ML-DSA-87 high-assurance profile; HQC and SLH-DSA fallbacks
- Remote audit anchoring (transparency log)
- Policy simulation UI and replay of past incidents
- Chat integrations beyond Telegram (Matrix, Slack)
- Local-only LLM reference deployment
