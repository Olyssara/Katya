# Katya

**AI agent that detects, diagnoses and repairs failing systemd services on your Linux servers, with a human approving every change and post-quantum cryptography end to end.**

> **Status:** specification / pre-alpha. The design in [`docs/`](docs/README.md) is the source of truth; code lands phase by phase (see [roadmap](docs/roadmap.md)).
> **Ringkasan Indonesia:** lihat [bagian bawah](#ringkasan-bahasa-indonesia).

Repository: <https://github.com/ClayzaAubert/Katya>

---

## What is Katya?

Katya is a two-binary Go monorepo:

| Binary | Runs on | Role |
|---|---|---|
| `katya-controller` | Server A | Brain: web dashboard (templ + htmx), Telegram bot, LLM agent, SQLite, SSH access manager, policy engine |
| `katya-node` | Server B (monitored) | Eyes: watches selected systemd units, journald, health checks and resources; reports incidents; buffers events while the controller is offline |

Both can run on the same machine.

```
 Admin ── Telegram / Web ──► Controller (Server A) ──── SSH (AI hands) ───┐
                                  ▲                                      ▼
                                  └── mTLS + X25519MLKEM768 ──── Node (Server B)
                                        (node dials out, no inbound port)
```

## How it works

1. **Setup** in the web wizard: Telegram bot + admin chat ID, LLM (any OpenAI-compatible base URL), vault passphrase.
2. **Add Server B** with an SSH **key or password** (your choice). Katya pins the host key, installs `katya-node`, and enrolls it.
3. **Pick services**: Katya lists running systemd units; you choose what to watch.
4. **Detect**: the node reports failures, restart loops, error patterns, failed health checks and resource pressure.
5. **Investigate (read-only)**: the AI takes over an SSH session through the policy engine and collects evidence.
6. **Plan**: timeline (since when), root cause, steps, risk, rollback, verification.
7. **Approve** in Telegram: Approve, Approve + note, Reject, Ask again, or Schedule restart.
8. **Build mode**: the AI executes the approved plan step by step, verifies each step, rolls back on failure, restarts now or at the scheduled time.
9. **Report**: before/after summary is sent to Telegram.

## Highlights

- **Human-in-the-loop by design.** Read-only is automatic, mutations need approval bound to the plan hash, forbidden commands can never run.
- **Real SSH access** with key or password, host-key pinning, dedicated `katya` user with scoped sudoers, kill switch.
- **Skills and MCP.** Extend the agent with runbook skills (`SKILL.md`) and MCP servers, all still passing through the policy engine.
- **Post-quantum cryptography** (hybrid, crypto-agile): ML-KEM-768 + X25519 for key exchange, ML-DSA-65 + Ed25519 composite signatures, AES-256-GCM at rest, PQ SSH key exchange. See [docs/post-quantum-cryptography.md](docs/post-quantum-cryptography.md).
- **Safe automation.** Circuit breaker, cooldowns, dedup, dry-run mode, tamper-evident audit log.
- **Light stack.** Pure Go, SQLite (no CGO), server-rendered UI with htmx + SSE.

## Security at a glance

| Layer | Mechanism |
|---|---|
| Controller ↔ node transport | TLS 1.3, **X25519MLKEM768** only |
| Peer identity and message signing | Composite **Ed25519 + ML-DSA-65** (FIPS 204), channel-bound |
| Secrets at rest | AES-256-GCM envelope encryption, Argon2id, hybrid ML-KEM-768 + X25519 recovery key |
| SSH to targets | `mlkem768x25519-sha256` preferred (RFC 10042); classical fallback is flagged |
| Release artifacts | Composite signatures; optional SLH-DSA (FIPS 205) root |
| AI actions | Tiered policy engine (T0–T3), argv-only execution, redaction, hash-bound approvals |

Read [SECURITY.md](SECURITY.md) and the [threat model](docs/threat-model.md) before deploying.

## Repository layout

```
katya/
├─ cmd/{controller,node}/     # entry points
├─ internal/                  # agent, llm, skills, mcpx, tools, planner, executor,
│                             # policy, sshx, telegram, proto, pqcrypto, secrets,
│                             # store, incidents, scheduler, web
├─ skills/                    # built-in runbook skills
├─ migrations/                # SQLite migrations
├─ deploy/                    # systemd units, install script
└─ docs/                      # full documentation
```

## Build from source (planned CLI)

Requires **Go 1.27+** (`crypto/mldsa`, `crypto/mlkem`, hybrid TLS) and [`templ`](https://templ.guide).

```bash
git clone https://github.com/ClayzaAubert/Katya.git
cd Katya
make build              # bin/katya-controller and bin/katya-node
sudo ./deploy/install.sh controller
```

Then open the dashboard and follow the setup wizard. Details: [docs/deployment.md](docs/deployment.md).

## Documentation

Start at [docs/README.md](docs/README.md). Key documents:

- [Architecture](docs/architecture.md)
- [Post-quantum cryptography](docs/post-quantum-cryptography.md)
- [Threat model](docs/threat-model.md)
- [Policy engine](docs/policy-engine.md)
- [SSH access](docs/ssh-access.md)
- [Agent, skills and MCP](docs/agent.md)
- [Roadmap](docs/roadmap.md)

For AI coding agents contributing to this repo: [AGENTS.md](AGENTS.md).

## Contributing and security reports

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md); do not open public issues for them.

## License

To be decided by the maintainer before the first release (add a `LICENSE` file).

---

## Ringkasan (Bahasa Indonesia)

Katya adalah AI agent pemulih infrastruktur. **Controller** (Server A) menjalankan dashboard, bot Telegram, AI, SQLite, dan akses SSH. **Node** (Server B) memantau service systemd terpilih dan melapor ke controller. Saat ada error, AI menyelidiki lewat SSH (read-only), membuat **plan**, dan mengirimnya ke Telegram admin. Setelah admin **approve** (bisa dengan catatan), AI masuk *build mode*, memperbaiki, memverifikasi, merestart (langsung atau terjadwal), lalu melapor.

- Akses SSH bisa pakai **key atau password**.
- Bisa ditambah **skill** dan **MCP** untuk memperkuat agent.
- Kriptografi **post-quantum hybrid**: ML-KEM-768 + X25519, ML-DSA-65 + Ed25519, AES-256-GCM, SSH `mlkem768x25519-sha256`.
- Dokumentasi lengkap ada di folder [`docs/`](docs/README.md). Dokumen teknis ditulis dalam bahasa Inggris agar mudah dibaca kontributor dan AI agent.
