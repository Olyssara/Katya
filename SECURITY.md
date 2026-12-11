# Security Policy

Katya stores SSH credentials and can execute commands on servers. We treat security reports with top priority.

## Reporting a vulnerability

**Do not open a public issue.** Use GitHub's private reporting:
<https://github.com/ClayzaAubert/Katya/security/advisories/new>

Please include: affected version/commit, impact, reproduction steps, and any suggested fix. We aim to acknowledge within 72 hours and provide a status update within 7 days. We will credit reporters who want it, after a fix is released.

## Supported versions

| Version | Supported |
|---|---|
| `main` (pre-alpha) | Security fixes |
| Tagged releases | Latest minor only until 1.0; then latest two minors |

## In scope

- Policy engine bypass (executing T2/T3 actions without approval, command or argument injection)
- Approval bypass (approving without the admin, hash-binding flaws, replay of approvals)
- Prompt injection that leads to unapproved actions or secret exfiltration
- Authentication/authorization flaws in dashboard, Telegram bot, controller↔node protocol
- Cryptographic flaws in `internal/pqcrypto`, vault, or signature verification
- SSH credential exposure, host-key pinning bypass
- Audit log tampering without detection
- Supply chain issues in build and release artifacts

## Out of scope

- Attacks requiring prior root on the controller or full compromise of the admin's Telegram account (documented residual risks, see [threat model](docs/threat-model.md))
- Weaknesses in third-party services (LLM provider, Telegram) beyond how Katya uses them
- Denial of service by an already-authenticated admin
- Social engineering of maintainers

## Cryptographic baseline (summary)

Full details: [docs/post-quantum-cryptography.md](docs/post-quantum-cryptography.md).

| Purpose | Algorithms |
|---|---|
| Transport | TLS 1.3 with X25519MLKEM768 (hybrid) |
| Key encapsulation (recovery, export) | ML-KEM-768 + X25519 (hybrid) |
| Signatures | Ed25519 + ML-DSA-65 composite (both must verify) |
| Optional conservative root | SLH-DSA (FIPS 205) |
| Symmetric | AES-256-GCM (or XChaCha20-Poly1305) |
| KDF | Argon2id (passphrase), HKDF-SHA3-256 (derivation) |
| Hash | SHA3-256 (plans, audit chain), SHA-256 where protocols require |
| SSH | `mlkem768x25519-sha256` preferred; classical fallback is flagged in the UI |

Policy: no custom primitives; hybrid always; every blob carries an algorithm ID so we can migrate without breaking data.

## Quantum threat posture

Public information indicates no cryptographically relevant quantum computer exists today. The practical risk is **"harvest now, decrypt later"**: an adversary records encrypted traffic or data now and decrypts it once capable hardware exists. Katya therefore prioritizes post-quantum **key establishment and data-at-rest confidentiality first**, and adds post-quantum **signatures** for long-lived trust (releases, plans, node identity). Limits we cannot control: Telegram and LLM-provider transport, and SSH host/user authentication keys (OpenSSH has no PQ signature support yet). Mitigation for those: data minimization and redaction, host-key pinning, and PQ key exchange where the peer supports it.

## Operator hardening checklist

- [ ] Run controller as a non-root user with the shipped systemd hardening
- [ ] Put the dashboard behind HTTPS and a VPN or IP allowlist; enable TOTP
- [ ] Use a strong vault passphrase (or key file with mode 0400) and keep the **recovery private key offline**
- [ ] Use SSH **keys**, a dedicated `katya` user and scoped sudoers on targets; avoid root
- [ ] Keep `ssh.require_pq = warn` or `true` where servers support OpenSSH 10+
- [ ] Start in **dry-run mode**; enable execution per server after reviewing plans
- [ ] Leave auto-approve off unless a runbook is proven and low risk
- [ ] Restrict MCP servers and mark tool tiers conservatively (default T1)
- [ ] Back up SQLite encrypted; test restore
- [ ] Subscribe to releases and run `katya-controller doctor` after upgrades
- [ ] Know the kill switch: dashboard button, Telegram `/killswitch`, or `systemctl stop katya-controller`

## Disclosure

Coordinated disclosure. We publish a GitHub Security Advisory and CVE when applicable, after a fix is available.
