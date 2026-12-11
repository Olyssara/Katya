# Katya Documentation

| Document | What it covers |
|---|---|
| [architecture.md](architecture.md) | Components, trust boundaries, incident lifecycle, topologies |
| [post-quantum-cryptography.md](post-quantum-cryptography.md) | PQ strategy, suites, key management, migration |
| [threat-model.md](threat-model.md) | Assets, adversaries, AI-specific and quantum threats, residual risk |
| [policy-engine.md](policy-engine.md) | Risk tiers, rules, redaction, evaluation algorithm |
| [ssh-access.md](ssh-access.md) | Key/password auth, bootstrap, host pinning, sudo, kill switch |
| [protocol.md](protocol.md) | Controller↔node enrollment and messages |
| [database.md](database.md) | SQLite schema and data handling |
| [agent.md](agent.md) | Agent modes, tools, prompts, skills, MCP |
| [telegram.md](telegram.md) | Bot, approval flow, commands |
| [dashboard.md](dashboard.md) | Web UI, auth, live view |
| [deployment.md](deployment.md) | Install, topologies, hardening, upgrades, backup |
| [development.md](development.md) | Dev setup, testing, release process |
| [roadmap.md](roadmap.md) | Phased plan |
| [adr/](adr/) | Architecture decision records |

Also see the root files: [README](../README.md), [AGENTS](../AGENTS.md), [SECURITY](../SECURITY.md), [CONTRIBUTING](../CONTRIBUTING.md).

Conventions: RFC 2119 words (MUST, SHOULD, MAY) are used in normative statements. Tier names T0–T3 are defined in [policy-engine.md](policy-engine.md).
