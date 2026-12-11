# Contributing to Katya

Thanks for helping. Katya is security-sensitive, so the bar for review is high.

## Before you start

1. Read [AGENTS.md](AGENTS.md) (rules apply to humans too) and [docs/development.md](docs/development.md).
2. For anything beyond a small fix, open an issue to discuss design first.
3. **Security issues:** do not file an issue; follow [SECURITY.md](SECURITY.md).

## Workflow

1. Fork and create a branch: `feat/short-name` or `fix/short-name`.
2. Make small, focused commits using Conventional Commits.
3. Run `make generate lint test vuln`.
4. Update docs, and add an ADR in `docs/adr/` for architectural decisions.
5. Open a PR using the checklist below.

## Pull request checklist

- [ ] Tests added, including **negative/adversarial** cases for policy, crypto or protocol changes
- [ ] No secrets, real hostnames, or personal data
- [ ] No new dependency without justification
- [ ] Docs and threat model updated when trust boundaries or capabilities change
- [ ] No weakening of policy tiers, approval binding, or crypto defaults

## Areas needing extra review

Changes in `internal/policy`, `internal/pqcrypto`, `internal/secrets`, `internal/planner`, `internal/executor`, and approval flows in `internal/telegram` and `internal/web` require maintainer review and, where possible, a second reviewer.

## Adding a skill

Skills live in `skills/<name>/SKILL.md`. See [docs/agent.md](docs/agent.md#skills). A skill gives knowledge and procedure only; it cannot grant permissions.

## Code of conduct

Be respectful and constructive. Harassment and discrimination are not tolerated.
