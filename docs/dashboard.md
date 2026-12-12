# Web Dashboard

Stack: Go `net/http` + `chi`, **templ** views, **htmx** for interactivity, **SSE** for live streams. No SPA framework, no inline scripts (strict CSP).

Implementation status (2026-12-11): `internal/web` provides the first-time setup wizard, password login, in-memory sessions (HttpOnly, SameSite=Strict), CSRF tokens, Origin/Referer checks, login rate limiting (5 failures per 5 minutes), the overview page, and plan approval: pending list, detail with the canonical plan body, approve/reject with an optional note. Approval re-hashes the stored body with SHA3-256 and refuses on mismatch or expiry, then stores a signed `katya/approval/v1` record and flips the plan status transactionally. The incidents page can trigger an investigation, which runs the agent against the target over SSH and stores the resulting plan as pending. The settings page saves the LLM base URL/model/API key and the Telegram bot token encrypted in the vault (plus the admin's chat ID); secret fields are write-only and keep their stored value when left empty. The servers page adds a target (host, port, user, auth method, sudo/access mode, pinned host-key fingerprint) with its SSH credential sealed in the vault, deletes a server together with its secret, and links or unlinks a connected node identity (the controller records a node's pinned identity when it connects). The services page adds a monitored unit per server, toggles monitoring and deletes services that have no incidents. The skills page lists `SKILL.md` runbooks from the skills directory and toggles them in the `skills` table (enabled by default). An approved plan can be executed from its page: the executor re-checks policy per command, backs up files, verifies, rolls back on failure and records the run in `executions`; the plan then becomes terminal (`done`, `rolled_back`, `halted` or `failed`) and cannot be executed again without a new approval. Admin passwords are Argon2id (64 MiB, t=3, p=2, minimum 12 characters). TOTP is supported at login and enrollment (`/totp/setup`); the secret is sealed with the vault key and codes use **HMAC-SHA256** with a ±1 step window because this repository forbids SHA-1 (`algorithm=SHA256` in the otpauth URI; the authenticator app must support it). Live updates: `GET /events?topic=...` streams SSE (session required, topic allowlisted); `static/live.js` subscribes and swaps the plan table through htmx (falling back to a reload). Buffers are in-memory with `Last-Event-ID` resume, not DB-backed yet. htmx 2.0.11 (0BSD) is vendored at `static/htmx.min.js` (SHA-256 `d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717`) and `htmx.config.allowEval` is disabled for CSP compatibility; `GET /fragments/plans` returns the layout-free table. The dashboard theme is the maintainer-provided Tailwind v4 token set ported to plain CSS in `static/style.css` (no Node build step): tokens, the `.dark` variant (auto-applied from `prefers-color-scheme`) and keyframes are preserved; Geist fonts are used when installed and fall back to system fonts. The layout is responsive: an app shell with top navigation, centred auth cards, a statistic grid (`auto-fit`), horizontally scrollable tables and a mobile breakpoint at 640 px. Roles are enforced: `viewer` reads only, `operator` may investigate/approve/execute, `owner` may also change settings, servers, skills and MCP configuration. The MCP page lists servers and lets an owner add (stdio command or http URL plus optional bearer token), toggle and delete them. The plan page has a live terminal that appends streamed SSH output over SSE while an execution runs. Executing a plan that contains T2 steps requires an extra confirmation: the admin's authenticator code when TOTP is enabled, otherwise an explicit checkbox; the confirmed step numbers are passed to the executor. The optional two-person rule (`approval.two_person` in Settings) keeps a T2 plan pending until two distinct admins approve it, on any channel.

## 1. Security

- HTTPS only (built-in TLS 1.3 or behind reverse proxy), HSTS, `Secure; HttpOnly; SameSite=Strict` cookies.
- Auth: Argon2id password + optional/required TOTP; rate limit and lockout; session rotation; idle and absolute timeouts.
- CSRF: per-session token header on all htmx non-GET requests; Origin/Referer checks.
- CSP: `default-src 'self'; script-src 'self'` (htmx and a small JS served locally, with SRI); no `unsafe-inline`.
- templ auto-escapes; AI/log/MCP content is displayed as text only.
- Optional IP allowlist/VPN; admin roles: `owner`, `operator`, `viewer`.

## 2. Setup wizard

1. Create admin (+ TOTP)
2. Vault: passphrase, generate recovery key (display once, require "I saved it")
3. Telegram: token, link admin chat
4. LLM: base URL, API key, model, test call
5. Security profile: `ssh.require_pq`, dry-run default
6. Add first server

## 3. Pages

| Page | Content |
|---|---|
| Overview | Servers, services health, open incidents, pending approvals |
| Servers | Add/edit, auth method (key/password), host-key confirm, access mode, PQ badge, node status, kill switch |
| Services | Discovered units, select monitored, health checks, auto-approve toggle, limits |
| Incidents | List/filter; detail with timeline, evidence, plan versions, approvals, execution |
| Plan view | Full steps, commands (argv), risks, rollback, hash, signature status; Approve/Reject (+ note), schedule |
| Live view | SSE terminal: commands and redacted output as the AI works; pause/stop button |
| Skills | List/enable, scope, create/edit, import |
| MCP | Add servers, list tools, assign tiers, allowlist |
| Policy | View effective rules, add custom T1 rules (cannot touch T3) |
| Audit | Search, verify chain, export |
| Settings | LLM, Telegram, security, backups, key rotation, users |

## 4. Live streaming

`GET /events` (SSE) with per-view channels (`incident:<id>`, `server:<id>`). htmx `sse` extension swaps fragments. Backpressure: bounded channel; slow clients dropped; reconnect with `Last-Event-ID` to resume from the DB.

## 5. UX notes

- Every state-changing button shows plan hash prefix to match Telegram.
- Red banner when dry-run is off and AI is enabled; yellow badge when a server uses classical SSH KEX.
- Mobile-friendly layout; approval works on phone.

## 6. Accessibility and i18n

Semantic HTML, keyboard navigation, color-independent status. Strings in message catalogs (English default, Indonesian planned).
