# Telegram Bot

Package: `internal/telegram`. Implemented as a minimal Bot API client over `net/http` (no third-party library), which avoids an extra dependency; `go-telegram/bot` or `telego` remain options if richer features are needed later. Mode: long polling (default; no inbound port) or webhook with secret token.

Implementation status (2026-12-11): the client sends messages with inline keyboards, answers callbacks and long-polls. `Poll` dispatches callbacks only from allowlisted chat IDs and drops others. `ParseCallback` validates `action:plan_id:hash8`. The controller polls when `telegram.token` exists in the vault and admins have `tg_chat_id`; new plans are sent to every allowlisted chat with inline buttons, callbacks re-verify the hash prefix and record the signed decision through `internal/approvals`. If a `telegram.webhook_secret` setting exists, long polling is replaced by `POST /telegram/webhook`, which verifies the `X-Telegram-Bot-Api-Secret-Token` header; the webhook URL itself must be registered with Telegram (`SetWebhook` is implemented but not called automatically). The two-person rule is enforced in the shared approvals code (a T2 plan can need a second, different admin); T2 step-up in Telegram is not implemented.

## 1. Setup

1. Create a bot with BotFather; paste token in the web wizard (stored in vault).
2. Admin sends `/start` to the bot; the wizard shows a one-time code to link the chat. The controller stores `tg_chat_id` for the admin.
3. Only allowlisted chat IDs (and user IDs inside groups) are processed. All other updates are dropped silently and audited.

## 2. Plan message

```
🛠 Katya – plan #P-0192  (incident INC-0451)
Server: server-b-prod   Service: nginx.service   Severity: HIGH
Since: 02:14 (6 min ago)

Root cause: vhost config error after deploy at 02:10
Steps:
 1. [T1] Backup + fix /etc/nginx/conf.d/app.conf
 2. [T1] nginx -t
 3. [T1] Restart nginx.service
Risk: ~2 s downtime. Rollback: restore backup, restart.
Restart: now
Expires: 04:14   Hash: 9f3a1c7e

[✅ Approve] [📝 Approve + note]
[❌ Reject]  [❓ Ask]  [🕒 Schedule restart]
```

Plans are summaries with redacted content; **full detail is in the dashboard** (link included).

## 3. Callback security

- `callback_data = action:plan_id:hash8` (≤64 bytes).
- On callback: verify chat/user allowlist, plan status = pending, not expired, and `hash8` equals current plan hash prefix. Else answer "Plan changed or expired" and refresh.
- On approve: store `approvals` row with full hash and a controller composite signature. Buttons are removed from the message to prevent double use.
- T2 steps: ask for extra confirmation (inline confirm per step, or require dashboard TOTP step-up if configured). Optional **two-person rule**: second admin must also approve.

## 4. Actions

| Button | Result |
|---|---|
| Approve | Executor starts build mode |
| Approve + note | Bot asks for a text reply (60 s window). Note is attached as `<admin_note>`; if the note implies new steps the AI must re-plan and approval is required again |
| Reject | Incident → REJECTED (cooldown applies); optional reason |
| Ask | Admin types a question; AI answers using evidence (read-only), plan stays pending |
| Schedule restart | Choose time (quick options or enter time); restart step deferred, other steps run now unless admin chooses to defer all |

## 5. Notifications

- Incident detected (optional, severity filter)
- Plan ready (always)
- Progress per step (optional)
- Resolved with report: before/after metrics, files changed (paths and diff summary), commands executed (count), duration, verification results
- Rolled back / escalated: reason, evidence, what to do next
- Security events: host key mismatch, node offline, circuit breaker open, kill switch used

Messages are redacted and length-limited (Telegram 4096 chars); long content is summarized with a dashboard link.

## 6. Commands

`/status`, `/incidents`, `/plan <id>`, `/pause <server>`, `/resume <server>`, `/dryrun on|off <server>`, `/killswitch`, `/help`.
Destructive/global commands ask for confirmation.

## 7. Privacy and PQ note

Telegram's transport security is outside Katya's control and may not be post-quantum. Therefore Telegram carries **no secrets and no raw logs**; only redacted summaries. Approvals are authenticated by chat allowlist plus plan-hash binding and recorded with a PQ-composite signature in the controller.

## 8. Resilience

If Telegram is unreachable, plans queue and remain approvable on the dashboard. Duplicate delivery is idempotent (message ↔ plan hash).
