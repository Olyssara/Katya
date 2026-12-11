---
name: nginx-recovery
description: Diagnose and fix nginx failing to start, reload or serve (config syntax errors, port conflicts, permission problems, missing certs, upstream failures).
services: ["nginx.service"]
---

# nginx recovery

## Investigate (T0 only)

1. `unit_status nginx.service`; note `ActiveState`, `Result`, `ExecMainStatus`.
2. `journal_query unit=nginx.service since=-30m priority<=err`.
3. `config_test nginx` (equivalent to `nginx -t`) and read the exact file/line in the error.
4. Port conflict: `net_listen` for :80/:443; identify the conflicting process.
5. Permissions/certs: `read_file` metadata for referenced cert/key paths (never read private key contents).
6. Disk/inodes: `disk_usage` (full disk causes failures to write logs/pid).
7. Recent changes: check config file mtimes and any deploy information available via MCP tools.

## Common causes and minimal fixes

| Symptom | Likely cause | Plan step (tier) |
|---|---|---|
| `nginx -t` syntax error at file:line | Bad edit/deploy | Backup file, fix the line, `nginx -t`, reload (T1) |
| `bind() to 0.0.0.0:80 failed (98)` | Another process on port | Identify process; if it is a monitored unit, stop/restart per plan; otherwise escalate to admin |
| `cannot load certificate` | Missing/expired cert, wrong path/perm | Fix path in config (T1) or escalate for cert renewal |
| `no space left on device` | Disk full | Clear allowlisted logs (T1) and escalate for capacity |
| `upstream timed out` | Backend down | Check upstream unit; plan applies to that unit if monitored |

## Plan requirements

- Evidence section must quote the failing log lines (redacted).
- Always include `nginx -t` as a verify step before restart or reload.
- Prefer `reload` over `restart` when nginx is running with a valid previous config.
- Rollback: restore the backed-up file and reload.
- Success criteria: unit `active`, `nginx -t` OK, HTTP health check passes for 5 minutes.

## Do not

- Edit files outside `/etc/nginx/`.
- Touch TLS private keys, `sshd`, firewall rules, or other services not in the plan.
