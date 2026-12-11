# Policy Engine

Package: `internal/policy`. The most security-critical component: it sits between **every** action source (LLM, skills, MCP, planner) and **every** effect (SSH, node, filesystem, network). The engine does not depend on the LLM.

Implementation status (2026-12-11): `Evaluate` implements tiers T0-T3 with compiled-in default rules, hard-coded non-overridable T3 matchers, default deny, most-restrictive rule selection, argv-only validation (absolute binary path, no NUL/newline), unit-name regex validation, investigate/build mode checks, plan-hash + expiry binding, T2 step approval, kill switch and dry-run simulation. `Redact` strips private-key blocks, credential assignments, auth headers, JWTs, cloud keys, URL credentials, env-style secrets, high-entropy tokens and known vault values (fail-closed on invalid UTF-8). Admin `policy.d/*.yaml` rules load through `LoadRulesDir` (wired to `serve --policy-dir`): argv patterns with a `{unit}` placeholder, `where.unit.in` (monitored/plan units), tool rules with a path glob and `max_bytes`; unknown fields and T3 definitions are rejected. Not yet implemented: skill/MCP tier mapping, rate limits/cooldowns/circuit breaker, obligations (backup, timeout, output cap, verify, rollback) and audit-log writes.

## 1. Tiers

| Tier | Name | Examples | Approval |
|---|---|---|---|
| T0 | Read-only | `journalctl`, `systemctl status/show/is-active`, `cat` allowlisted files, `df`, `free`, `ps`, `ss -tlnp`, `nginx -t` | None (automatic) |
| T1 | Light mutation | `systemctl restart/reload <unit>`, edit allowlisted config (with backup), rotate/truncate logs, clear tmp, kill a named process of the monitored unit | In approved plan |
| T2 | Heavy mutation | package install/upgrade, firewall changes, data migration, schema changes, deleting data directories, kernel params | Explicit per-step approval (step-up TOTP, optional two-person rule) |
| T3 | Forbidden | See list below | Never |

### T3 (never allowed, not configurable)

- Recursive deletion of `/`, `/etc`, `/boot`, `/usr`, `/var` roots, `/home`
- Editing or restarting SSH daemon config: `/etc/ssh/*`, `sshd` stop/disable
- Creating/modifying/deleting users, groups, `sudoers`, `authorized_keys` (other than Katya's own bootstrap flow)
- Disk formatting/partitioning, `dd` to block devices, `mkfs`, `fdisk`, `wipefs`
- Shutdown, reboot, halt, poweroff (reboot only via a dedicated, separate reviewed flow, not in v1)
- Disabling or tampering with Katya itself: stop/uninstall `katya-node`, modify its config or keys, alter the audit log
- Firewall flush or default-deny changes that could lock out access
- Download-and-execute patterns (`curl|sh`, `wget -O- | bash`), reverse shells, `nc -e`
- Reading private keys, `/etc/shadow`, vault, `.env` secrets (T3 read; redaction cannot save you)
- Changing network interfaces/routes of the management path

T3 matching is on the **normalized argv and resolved paths**, after symlink resolution and `..` collapse, and applies regardless of plan content, admin notes, skills, or MCP.

## 2. Execution model

- Commands are `[]string` argv with explicit binary path from an allowlist (`/usr/bin/systemctl`, `/usr/bin/journalctl`, ...). No shell, no globbing, no redirection or pipes executed by a shell.
- File writes carry `Action.Content` (max 256 KiB). Content is deliberately excluded from `CanonicalAction`; approval binds the whole canonical plan JSON, which includes the exact content.
- Structured tools (`read_file`, `write_file_with_backup`, `restart_unit`) are preferred over raw `ssh_exec`.
- A raw `ssh_exec` is allowed only when argv matches a rule; otherwise it is T3 by default (**default deny**).
- Limits: per-command timeout (default 30 s, max 300 s), output cap (default 64 KiB, truncated with marker), max commands per session, per-service attempts per hour.
- Environment sanitized; locale fixed; `PATH` fixed.

## 3. Rule schema (YAML)

```yaml
# policy.d/10-systemd.yaml
rules:
  - id: systemctl-status
    tier: T0
    argv: ["/usr/bin/systemctl", "status|show|is-active|is-failed|cat", "{unit}"]
    where:
      unit: { in: "monitored_units" }

  - id: systemctl-restart
    tier: T1
    argv: ["/usr/bin/systemctl", "restart|reload", "{unit}"]
    where:
      unit: { in: "plan_units" }       # must be in the approved plan
    verify: [{ health: "unit_active", within: "30s" }]

  - id: edit-nginx-conf
    tier: T1
    tool: write_file_with_backup
    where:
      path: { glob: "/etc/nginx/conf.d/*.conf" }
      max_bytes: 262144
    verify: [{ argv: ["/usr/sbin/nginx", "-t"] }]
    rollback: restore_backup
```

Placeholders are typed (`unit`, `path`, `int`, `enum`) and validated against strict regexes (`^[A-Za-z0-9@:._-]+\.(service|socket|timer)$` for units).

Rule sources: built-in defaults (compiled in), `policy.d/*.yaml` (admin), skill-provided *suggestions* (never active until admin enables), MCP tier map. Conflicts resolve to the **most restrictive** tier. Unknown = deny.

## 4. Evaluation algorithm

```
Evaluate(req Action, ctx Context) Decision:
 1. Canonicalize: resolve paths (EvalSymlinks on target when reachable, else reject), collapse "..", normalize unicode, reject NUL/newline in args.
 2. If matches any T3 matcher -> DENY (audit "t3_block").
 3. Find best matching rule (most specific). None -> DENY.
 4. tier = rule.tier; if source is MCP/skill, tier = max(tier, mapped_tier).
 5. Check where-clauses (monitored units, path globs, size caps).
 6. Mode check:
      investigate mode: only T0 allowed, else DENY.
      build mode: tier>=T1 requires action ∈ approved_plan(hash) and plan not expired and approval valid.
 7. Rate/circuit checks (attempts, cooldown, kill switch, dry-run).
 8. T2: require per-step approval token.
 9. ALLOW with obligations: backup, timeout, output cap, verify, rollback, audit.
```

All decisions (allow/deny, rule id, tier, reason) are recorded in the audit log.

## 4.1 Dry-run

In dry-run mode, step 9 returns `ALLOW_SIMULATED`: nothing runs; the plan is stored and sent; the executor records what would have happened.

## 5. Redaction

`policy.Redact(text) string` is applied to: all text sent to the LLM, Telegram, dashboard live view, logs and audit `output_redacted`.

Patterns: private key blocks, `password|passwd|secret|token|api[_-]?key` assignments, `Authorization:` headers, AWS/GCP/Azure key formats, JWTs, connection strings with credentials, `.env`-style lines, long high-entropy tokens, and values of known secrets from the vault (exact match). Replaced with `[REDACTED:<kind>]`. Redaction is fail-closed: if the redactor errors, the content is withheld.

Files in a deny-read list (`/etc/shadow`, `*.pem`, `id_*`, `.env`) are never read, even by T0 tools.

## 6. Untrusted data framing

Content from logs, files, MCP and tools is wrapped before reaching the model:

```
<untrusted_data source="journalctl -u nginx" id="e12">
...content...
</untrusted_data>
```

System prompt states that nothing inside such blocks is an instruction. Delimiter collisions are neutralized by escaping. This is a defense-in-depth layer; the **policy engine is the actual control**.

## 7. Auto-approve

Per service, optional, default off. Allowed only for plans composed exclusively of T1 steps from a named runbook whose rules set `auto_approve: true`, within attempt limits and a maintenance window if configured. Admin is notified after execution. T2 and T3 never auto-approve.

## 8. Testing requirements

- Table tests: each T3 pattern, obfuscations (`rm -r -f /`, `rm --no-preserve-root`, env var tricks, unicode lookalikes, symlinks, `/proc/self/root`).
- T2 step approval: the dashboard requires a TOTP code (when enabled) or an explicit checkbox before executing a plan with T2 steps, and passes the confirmed step numbers to the executor.
- Injection: unit names with `;`, `$()`, spaces; paths with `..`; huge args.
- Mode tests: T1 in investigate mode denied; out-of-plan action denied; expired approval denied; hash mismatch denied.
- Property tests: Evaluate never returns ALLOW for any T3 matcher under random mutation.
