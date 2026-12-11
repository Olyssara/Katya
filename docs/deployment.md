# Deployment

## 1. Requirements

- Linux (systemd) for controller and nodes; amd64 or arm64.
- Controller: 1 vCPU, 512 MB RAM minimum, disk for SQLite (grows with events).
- Network: node → controller TCP 8443 (outbound from node); controller → targets TCP 22; controller → Telegram, LLM provider (HTTPS).
- Go 1.27+ only for building from source.

## 2. Install (controller)

`sudo ./deploy/install.sh controller` (or `node`) builds, creates the `katya` user and installs the binary and unit. The manual steps are:

```bash
sudo useradd --system --home /var/lib/katya --shell /usr/sbin/nologin katya
sudo install -m 0755 katya-controller /usr/local/bin/
sudo install -d -o katya -g katya -m 0700 /var/lib/katya /etc/katya
sudo cp deploy/katya-controller.service /etc/systemd/system/
sudo systemctl enable --now katya-controller
```

Open `https://<host>:8443/setup` (or via your reverse proxy) to complete the wizard. Verify binary signature before install:

```bash
katya-verify --pub release.pub --sig katya-controller.sig katya-controller
```

## 3. systemd unit (hardened)

```ini
[Unit]
Description=Katya Controller
After=network-online.target
Wants=network-online.target

[Service]
User=katya
Group=katya
ExecStart=/usr/local/bin/katya-controller serve --data /var/lib/katya --listen 127.0.0.1:8443 --pass-file /etc/katya/vault-pass
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
SystemCallArchitectures=native
CapabilityBoundingSet=
ReadWritePaths=/var/lib/katya
LimitCORE=0

[Install]
WantedBy=multi-user.target
```

The vault passphrase is read from the file given by `--pass-file` (mode 0400, readable by `katya`). It is never in the environment or the DB. Interactive unlock, systemd credentials and TPM-sealed credentials are not implemented yet.

The shipped units are `deploy/katya-controller.service` and `deploy/katya-node.service`; the node unit enables `--watch` and joins the `systemd-journal` group.

## 4. Node unit (installed automatically by bootstrap)

Same hardening, plus `ReadOnlyPaths=/` where possible. The node only needs journal and systemd D-Bus read access plus its own state dir. Node must not run as root unless required to read journals; add `katya` to `systemd-journal` group instead.

## 5. Reverse proxy

Use Caddy or nginx with TLS 1.3 and `X25519MLKEM768` enabled where supported (Caddy/Go: default). Forward only the dashboard and `/node` endpoints. Restrict by IP/VPN. Set `X-Forwarded-*` trust explicitly.

## 6. Topologies

- **Split:** controller on A, nodes on targets.
- **Single host:** `katya-controller` and `katya-node` on the same machine; node connects to `127.0.0.1`.
- **Behind NAT:** works because nodes dial out; controller needs a reachable address.

## 7. Configuration (`/etc/katya/config.yaml`)

```yaml
listen: 127.0.0.1:8443
data_dir: /var/lib/katya
tls:
  min_version: "1.3"
  groups: [X25519MLKEM768]
ssh:
  require_pq: warn          # true | warn | false
  connect_timeout: 10s
agent:
  dry_run_default: true
  max_steps: 40
  plan_ttl: 2h
policy:
  dir: /etc/katya/policy.d
  auto_approve: false
retention:
  events: 720h
  exec_output: 2160h
```

Secrets (tokens, keys, passwords) are **not** in this file; they are entered via the UI and stored in the vault.

## 8. Upgrades

1. Verify signature of the new release.
2. Backup (`katya-controller backup`).
3. Stop service, replace binary, start. Migrations run automatically; protocol versions negotiate. Nodes self-update through signed `update_node` messages.
4. Run `katya-controller doctor` (checks suites, policy, DB, connectivity).

## 9. Backup and restore

- `katya-controller backup --out /backups/katya-$(date +%F).enc` (VACUUM INTO + encryption to recovery public key).
- Restore: `katya-controller restore --in file.enc --recovery-key recovery.key` (key kept offline).
- Test restores regularly. Keep at least one offline copy.

## 10. Observability

`/metrics` (Prometheus, bound to localhost/auth): incidents, plans, approvals latency, policy denials, SSH sessions, LLM tokens/cost, node connectivity. Structured JSON logs via `slog` (redacted).

## 11. Go-live checklist

- [ ] Vault recovery key stored offline
- [ ] Dry-run on; review a few plans before enabling execution
- [ ] Dedicated `katya` user + scoped sudoers on targets
- [ ] `ssh.require_pq` decided; badges reviewed
- [ ] TOTP enabled; dashboard behind VPN/allowlist
- [ ] Kill switch tested
- [ ] Backup and restore tested
