# Database (SQLite)

Driver: `modernc.org/sqlite` (pure Go, no CGO). Mode: WAL, `foreign_keys=ON`, `busy_timeout=5000`, `synchronous=FULL` for audit and approvals. Single-writer; use a connection pool with one writer connection.

Migrations live in `migrations/`; `store.Open` applies `*.sql` in filename order, records versions in `schema_migrations`, and is forward-only and idempotent (`IF NOT EXISTS`). No external migrator dependency. Schema version is checked at start.

## Encrypted columns

Columns ending `_enc` or tables with `ciphertext` store `Envelope` blobs in the canonical `internal/pqcrypto` wire format `magic | ver(1) | alg(2) | len | body` (for AES-256-GCM, `body = nonce | ct`). AAD = `table|row|alg|ver` per [post-quantum-cryptography.md](post-quantum-cryptography.md#44-data-at-rest-vault). Plaintext secrets never touch the DB.

Per-secret DEK ids used by the current code: `settings:<key>` for `settings.value_enc` (AAD `settings|<key>|0x0101|1`) and `secret:<id>` for `secrets.envelope` (AAD `secrets|<id>|0x0101|1`). LLM settings are stored under `llm.base_url`, `llm.model` and `llm.api_key`; `llm.fallbacks` holds an encrypted JSON array of additional providers (`name`, `base_url`, `model`, `api_key`) tried in order after the primary.

## Schema

```sql
CREATE TABLE admins (
  id INTEGER PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,           -- argon2id
  totp_secret_enc BLOB,
  tg_chat_id INTEGER,
  role TEXT NOT NULL DEFAULT 'operator' CHECK (role IN ('owner','operator','viewer')),
  created_at INTEGER NOT NULL
);

CREATE TABLE settings (
  key TEXT PRIMARY KEY,                  -- telegram.token, llm.base_url, llm.api_key, llm.model, ...
  value_enc BLOB NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE vault_meta (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  suite TEXT NOT NULL,                   -- KATYA-PQ1
  kdf_params TEXT NOT NULL,              -- argon2id params + salt
  mk_sealed BLOB NOT NULL,               -- master key sealed by passphrase KEK
  mk_recovery BLOB NOT NULL,             -- master key encapsulated to recovery public key (hybrid KEM)
  recovery_pub BLOB NOT NULL,
  key_version INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE secrets (
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL,                    -- ssh_key | ssh_password | sudo_password | mcp_env | ...
  envelope BLOB NOT NULL,
  key_version INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE identities (
  id INTEGER PRIMARY KEY,
  role TEXT NOT NULL,                    -- controller | node
  suite TEXT NOT NULL,
  public_key BLOB NOT NULL,              -- composite public key
  private_enc BLOB,                      -- controller only
  fingerprint TEXT UNIQUE NOT NULL,
  status TEXT NOT NULL,                  -- active | rotated | revoked
  created_at INTEGER NOT NULL
);

CREATE TABLE servers (
  id INTEGER PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL DEFAULT 22,
  ssh_user TEXT NOT NULL,
  auth_method TEXT NOT NULL CHECK (auth_method IN ('key','password')),
  secret_id INTEGER REFERENCES secrets(id),
  sudo_mode TEXT NOT NULL,               -- dedicated | root | sudo_password
  host_key_fp TEXT,
  ssh_kex TEXT,                          -- last negotiated KEX (for PQ badge)
  access_mode TEXT NOT NULL DEFAULT 'full', -- full | ssh_only | node_only
  node_identity_id INTEGER REFERENCES identities(id),
  node_status TEXT,                      -- connected | stale | offline | none
  last_seen INTEGER,
  ai_enabled INTEGER NOT NULL DEFAULT 0, -- dry-run until enabled
  created_at INTEGER NOT NULL
);

CREATE TABLE services (
  id INTEGER PRIMARY KEY,
  server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  unit TEXT NOT NULL,
  monitored INTEGER NOT NULL DEFAULT 0,
  health_check TEXT,                     -- JSON
  auto_approve INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3,
  cooldown_sec INTEGER NOT NULL DEFAULT 600,
  UNIQUE (server_id, unit)
);

CREATE TABLE incidents (
  id TEXT PRIMARY KEY,                   -- ULID
  service_id INTEGER NOT NULL REFERENCES services(id),
  fingerprint TEXT NOT NULL,
  severity TEXT NOT NULL,
  state TEXT NOT NULL,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  count INTEGER NOT NULL DEFAULT 1,
  summary TEXT,
  resolved_at INTEGER
);
CREATE INDEX idx_incidents_fp ON incidents(fingerprint, state);

CREATE TABLE events (
  id INTEGER PRIMARY KEY,
  incident_id TEXT REFERENCES incidents(id),
  ts INTEGER NOT NULL,
  source TEXT NOT NULL,                  -- node | agent | system
  payload_json TEXT NOT NULL             -- redacted
);

CREATE TABLE plans (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(id),
  version INTEGER NOT NULL,
  body_json TEXT NOT NULL,               -- canonical JSON
  hash TEXT NOT NULL,                    -- sha3-256
  signature BLOB NOT NULL,               -- composite
  status TEXT NOT NULL,                  -- pending | approved | rejected | expired | superseded |
                                         -- done | rolled_back | halted | failed (terminal after a run)
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE approvals (
  id INTEGER PRIMARY KEY,
  plan_id TEXT NOT NULL REFERENCES plans(id),
  plan_hash TEXT NOT NULL,
  decision TEXT NOT NULL,                -- approve | approve_note | reject | ask
  note TEXT,
  via TEXT NOT NULL,                     -- telegram | web
  actor TEXT NOT NULL,                   -- tg id or admin id
  signature BLOB NOT NULL,               -- controller composite signature over record
  ts INTEGER NOT NULL
);

CREATE TABLE executions (
  id TEXT PRIMARY KEY,
  plan_id TEXT NOT NULL REFERENCES plans(id),
  state TEXT NOT NULL,                   -- running | verifying | done | rolled_back | failed
  dry_run INTEGER NOT NULL DEFAULT 0,
  started_at INTEGER NOT NULL,
  ended_at INTEGER,
  result TEXT
);

CREATE TABLE exec_steps (
  id INTEGER PRIMARY KEY,
  execution_id TEXT NOT NULL REFERENCES executions(id),
  step_n INTEGER NOT NULL,
  tier TEXT NOT NULL,
  command_json TEXT NOT NULL,
  exit_code INTEGER,
  output_redacted TEXT,
  output_sha3 TEXT,
  backup_ref TEXT,
  verified INTEGER,
  ts INTEGER NOT NULL
);

CREATE TABLE schedules (
  id INTEGER PRIMARY KEY,
  plan_id TEXT NOT NULL REFERENCES plans(id),
  run_at INTEGER NOT NULL,
  action TEXT NOT NULL,
  status TEXT NOT NULL
);

CREATE TABLE skills (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, path TEXT NOT NULL, scope_json TEXT, enabled INTEGER NOT NULL DEFAULT 1);

CREATE TABLE mcp_servers (
  id INTEGER PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,
  transport TEXT NOT NULL,               -- stdio | http
  target TEXT NOT NULL,
  secret_id INTEGER REFERENCES secrets(id),
  tool_tiers_json TEXT NOT NULL,         -- tool -> tier map, default T1
  enabled INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  detail_json TEXT,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL                     -- sha3-256(prev_hash || canonical(row))
);
```

## Audit chain

`hash_n = SHA3-256(hash_{n-1} || NUL || ts || NUL || actor || NUL || action || NUL || target || NUL || detail_json)` (NUL separators keep field boundaries unambiguous; the first `hash_{n-1}` is 64 zeros). `katya-controller audit verify --data DIR` recomputes the chain. Periodic **checkpoints** (hash + composite signature) can be exported to syslog/WORM/remote to detect truncation. Audit rows are append-only: migration `0002` adds triggers that deny UPDATE/DELETE. Entries are written for admin creation, web logins (success and failure), plan creation, plan approval/rejection and plan execution.

## Retention

Configurable: events 30 d, exec outputs 90 d, incidents/plans/approvals/audit indefinitely (or per policy). Redacted text only.

## Backup

`VACUUM INTO` snapshot → encrypt (AES-256-GCM, DEK wrapped to the **recovery hybrid-KEM public key**) → store locally/remote. Restore requires the offline recovery private key or the vault passphrase plus MK sealing material.
