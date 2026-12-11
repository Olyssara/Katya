-- Initial schema. Forward-only and idempotent.
-- Source of truth: docs/database.md

CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  totp_secret_enc BLOB,
  tg_chat_id INTEGER,
  role TEXT NOT NULL DEFAULT 'operator' CHECK (role IN ('owner','operator','viewer')),
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value_enc BLOB NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS vault_meta (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  suite TEXT NOT NULL,
  kdf_params TEXT NOT NULL,
  mk_sealed BLOB NOT NULL,
  mk_recovery BLOB NOT NULL,
  recovery_pub BLOB NOT NULL,
  key_version INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS secrets (
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL,
  envelope BLOB NOT NULL,
  key_version INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS identities (
  id INTEGER PRIMARY KEY,
  role TEXT NOT NULL,
  suite TEXT NOT NULL,
  public_key BLOB NOT NULL,
  private_enc BLOB,
  fingerprint TEXT UNIQUE NOT NULL,
  status TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS servers (
  id INTEGER PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL DEFAULT 22,
  ssh_user TEXT NOT NULL,
  auth_method TEXT NOT NULL CHECK (auth_method IN ('key','password')),
  secret_id INTEGER REFERENCES secrets(id),
  sudo_mode TEXT NOT NULL,
  host_key_fp TEXT,
  ssh_kex TEXT,
  access_mode TEXT NOT NULL DEFAULT 'full',
  node_identity_id INTEGER REFERENCES identities(id),
  node_status TEXT,
  last_seen INTEGER,
  ai_enabled INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS services (
  id INTEGER PRIMARY KEY,
  server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  unit TEXT NOT NULL,
  monitored INTEGER NOT NULL DEFAULT 0,
  health_check TEXT,
  auto_approve INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3,
  cooldown_sec INTEGER NOT NULL DEFAULT 600,
  UNIQUE (server_id, unit)
);

CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY,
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

CREATE INDEX IF NOT EXISTS idx_incidents_fp ON incidents(fingerprint, state);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY,
  incident_id TEXT REFERENCES incidents(id),
  ts INTEGER NOT NULL,
  source TEXT NOT NULL,
  payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plans (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(id),
  version INTEGER NOT NULL,
  body_json TEXT NOT NULL,
  hash TEXT NOT NULL,
  signature BLOB NOT NULL,
  status TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
  id INTEGER PRIMARY KEY,
  plan_id TEXT NOT NULL REFERENCES plans(id),
  plan_hash TEXT NOT NULL,
  decision TEXT NOT NULL,
  note TEXT,
  via TEXT NOT NULL,
  actor TEXT NOT NULL,
  signature BLOB NOT NULL,
  ts INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS executions (
  id TEXT PRIMARY KEY,
  plan_id TEXT NOT NULL REFERENCES plans(id),
  state TEXT NOT NULL,
  dry_run INTEGER NOT NULL DEFAULT 0,
  started_at INTEGER NOT NULL,
  ended_at INTEGER,
  result TEXT
);

CREATE TABLE IF NOT EXISTS exec_steps (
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

CREATE TABLE IF NOT EXISTS schedules (
  id INTEGER PRIMARY KEY,
  plan_id TEXT NOT NULL REFERENCES plans(id),
  run_at INTEGER NOT NULL,
  action TEXT NOT NULL,
  status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS skills (
  id INTEGER PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,
  path TEXT NOT NULL,
  scope_json TEXT,
  enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS mcp_servers (
  id INTEGER PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,
  transport TEXT NOT NULL,
  target TEXT NOT NULL,
  secret_id INTEGER REFERENCES secrets(id),
  tool_tiers_json TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  detail_json TEXT,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);
