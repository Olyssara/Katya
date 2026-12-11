# Controller ↔ Node Protocol

Version: `katya-proto/1`. Transport described in [post-quantum-cryptography.md](post-quantum-cryptography.md#41-transport-controller--node).

## 1. Transport and connection

- Node **dials out** to `controller:8443` (configurable; the current dev implementation uses a second TCP listener, `--node-listen`, with TLS 1.3 framed messages rather than WebSocket). Single long-lived bidirectional stream; reconnect with exponential backoff and jitter.
- Limitation: the current node listener pins **one** node identity (`--node-pin`), so one controller accepts one node. A multi-node trust model (per-node pins or enrollment) is not designed yet.
- TLS: `X25519MLKEM768` only (compat profile optional and flagged).
- After TLS: **channel-binding handshake** with composite identity signatures (Ed25519 + ML-DSA-65) over the TLS exporter value, implemented by `internal/pqcrypto.Authenticate`.
- Implementation note: `internal/proto` currently frames messages with a 4-byte big-endian length and emits fixed-schema envelopes via Go's deterministic struct field order; strict RFC 8785 canonicalization is not yet applied.
- Same-host topology: connect to `127.0.0.1` or a Unix socket (peer credentials checked); composite handshake still performed.

## 2. Enrollment (first connect)

1. Bootstrap placed `enrollment_token` (256-bit, one-time, TTL 10 min) and `controller_id_fp` in the node config.
2. Node generates its composite identity locally; private key never leaves the node.
3. Node connects, verifies the controller identity matches `controller_id_fp` (pin), sends `enroll{token, node_pub, hostname, os, arch, version}`.
4. Controller verifies token (constant-time, single use), stores `node_pub`, replies `enroll_ok{node_id, watch_set, server_time}`.
5. Token invalidated. Later connections authenticate with the node identity.

## 3. Message envelope

```json
{
  "v": 1,
  "id": "01J...",          // ULID
  "type": "incident",
  "ts": 1765000000,        // unix seconds
  "seq": 4821,             // monotonic per direction per session
  "ack": 4819,
  "body": { },
  "sig": "base64(composite)"   // required for controller->node commands; optional node->controller (TLS-protected)
}
```

- Canonical encoding for signing: canonical JSON (RFC 8785), matching `hash = SHA3-256(canonical_json)` in [architecture.md](architecture.md#6-end-to-end-sequence).
- Signature context: `katya/node-msg/v1`; signed bytes include `v|id|type|ts|seq|body|session_binding`.
- Anti-replay: `seq` must increase; `ts` within ±120 s; ids deduplicated in a window.
- Max message size 1 MiB; larger payloads chunked.

## 4. Node → Controller

| Type | Body (summary) |
|---|---|
| `enroll` | token, node_pub, host info |
| `hello` | node_id, version, capabilities, suites supported |
| `heartbeat` | every 15 s: uptime, load, mem, disk summary, watched-unit states |
| `unit_snapshot` | list of units with state, substate, since, restarts |
| `incident` | fingerprint, unit, kind (`failed`, `restart_loop`, `log_pattern`, `health_fail`, `resource`), first_seen, count, log excerpt (redacted at node), metrics |
| `health_result` | check id, ok, latency, detail |
| `replay_batch` | buffered events with original timestamps |
| `exec_result` | (if exec via node) result for `exec_request` |

Node-side redaction is applied before sending (defense in depth); controller redacts again before storing `events.payload_json`. `node_id` in `hello` is the hex SHA3-256 fingerprint of the node's public identity (`pqcrypto.IdentityFingerprint`), matched against `identities.fingerprint`. The controller merges reports of one fingerprint within a 10-minute cooldown and ignores unknown nodes or unmonitored units.

## 5. Controller → Node

| Type | Body |
|---|---|
| `watch_set` | monitored units, health checks, patterns, thresholds |
| `ping` | latency probe |
| `update_node` | URL/blob, version, composite signature of the release; node verifies and swaps atomically |
| `exec_request` | optional: argv, timeout; **must** be signed and policy-approved on controller; node re-checks against its local T3 deny list |
| `rotate_identity` | new controller public key (signed by old key) |
| `shutdown` | graceful stop |

## 6. Detection logic (node)

- Unit state via D-Bus subscription (`PropertiesChanged`) with polling fallback.
- Restart loop: ≥ N restarts in T seconds (`NRestarts`, journal `start request repeated too quickly`).
- Log patterns: configurable regexes by severity; deduplicated by normalized fingerprint (strip timestamps, numbers, hex).
- Resource thresholds with hysteresis.
- Local buffer: bounded (default 50k events or 64 MiB), persisted in a small append-only file; oldest low-severity dropped first.

## 6.1 Incident fingerprint

`fingerprint = SHA3-256(unit || NUL || kind || NUL || normalized_signature)` (SHA3-256 per [SECURITY.md](../SECURITY.md#cryptographic-baseline-summary); SHA-256 is reserved for hashes mandated by external protocols; NUL separators keep field boundaries unambiguous). Same fingerprint within cooldown merges into one incident (`count++`), implemented by `internal/incidents`.

## 7. Errors and versioning

- Error body: `{code, message, retryable}`. Codes: `bad_sig`, `replay`, `unsupported_suite`, `rate_limited`, `unauthorized`, `internal`.
- Unknown message types are ignored with an audit note (forward compat); unknown required fields reject.
- Suite negotiation via `hello`; downgrade attempts rejected and audited.

## 8. Rate limits

Per node: 50 incidents/min, 10 MiB/min telemetry; excess dropped with a summary event to avoid blinding the controller.
