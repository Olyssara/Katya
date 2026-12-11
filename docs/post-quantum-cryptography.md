# Post-Quantum Cryptography in Katya

Status: normative design. Applies to all components. Code boundary: `internal/pqcrypto`.

Implementation status (2026-12-10): composite signatures (§4.2), the versioned envelope wire format (§5), hybrid KEM (§4.3), the vault (§4.4) and TLS channel binding (§4.1) are implemented in `internal/pqcrypto` / `internal/secrets` with negative tests. `make kat` runs the RFC 8032 Ed25519 vector, pinned Wycheproof/NIST vectors (ML-DSA-65 sign 80, verify 206, ML-KEM-768 keygen 100) and the X-Wing draft vector for the hybrid KEM.

## 1. Why

Large-scale quantum computers running Shor's algorithm would break RSA, finite-field DH and elliptic-curve cryptography (X25519, Ed25519, ECDSA). Grover's algorithm only halves symmetric security, so 256-bit symmetric keys remain adequate.

Public information indicates that no cryptographically relevant quantum computer (CRQC) is available today. The realistic near-term risk is **harvest now, decrypt later (HNDL)**: traffic and data captured today are decrypted later. For Katya this matters because the system carries SSH credentials, server configuration, logs and admin decisions.

Priorities, in order:

1. **Confidentiality of data in transit and at rest** (HNDL applies) → PQ key establishment, strong symmetric.
2. **Long-lived authenticity** (release binaries, signed plans, audit chain, node identity) → PQ signatures.
3. **Short-lived authentication** (live session auth) → hybrid for defense in depth; forging requires a CRQC *at connection time*.

## 2. Standards in use

| Standard | Algorithm | Use in Katya |
|---|---|---|
| FIPS 203 | ML-KEM (Kyber) | Hybrid KEM: ML-KEM-768 (ML-KEM-1024 selectable for high-assurance profile) |
| FIPS 204 | ML-DSA (Dilithium) | Signatures: ML-DSA-65 (ML-DSA-87 selectable) |
| FIPS 205 | SLH-DSA (SPHINCS+) | Optional hash-based root-of-trust for release signing |
| FIPS 202 | SHA-3 / SHAKE | Plan hash, audit hash chain, KDF inputs |
| RFC 10042 | `mlkem768x25519-sha256` | SSH key exchange |
| IETF TLS hybrid drafts | `X25519MLKEM768` | TLS 1.3 key agreement |

Tracked (not required for v1): FN-DSA / Falcon (FIPS 206, check publication status) and HQC (selected by NIST in 2025 as a backup KEM; check final standard status). NIST's transition guidance (NIST IR 8547) proposes deprecating quantum-vulnerable public-key algorithms by 2030 and disallowing them by 2035; confirm the current text when planning. Re-verify every item in this section before each release; standards and library support are moving.

## 3. Principles

1. **Hybrid by default.** Combine a classical and a PQ algorithm so security holds if either survives. Pure-PQ is not used in production paths until the ecosystem and the lattice assumptions have more field history.
2. **Crypto agility.** Every ciphertext, signature, key and message envelope carries `alg` (suite ID) and `ver`. Suites are defined only in `internal/pqcrypto`.
3. **Use the standard library.** Go 1.27+ ships `crypto/mlkem`, `crypto/mldsa`, hybrid TLS, `crypto/sha3`, HKDF. Prefer them. Where the toolchain is older, `filippo.io/mldsa` is a drop-in wrapper for `crypto/mldsa`. No hand-rolled primitives.
4. **Known-answer tests.** NIST KAT/ACVP vectors run in CI (`make kat`).
5. **Minimize what is exposed.** Crypto cannot protect data sent to parties that do not support PQ (Telegram, LLM provider). Redact and minimize.
6. **Inventory.** Maintain a cryptographic bill of materials (CBOM) in `docs/` and generate it per release.

## 4. Suite `KATYA-PQ1`

### 4.1 Transport (controller ↔ node)

- TLS 1.3 only. `CurvePreferences = [X25519MLKEM768]`; no classical-only fallback in production. A `compat` profile (explicitly flagged in the UI and audit log) may allow `X25519` for old nodes during migration.
- Cipher suites: `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`.
- **Peer authentication is not delegated to X.509 PQ certificates** (not available in `crypto/tls`). Instead, after the TLS handshake both sides run an **application-layer channel-binding handshake**:
  1. Each side derives `B = TLS-Exporter("KATYA-CHANNEL-BINDING-v1", transcript_nonce, 32)`.
  2. Each side sends `Sign_composite(identity_key, "KATYA-AUTH-v1" || role || B)`.
  3. Each side verifies against the **pinned** composite public key (pinned at enrollment; no CA).
  This binds the PQ-authenticated identity to this exact TLS session and defeats relay/MITM.
- The TLS server certificate is self-signed and only a transport placeholder; trust comes from the pinned composite key.
- Defense in depth: controller→node **commands** carry their own composite signature, so a TLS-terminating proxy or bug cannot forge them.

### 4.2 Composite signatures (identity, plans, releases)

`Sig = Ed25519(k1, ctx||msg) || ML-DSA-65(k2, msg; context=ctx)`

- Both signatures MUST verify. Either failing rejects.
- A standalone/detached signature uses the versioned envelope header `magic | ver | alg | len | body` with `alg = 0x0001`; in-protocol signatures are carried in the `katya-proto/1` message envelope, whose `v` and negotiated suite supply version and algorithm identity.
- Context strings (domain separation) are mandatory and ≤255 bytes (ML-DSA context limit): `katya/plan/v1`, `katya/node-msg/v1`, `katya/release/v1`, `katya/approval/v1`, `katya/auth/v1`.
- Sizes (ML-DSA-65): public key 1952 B, signature 3309 B. Plans and messages are small, so overhead is acceptable.
- Keys: one composite identity per controller and per node. Private keys stored in the vault (controller) or a 0600 file owned by the node user (node).
- Release artifacts: composite signature by the release key; optional additional SLH-DSA signature by an offline root for conservative long-term assurance.

### 4.3 Hybrid KEM (recovery, export, secret delivery)

- KEM = ML-KEM-768 + X25519 using the X-Wing combiner from draft-connolly-cfrg-xwing-kem: `SHA3-256(ss_M || ss_X || ct_X || pk_X || 5c2e2f2f5e5c)`. Implemented in `internal/pqcrypto` with only the allowed dependencies ([development.md](development.md#dependency-policy)) and verified against the draft's published test vector (seed-derived decapsulation key, public key and shared secret). If a vetted hybrid KEM joins the allowed set, prefer it and record it in the CBOM.
- Used for: (a) **recovery key** (offline private key can unwrap the vault master key if the passphrase is lost), (b) **encrypted backups and exports** addressed to an offline public key, (c) delivering bootstrap secrets to a node over untrusted channels.

### 4.4 Data at rest (vault)

```
passphrase ──Argon2id(m=256MiB,t=3,p=2)──► KEK_pass (32 B)
random 32 B ─► Master Key (MK)
MK sealed by KEK_pass  (AES-256-GCM)         ← normal unlock
MK encapsulated to Recovery PK (hybrid KEM)  ← offline recovery
MK ──HKDF-SHA3-256("katya/dek/<id>")──► per-secret DEK
secret ──AES-256-GCM(DEK, aad=table|row|alg|ver)──► ciphertext
```

- AES-256-GCM provides ≥128-bit post-quantum security (Grover). Nonces are random 96-bit with per-key usage limits and rotation, or use XChaCha20-Poly1305 for random 192-bit nonces.
- AAD binds ciphertext to table, row and algorithm so blobs cannot be swapped.
- Rotation: rotating MK re-wraps DEKs; rotating Recovery PK re-encapsulates MK only.
- Passphrase supplied at start, from a root-only file (0400), or from systemd credentials/TPM. It is never stored.
- Memory: secrets are zeroed after use; core dumps disabled; `mlock` where permitted.

### 4.5 SSH to targets

- Client KEX order: `mlkem768x25519-sha256` (RFC 10042, supported by `golang.org/x/crypto/ssh`; default in OpenSSH 10.0+), then classical `curve25519-sha256` only if policy allows.
- Policy `ssh.require_pq`: `true` (refuse non-PQ), `warn` (default; connect and flag the server in UI/audit), `false`.
- Ciphers: `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`.
- **Limitation:** SSH host and user authentication keys remain classical (Ed25519). OpenSSH has no standardized PQ signature algorithm yet. Mitigations: PQ KEX (protects session confidentiality), strict host-key pinning, dedicated keys per server, short-lived sessions, and monitoring for host-key changes.
- Track OpenSSH and `x/crypto/ssh` for PQ host-key/auth support and adopt via the agility layer.

### 4.6 Hashing and KDFs

| Use | Algorithm |
|---|---|
| Plan hash, audit chain | SHA3-256 |
| Key derivation | HKDF with SHA3-256 |
| Passphrase | Argon2id |
| Protocol-mandated | SHA-256/SHA-384 (TLS, SSH) |

### 4.7 Web dashboard

TLS is terminated by the operator's reverse proxy or the built-in server. Go's TLS stack negotiates `X25519MLKEM768` with PQ-capable browsers by default. No Katya-specific action is needed beyond TLS 1.3 only and HSTS.

### 4.8 Third-party links (outside our control)

| Link | PQ status | Mitigation |
|---|---|---|
| Controller → LLM API | Katya's Go client offers `X25519MLKEM768`; PQ only if the provider supports it | Redaction, minimal context, self-hosted/local LLM option |
| Controller → Telegram | Depends on Telegram's TLS | No secrets in messages; plans carry redacted summaries only; approvals bound to plan hash |
| MCP servers over HTTP | Depends on server | Prefer stdio/local or mTLS; treat output as untrusted |

## 5. Package API (`internal/pqcrypto`)

```go
type SuiteID string // "KATYA-PQ1"

func GenerateIdentity() (*Identity, error)                   // active suite KATYA-PQ1
func (i *Identity) Sign(ctx string, msg []byte) ([]byte, error)
func (i *Identity) SignDetached(ctx string, msg []byte) ([]byte, error)
func Verify(pub PublicIdentity, ctx string, msg, sig []byte) error
func VerifyDetached(pub PublicIdentity, ctx string, msg, blob []byte) error

func GenerateKEMKey(s SuiteID) (*KEMKey, error)              // hybrid KEM keypair
func Encapsulate(pub KEMPublic) (ct, ss []byte, err error)
func (k *KEMKey) Decapsulate(ct []byte) (ss []byte, err error)

func Seal(dek []byte, aad, pt []byte) (Envelope, error)       // AES-256-GCM, Envelope has alg+ver
func Open(dek []byte, aad []byte, e Envelope) ([]byte, error)

func TLSConfig(role Role, id *Identity, pinned PublicIdentity, opts TLSOptions) (*tls.Config, error)
func ExportBinding(conn *tls.Conn) ([]byte, error)
func Authenticate(conn *tls.Conn, id *Identity, role Role, pinned PublicIdentity, opts TLSOptions) error
```

Envelope wire format: `magic | ver(1) | alg(2) | len | body`. Unknown `alg` is rejected, never downgraded.

## 6. Key lifecycle

| Key | Created | Stored | Rotation |
|---|---|---|---|
| Vault MK | Setup | Sealed in SQLite (passphrase + recovery) | Manual / yearly; re-wrap DEKs |
| Recovery KEM key | Setup | **Private key offline** (printed/hardware); public in DB | On compromise or personnel change |
| Controller identity | Setup | Vault | Yearly; nodes re-pin via signed rotation message |
| Node identity | Enrollment | Node 0600 file | On re-enroll |
| Release signing key | Release infra | Offline/HSM | Per policy; publish transparency log |
| SSH keys for targets | Per server | Vault | On demand / yearly |

Compromise response: kill switch → rotate identities → re-enroll nodes → rotate SSH keys → review audit log.

## 7. Migration and downgrade protection

- Suites are versioned; a new suite (`KATYA-PQ2`) is introduced via a dual-support period announced in protocol `hello`.
- Downgrade attempts (peer offering only older suites when both support newer) are rejected and audited.
- Algorithm sunset schedule is documented per release; the CBOM lists every algorithm in use.
- If a lattice primitive is weakened, an emergency release can switch the combiner to rely on the classical half or a second PQ family (HQC for KEM, SLH-DSA for signatures) without a data migration, because of the envelope `alg` field.

## 8. FIPS 140-3 mode

Go's FIPS 140-3 module can be enabled (`GOFIPS140`). ML-DSA is available only in module versions that include it (v1.26.0 or later); with older frozen modules `crypto/mldsa` returns errors. Verify module version against required algorithms before enabling FIPS mode in production.

## 9. Testing and assurance

- NIST ACVP/KAT vectors for ML-KEM, ML-DSA (and SLH-DSA if used) in `make kat` — ML-DSA-65 and ML-KEM-768 are wired via pinned `github.com/c2sp/wycheproof`; SLH-DSA is not used in v1.
- Interop: OpenSSH 10+ for SSH KEX; Go TLS ↔ Go TLS with Wireshark capture asserting `X25519MLKEM768` group.
- Negative tests: tampered ciphertext/AAD, wrong context string, one-of-two signature failing, replayed channel-binding, unknown `alg`, downgrade attempts.
- Fuzzing for envelope and message parsers.
- Constant-time review for comparison paths; `govulncheck` in CI.
- Independent review before 1.0.

## 10. Summary table

| Asset | Threat | Defense |
|---|---|---|
| Controller↔node traffic | HNDL | TLS 1.3 + X25519MLKEM768 |
| Node/controller identity | Future forgery | Pinned composite Ed25519 + ML-DSA-65, channel-bound |
| Vault secrets | Offline theft, HNDL on backups | AES-256-GCM, Argon2id, hybrid-KEM recovery |
| SSH sessions | HNDL | `mlkem768x25519-sha256` |
| Release binaries and plans | Long-term forgery | Composite signatures, optional SLH-DSA root |
| Data sent to Telegram/LLM | HNDL at third party | Redaction and minimization |
