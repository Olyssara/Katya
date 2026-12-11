# ADR 0001: Hybrid post-quantum cryptography with crypto agility

- Status: Accepted
- Date: 2026-12-06

## Context

Katya handles SSH credentials and server data that must stay confidential for years. Harvest-now-decrypt-later makes classical key exchange insufficient. NIST finalized ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205). Go 1.27 provides `crypto/mlkem` and `crypto/mldsa` in the standard library, and hybrid `X25519MLKEM768` in TLS. OpenSSH and `x/crypto/ssh` support `mlkem768x25519-sha256`.

## Decision

Use **hybrid** constructions (classical + PQ) everywhere: TLS `X25519MLKEM768`, hybrid KEM for recovery/export, composite Ed25519 + ML-DSA-65 signatures. Prefer the standard library. Encode `alg` and `ver` in all blobs. Provide a conservative optional SLH-DSA root for release signing. Flag classical-only SSH links.

## Consequences

+ Security holds if either primitive survives; protects against HNDL now.
+ Agility allows migration without data rewrite.
− Larger keys/signatures (ML-DSA-65 sig 3309 B), slightly more complexity.
− Peer-auth uses an application-layer handshake because PQ X.509 is not in `crypto/tls`.
− Some links (Telegram, LLM, SSH host keys) remain outside our PQ control; mitigated by redaction and pinning.
