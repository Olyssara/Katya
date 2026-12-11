# ADR 0005: Reconciled wire-format decisions in the specification

- Status: Accepted
- Date: 2026-12-10

## Context

A consistency review of `docs/` found normative documents disagreeing on wire-level choices that affect hashing, signing, transport and encrypted storage. Leaving them open would let implementations diverge on plan hashes, approval binding, incident fingerprints and node connections.

## Decision

1. **Transport:** controller↔node uses WebSocket over TLS 1.3 only; gRPC streaming is not part of `katya-proto/1`.
2. **Canonical encoding:** plan hashing and signing use canonical JSON (RFC 8785), matching `hash = SHA3-256(canonical_json)`. CBOR is not used in v1.
3. **Incident fingerprint:** `SHA3-256(unit || kind || normalized_signature)`. SHA-256 is reserved for hashes mandated by external protocols (TLS, SSH).
4. **Envelope and AAD:** follow the normative crypto spec in `post-quantum-cryptography.md` — wire format `magic | ver | alg | len | body`, AAD `table|row|alg|ver`. Database docs were aligned to it; they do not define a separate format.

## Consequences

+ One canonical definition per wire concern; plan hashes, approval binding and envelopes are unambiguous.
+ Hashes are reproducible across controller, node and admin tooling.
− Earlier doc variants (gRPC, CBOR, SHA-256 fingerprints, a DB-specific envelope/AAD) are superseded; any prototype built against them must be updated.
− Items 1–3 are new decisions; item 4 restores an already-normative crypto spec rather than changing it.
