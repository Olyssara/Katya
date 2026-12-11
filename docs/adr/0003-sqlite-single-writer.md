# ADR 0003: SQLite (pure Go) as the controller database

- Status: Accepted
- Date: 2026-12-06

## Context

Controller state is modest and needs simple deployment, atomic backups, and no CGO.

## Decision

Use `modernc.org/sqlite` in WAL mode with a single writer. Secrets are envelope-encrypted columns. Audit log is hash-chained and append-only. Backups via `VACUUM INTO` then encryption to the recovery KEM key.

## Consequences

+ Zero external dependencies; easy install and restore.
− No horizontal scale or HA in v1; revisit with a Postgres option later.
