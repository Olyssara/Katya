# ADR 0004: Policy engine is the authority, not the LLM

- Status: Accepted
- Date: 2026-12-06

## Context

LLM output can be wrong or manipulated (prompt injection through logs and files).

## Decision

All actions are requests evaluated by a deterministic policy engine: tiers T0–T3, default deny, argv-only, mode-aware, plan-hash-bound. T3 is hard-coded and non-overridable. Prompts are advisory defense in depth only.

## Consequences

+ Safety does not depend on model behavior.
− Requires curated rules and tests; some legitimate fixes need admin-defined rules.
