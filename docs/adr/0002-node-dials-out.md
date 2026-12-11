# ADR 0002: Node dials out; SSH for bootstrap and AI hands

- Status: Accepted
- Date: 2026-12-06

## Context

Monitored servers should not need new inbound ports. The AI still needs real shell access to investigate and fix.

## Decision

`katya-node` initiates an outbound mTLS-style stream to the controller for telemetry. The controller uses **SSH** for investigation and execution (and for bootstrap). Per server, access mode is `full`, `ssh_only`, or `node_only`.

## Consequences

+ Works behind NAT/firewalls; smaller attack surface on targets.
+ Node outage does not remove the AI's hands (SSH remains).
− Two channels to secure and audit; mitigated by one policy engine and one audit log.
