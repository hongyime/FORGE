# Competitive Upgrade Research Report

Research date: 2026-10-19. Scope: read-only review of the competitive-source list and
FORGE documentation and code; no services, engagements, or target traffic were used.

FORGE is a local-first platform for authorized security assessment and continuous
asset/engagement automation. Its main strengths are explicit scope control, durable
task state, target-feed publication, evidence and reporting paths, and a separation
between discovery and engagement. The recommended upgrades improve feed quality,
traceability, prioritization, and feedback loops without increasing concurrency or
bypassing scope, ROE, or approval controls.

Recommendations must fit existing PostgreSQL persistence, preserve user-facing
configuration precedence, avoid copying unlicensed reference code, and include focused
tests plus deterministic operational evidence. The detailed implementation sequence is
maintained in `.omo/plans/competitive-upgrade-tickets.md`.
