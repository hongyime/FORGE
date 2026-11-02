# Problems - lessons-learned-fixes

Unresolved blockers and technical debt discovered during work on this plan.

_Auto-scaffolded by /ulw-execute. Append new entries below - never overwrite._

---
- 2026-10-29 task-8: shared worktree /home/bryan/Projects/forge-wt/lessons-learned-fixes had TWO workers editing db/triggers.go + server/scheduler.go simultaneously (one stashed the other as "duplicate funcs"). Lost ~3 min to collision detection; the final commit was made by the other worker. Orchestration should serialize workers per worktree.

## Task 35
- Production recipe layer does not wire a TargetTransport, so `transport: target` recipes (new evasion/EDR pack and existing edr-interference-recipes) cannot execute outside tests. Needs a separate task.
- EDR recipe leaves iptables DROP rules in place by design; docs record manual removal.
