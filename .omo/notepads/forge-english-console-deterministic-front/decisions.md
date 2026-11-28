
## Todo 29 -- handoff admission (2026-10-31)
- Reused `agent.EnqueueIntent` via a new `Engine.enqueueHandoffIntent`; no second planner and no synthetic rule.
- Ladder completion is gated on a persisted `report/done` row, so a circuit-breaker/max-cycle stop does not hand off.
- Budget=0 queues the deterministic handoff but does not start `Engine.Run`; the queued intent is consumed on a later resume, preserving "budget gates LLM escalation only".
