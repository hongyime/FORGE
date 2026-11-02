# Decisions - reference-deep-integration

Architectural choices and rationales discovered during work on this plan.

_Auto-scaffolded by /ulw-execute. Append new entries below - never overwrite._

---
- Cloud capability registry contract (tickets 17-19): `registerCloudCapabilityProvider(func(*Server) []actool.CoreTool)` from a package-level `init()`; `cloudCapabilityTools(s)` dedupes by tool name; `seedCloudCapabilityTools()` seeds every registered tool worker-bound via `SeedTool` (idempotent). `hostTools()` calls `cloudCapabilityTools(s)`; `New()` calls `seedCloudCapabilityTools()`. No provider edits a shared wiring file after this.
