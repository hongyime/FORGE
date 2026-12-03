# FORGE User Stories & System Behavior Log

> Running record of user stories, acceptance criteria, edge cases, mismatches, and test verifications.

---

## Phase 1: Project Architecture & Map Summary

- **Project Type:** Autonomous & Deterministic Penetration Testing Engine
- **Primary Actors:** Guest, System Operator (Admin), Shell Operator, Distributed Node, Autonomous Engine (Planner/Worker/Main Agent/Cron Loops), External Integration Clients.
- **Dual-Graph Core:** Asset Graph (global infrastructure) + Exploration Graph (per-task lineage, intent frontier, facts, findings).
- **Execution Engine:** Deterministic 7-phase ladder (`scope -> recon -> enumerate -> vuln -> exploit -> post -> report`) + LLM gap-filler/planner fallback.

---

## Feature Groups & Status Index

| # | Feature Group | Scope / Primary Files | Status |
|---|---|---|---|
| **F1** | Authentication & Session Lifecycle | `server/auth.go`, `web/src/app/(auth)/*` | Open |
| **F2** | Task Management & Categories | `server/tasks.go`, `server/intake.go`, `web/src/app/(main)/function/tasks/*` | Open |
| **F3** | 7-Phase Deterministic Ladder (Autopilot) | `server/typed_goal.go`, `server/typed_*.go` | Open |
| **F4** | Dual Graph & Exploration Engine | `server/engine.go`, `agent/planner.go`, `agent/worker.go` | Open |
| **F5** | Attack Objectives & Diminishing Returns | `server/objective.go`, `db/objective.go` | Open |
| **F6** | Campaign Loop & Feed Intake | `server/feed.go`, `server/campaign_scheduler.go` | Open |
| **F7** | Vulnerability Management & Retesting | `server/findings.go`, `server/finding_retests.go` | Open |
| **F8** | Traffic Proxy & Evidence Binding | `traffic/proxy.go`, `server/finding_traffic.go` | Open |
| **F9** | Safety Containment, Guard & Tool Interception | `guard/guard.go`, `server/intercept.go` | Open |
| **F10** | Human-in-the-Loop Chat & Side Questions | `server/chat.go`, `server/side_questions.go` | Open |
| **F11** | Case Workspace & Evidence Export | `server/case_workspace.go`, `evidence/evidence.go` | Open |
| **F12** | Pentest Report Generation | `report/report.go`, `server/report.go` | Open |
| **F13** | LLM Profiles, Pools & Host CLI Discovery | `server/llm_profiles.go`, `agent/cli/discovery.go` | Open |
| **F14** | Skills, Tools & MCP Management | `server/skills.go`, `server/mcp.go` | Open |
| **F15** | Alerting & Notification Channels | `server/notifier.go`, `notify/*` | Open |

---

## Detailed Stories & Review Ledger

*(Stories will be recorded here one by one during Phase 2 review.)*

### Mismatch & Defect Log

| ID | Feature | Expected Behavior | Actual Behavior | File & Line | Severity | Resolution / Status |
|---|---|---|---|---|---|---|
| D-01 | F9 (Intercept) | UI can list, inspect, and approve pending tool interceptions | Routes `/api/intercept/pending`, `/api/intercept/pending/{id}`, and `/api/intercept/pending/{id}/decide` are defined in `server/intercept.go` but omitted from `server/server.go` mux, returning 404 | [`server/server.go#L1220-L1241`](file:///home/bryan/Projects/forge/server/server.go#L1220-L1241) | Breaks things | Identified in Phase 1 |
| D-02 | F1 (Auth / i18n) | All user-facing error messages in English per `AGENTS.md` | Legacy Korean error strings returned on 401/403/invalid token in `server/auth.go` | [`server/auth.go#L45-L64`](file:///home/bryan/Projects/forge/server/auth.go#L45-L64) | Cosmetic / Quality | Identified in Phase 1 |
| D-03 | UI Navigation | Navigating to root `/` loads the Dashboard | `web/src/app/(external)/page.tsx` redirects unconditionally to `/function/tasks` | [`web/src/app/(external)/page.tsx#L1-L7`](file:///home/bryan/Projects/forge/web/src/app/(external)/page.tsx#L1-L7) | Wrong but harmless | Identified in Phase 1 |
| D-04 | F11 / F4 | Web UI can inspect virtual workspace files and Dijkstra attack paths | Endpoints exist in backend (`/api/workspace/*`, `/api/attack-paths`) but have no UI triggers or views in the frontend | [`server/server.go#L981, L1009-L1015`](file:///home/bryan/Projects/forge/server/server.go#L981) | Feature gap / Orphaned backend | Identified in Phase 1 |
